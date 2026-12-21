use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    env,
    fs::{self, File},
    io::{self, BufRead, Read, Write},
    os::unix::process::ExitStatusExt,
    path::{Component, Path, PathBuf},
    process::{Command, ExitCode, Stdio},
};

const MAX_FILE_BYTES: usize = 262_144;
const MAX_SYMLINK_HOPS: usize = 40;

#[derive(Deserialize)]
struct ToolRequest {
    tool: String,
    arguments: Value,
}

#[derive(Serialize)]
struct WorkerResponse {
    exit_code: i32,
    stdout: String,
    stderr: String,
}

#[allow(unsafe_code)]
fn sync_filesystem() {
    // SAFETY: `sync` takes no arguments and flushes kernel filesystem buffers.
    unsafe {
        libc::sync();
    }
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => normalized.push(p.as_os_str()),
            Component::RootDir => normalized.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            Component::Normal(part) => normalized.push(part),
        }
    }
    normalized
}

fn resolve_path(base: &Path, raw: &str) -> Result<PathBuf> {
    let mut current = lexical_normalize(&base.join(raw));
    for _ in 0..MAX_SYMLINK_HOPS {
        let mut existing = current.as_path();
        let mut tail = Vec::new();

        loop {
            match fs::symlink_metadata(existing) {
                Ok(meta) => {
                    if let Ok(canon) = fs::canonicalize(existing) {
                        let mut result = canon;
                        for part in tail.into_iter().rev() {
                            result.push(part);
                        }
                        return Ok(result);
                    }
                    if meta.file_type().is_symlink() {
                        let target = fs::read_link(existing)?;
                        let next_base = existing.parent().unwrap_or_else(|| Path::new("/"));
                        let mut rebuilt = lexical_normalize(&next_base.join(target));
                        for part in tail.into_iter().rev() {
                            rebuilt.push(part);
                        }
                        current = lexical_normalize(&rebuilt);
                        break;
                    }
                    bail!("path outside workspace");
                }
                Err(_) => match (existing.parent(), existing.file_name()) {
                    (Some(parent), Some(name)) => {
                        tail.push(name.to_os_string());
                        existing = parent;
                    }
                    _ => return Ok(current),
                },
            }
        }
    }
    bail!("too many symlink levels");
}

fn workspace_path(root: &Path, raw: &str) -> Result<PathBuf> {
    let resolved = resolve_path(root, raw)?;
    ensure!(
        resolved.starts_with(root) && resolved != root,
        "path outside workspace"
    );
    Ok(resolved)
}

fn read_bounded(path: &Path) -> Result<Vec<u8>> {
    let file = File::open(path)?;
    let mut buf = Vec::new();
    file.take((MAX_FILE_BYTES + 1) as u64)
        .read_to_end(&mut buf)?;
    ensure!(buf.len() <= MAX_FILE_BYTES, "file exceeds 256 KiB");
    Ok(buf)
}

fn count_non_overlapping(haystack: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() || needle.len() > haystack.len() {
        return 0;
    }
    let mut count = 0;
    let mut i = 0;
    while i + needle.len() <= haystack.len() {
        if &haystack[i..i + needle.len()] == needle {
            count += 1;
            i += needle.len();
        } else {
            i += 1;
        }
    }
    count
}

fn write_synced(path: &Path, data: &[u8], fsync_file: bool) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut file = File::create(path)?;
    file.write_all(data)?;
    file.flush()?;
    if fsync_file {
        file.sync_all()?;
    }
    Ok(())
}

fn run_file_op(root: &Path, req: &ToolRequest, fsync_file: bool) -> Result<String> {
    let raw_path = req
        .arguments
        .get("path")
        .and_then(Value::as_str)
        .context("missing path")?;
    let path = workspace_path(root, raw_path)?;
    match req.tool.as_str() {
        "write" => {
            let content = req
                .arguments
                .get("content")
                .and_then(Value::as_str)
                .context("missing content")?;
            write_synced(&path, content.as_bytes(), fsync_file)?;
            Ok(String::new())
        }
        "read" => {
            let data = read_bounded(&path)?;
            let text = String::from_utf8(data).context("file is not valid UTF-8")?;
            Ok(text)
        }
        "edit" => {
            let data = read_bounded(&path)?;
            let old_text = req
                .arguments
                .get("oldText")
                .and_then(Value::as_str)
                .context("missing oldText")?;
            let new_text = req
                .arguments
                .get("newText")
                .and_then(Value::as_str)
                .context("missing newText")?;
            let old = old_text.as_bytes();
            ensure!(
                !old.is_empty() && count_non_overlapping(&data, old) == 1,
                "edit must match exactly once"
            );
            let pos = data
                .windows(old.len())
                .position(|w| w == old)
                .context("edit must match exactly once")?;
            let new = new_text.as_bytes();
            let mut updated = Vec::with_capacity(data.len() - old.len() + new.len());
            updated.extend_from_slice(&data[..pos]);
            updated.extend_from_slice(new);
            updated.extend_from_slice(&data[pos + old.len()..]);
            write_synced(&path, &updated, fsync_file)?;
            Ok(String::new())
        }
        _ => bail!("unknown file operation"),
    }
}

pub fn run_once() -> Result<ExitCode> {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input)?;
    let req: ToolRequest = serde_json::from_str(&input)?;
    if req.tool == "bash" {
        let command = req
            .arguments
            .get("command")
            .and_then(Value::as_str)
            .context("missing command")?;
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", command]).stdin(Stdio::null());
        if let Some(env_map) = req.arguments.get("env").and_then(Value::as_object) {
            for (key, value) in env_map {
                if !key.is_empty()
                    && !key.contains('=')
                    && !key.contains('\0')
                    && let Some(val) = value.as_str()
                    && !val.contains('\0')
                {
                    cmd.env(key, val);
                }
            }
        }
        let status = cmd.status()?;
        sync_filesystem();
        let code = match status.code() {
            Some(c) => c,
            None => 128 + status.signal().unwrap_or(1),
        };
        return Ok(ExitCode::from(u8::try_from(code).unwrap_or(1)));
    }

    let root = fs::canonicalize(env::current_dir()?)?;
    match run_file_op(&root, &req, false) {
        Ok(stdout) => {
            if matches!(req.tool.as_str(), "write" | "edit") {
                sync_filesystem();
            }
            if !stdout.is_empty() {
                let mut out = io::stdout().lock();
                out.write_all(stdout.as_bytes())?;
                out.flush()?;
            }
            Ok(ExitCode::SUCCESS)
        }
        Err(err) => {
            eprintln!("{err}");
            Ok(ExitCode::from(1))
        }
    }
}

pub fn run_worker() -> Result<ExitCode> {
    let root = fs::canonicalize(env::current_dir()?)?;
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{{\"ready\":true}}")?;
    stdout.flush()?;

    let stdin = io::stdin().lock();
    for line in stdin.lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<ToolRequest>(trimmed)
            .map_err(anyhow::Error::from)
            .and_then(|req| run_file_op(&root, &req, true))
        {
            Ok(text) => WorkerResponse {
                exit_code: 0,
                stdout: text,
                stderr: String::new(),
            },
            Err(err) => WorkerResponse {
                exit_code: 1,
                stdout: String::new(),
                stderr: format!("{err}\n"),
            },
        };
        writeln!(stdout, "{}", serde_json::to_string(&resp)?)?;
        stdout.flush()?;
    }
    Ok(ExitCode::SUCCESS)
}
