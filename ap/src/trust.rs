use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

pub const CONFIG_FILENAME: &str = ".agent-plane";
pub const TRUSTED_CONFIGS_FILENAME: &str = "trusted-configs.json";
const MAX_CONFIG_BYTES: u64 = 16 * 1024;
const MAX_TRUSTED_BYTES: u64 = 256 * 1024;
const ALLOWED_KEYS: &[&str] = &["plane", "project", "template", "harness", "model"];

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct LocalConfig {
    pub plane: Option<String>,
    pub project: Option<String>,
    pub template: Option<String>,
    pub harness: Option<String>,
    pub model: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredConfig {
    pub path: PathBuf,
    pub sha256: String,
    pub config: LocalConfig,
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TrustedStore {
    #[serde(default)]
    configs: BTreeMap<String, String>,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub fn parse_local_config(content: &str) -> Result<LocalConfig> {
    ensure!(
        !content.contains('\0'),
        ".agent-plane must not contain NUL bytes"
    );
    let mut config = LocalConfig::default();

    for (index, raw_line) in content.lines().enumerate() {
        let line_no = index + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line == "---" || line == "..." {
            continue;
        }

        let Some((raw_key, raw_value)) = line.split_once(':') else {
            bail!("invalid syntax in .agent-plane on line {line_no}: expected `key: value`");
        };

        let key = raw_key.trim();
        ensure!(
            !key.is_empty(),
            "empty key in .agent-plane on line {line_no}"
        );
        ensure!(
            ALLOWED_KEYS.contains(&key),
            "unknown or disallowed key '{key}' in .agent-plane on line {line_no} (allowed: {})",
            ALLOWED_KEYS.join(", ")
        );

        let value = parse_scalar_value(raw_value, line_no)?;
        validate_field_value(key, &value, line_no)?;

        let slot = match key {
            "plane" => &mut config.plane,
            "project" => &mut config.project,
            "template" => &mut config.template,
            "harness" => &mut config.harness,
            "model" => &mut config.model,
            _ => unreachable!(),
        };
        ensure!(
            slot.replace(value).is_none(),
            "duplicate key '{key}' in .agent-plane on line {line_no}"
        );
    }

    Ok(config)
}

fn parse_scalar_value(raw: &str, line_no: usize) -> Result<String> {
    let trimmed = raw.trim();
    ensure!(
        !trimmed.is_empty(),
        "empty value in .agent-plane on line {line_no}"
    );

    let value = if let Some(rest) = trimmed.strip_prefix('"') {
        let Some(end) = rest.find('"') else {
            bail!("unterminated double-quoted value in .agent-plane on line {line_no}");
        };
        let trailing = rest[end + 1..].trim();
        ensure!(
            trailing.is_empty() || trailing.starts_with('#'),
            "unexpected trailing characters in .agent-plane on line {line_no}"
        );
        rest[..end].to_owned()
    } else if let Some(rest) = trimmed.strip_prefix('\'') {
        let Some(end) = rest.find('\'') else {
            bail!("unterminated single-quoted value in .agent-plane on line {line_no}");
        };
        let trailing = rest[end + 1..].trim();
        ensure!(
            trailing.is_empty() || trailing.starts_with('#'),
            "unexpected trailing characters in .agent-plane on line {line_no}"
        );
        rest[..end].to_owned()
    } else {
        // Strip unquoted inline comment (preceded by whitespace)
        let unquoted = match trimmed.find(" #") {
            Some(pos) => trimmed[..pos].trim_end(),
            None => trimmed,
        };
        unquoted.to_owned()
    };

    ensure!(
        !value.trim().is_empty(),
        "empty value in .agent-plane on line {line_no}"
    );
    Ok(value)
}

fn contains_forbidden_url_or_shell(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    let has_scheme = lower.contains("http://")
        || lower.contains("https://")
        || lower.contains("unix://")
        || lower.contains("file://")
        || lower.contains("ssh://")
        || lower.contains("git://")
        || lower.contains("://");
    let has_shell = value.contains("$(")
        || value.contains('`')
        || value.contains(';')
        || value.contains('|')
        || value.contains('&')
        || value.contains('\n')
        || value.contains('\r')
        || value.contains('\0')
        || value.chars().any(char::is_control);
    has_scheme || has_shell
}

fn validate_field_value(key: &str, value: &str, line_no: usize) -> Result<()> {
    ensure!(
        !contains_forbidden_url_or_shell(value),
        "disallowed URL or shell syntax in '{key}' in .agent-plane on line {line_no}"
    );

    match key {
        "plane" => {
            ensure!(
                !value.is_empty()
                    && value.len() <= 64
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                    && !matches!(value, "." | ".."),
                "invalid plane name '{value}' in .agent-plane on line {line_no}"
            );
        }
        "project" => {
            let valid_slug = !value.is_empty()
                && value.len() <= 100
                && !matches!(value, "." | "..")
                && value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b));
            ensure!(
                value == "scratch" || crate::client::valid_repository(value) || valid_slug,
                "invalid project '{value}' in .agent-plane on line {line_no}"
            );
        }
        "template" => {
            ensure!(
                !value.is_empty()
                    && value.len() <= 100
                    && !value.contains("..")
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_./".contains(&b)),
                "invalid template '{value}' in .agent-plane on line {line_no}"
            );
        }
        "harness" => {
            ensure!(
                crate::ergonomics::is_harness(value),
                "unsupported harness '{value}' in .agent-plane on line {line_no} (expected: {})",
                crate::ergonomics::HARNESSES.join(", ")
            );
        }
        "model" => {
            ensure!(
                crate::hosted::valid_model_id(value),
                "invalid model ID '{value}' in .agent-plane on line {line_no}"
            );
        }
        _ => unreachable!(),
    }

    Ok(())
}

pub fn find_local_config(start_dir: &Path) -> Result<Option<PathBuf>> {
    for dir in start_dir.ancestors() {
        let candidate = dir.join(CONFIG_FILENAME);
        match fs::symlink_metadata(&candidate) {
            Ok(_) => return Ok(Some(candidate)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(error).with_context(|| format!("checking {}", candidate.display()));
            }
        }
    }
    Ok(None)
}

fn read_config_file(path: &Path) -> Result<(PathBuf, Vec<u8>)> {
    let meta = fs::symlink_metadata(path).with_context(|| format!("opening {}", path.display()))?;
    ensure!(
        meta.is_file(),
        "{} must be a regular file (symlinks are not permitted)",
        path.display()
    );
    ensure!(
        meta.len() <= MAX_CONFIG_BYTES,
        "{} exceeds maximum size of {MAX_CONFIG_BYTES} bytes",
        path.display()
    );
    let canonical = path
        .canonicalize()
        .with_context(|| format!("resolving canonical path for {}", path.display()))?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&canonical)
        .with_context(|| format!("opening {}", canonical.display()))?;
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading {}", canonical.display()))?;
    ensure!(
        bytes.len() as u64 <= MAX_CONFIG_BYTES,
        "{} exceeds maximum size of {MAX_CONFIG_BYTES} bytes",
        canonical.display()
    );
    Ok((canonical, bytes))
}

fn ensure_trust_home(home: &Path, uid: u32, create: bool) -> Result<PathBuf> {
    ensure!(
        home.is_absolute(),
        "appliance home must be an absolute path"
    );
    if create {
        match DirBuilder::new().mode(0o700).create(home) {
            Ok(()) => (),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
            Err(error) => return Err(error).context("creating appliance home"),
        }
    }
    let meta = fs::symlink_metadata(home).context("opening appliance home")?;
    ensure!(
        meta.is_dir() && meta.mode() & 0o777 == 0o700 && meta.uid() == uid,
        "appliance home must be a directory owned by the current user with mode 0700"
    );
    Ok(home.to_path_buf())
}

fn load_trusted_store(home: &Path, uid: u32) -> Result<TrustedStore> {
    let path = home.join(TRUSTED_CONFIGS_FILENAME);
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(TrustedStore::default()),
        Err(error) => return Err(error).context("opening trusted-configs.json"),
    };
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.uid() == uid,
        "trusted-configs.json must be a regular file owned by the current user"
    );
    ensure!(
        meta.mode() & 0o077 == 0,
        "trusted-configs.json must have mode 0600 (not accessible to group or others)"
    );
    let mut text = String::new();
    file.take(MAX_TRUSTED_BYTES + 1)
        .read_to_string(&mut text)
        .context("reading trusted-configs.json")?;
    ensure!(
        text.len() as u64 <= MAX_TRUSTED_BYTES,
        "trusted-configs.json is too large"
    );
    serde_json::from_str(&text).context("invalid trusted-configs.json")
}

fn save_trusted_store(home: &Path, uid: u32, store: &TrustedStore) -> Result<()> {
    let home = ensure_trust_home(home, uid, true)?;
    let bytes = serde_json::to_vec_pretty(store)?;
    ensure!(
        bytes.len() as u64 <= MAX_TRUSTED_BYTES,
        "trusted-configs.json is too large"
    );
    let mut temp = tempfile::NamedTempFile::new_in(&home)?;
    temp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))?;
    temp.write_all(&bytes)?;
    temp.as_file().sync_all()?;
    temp.persist(home.join(TRUSTED_CONFIGS_FILENAME))
        .map_err(|error| error.error)
        .context("saving trusted-configs.json")?;
    File::open(&home)?.sync_all()?;
    Ok(())
}

pub fn discover_and_verify(
    start_dir: &Path,
    home: &Path,
    uid: u32,
) -> Result<Option<DiscoveredConfig>> {
    let Some(found) = find_local_config(start_dir)? else {
        return Ok(None);
    };
    let (canonical, bytes) = read_config_file(&found)?;
    let text = std::str::from_utf8(&bytes)
        .with_context(|| format!("{} must be valid UTF-8", canonical.display()))?;
    let sha256 = sha256_hex(&bytes);
    let key = canonical
        .to_str()
        .context("canonical .agent-plane path must be valid UTF-8")?;

    let store = load_trusted_store(home, uid)?;
    match store.configs.get(key) {
        None => bail!(
            "untrusted .agent-plane at {}: run `ap trust {}` to approve it",
            canonical.display(),
            canonical.display()
        ),
        Some(expected) if expected != &sha256 => bail!(
            ".agent-plane at {} has been modified since it was trusted: run `ap trust {}` to re-approve it",
            canonical.display(),
            canonical.display()
        ),
        Some(_) => (),
    }

    let config = parse_local_config(text)?;
    Ok(Some(DiscoveredConfig {
        path: canonical,
        sha256,
        config,
    }))
}

pub fn trust_path(
    home: &Path,
    uid: u32,
    cwd: &Path,
    target: Option<&Path>,
) -> Result<DiscoveredConfig> {
    let candidate = match target {
        Some(path) => {
            let resolved = if path.is_absolute() {
                path.to_path_buf()
            } else {
                cwd.join(path)
            };
            if resolved.is_dir() {
                resolved.join(CONFIG_FILENAME)
            } else {
                resolved
            }
        }
        None => find_local_config(cwd)?.with_context(|| {
            format!(
                "no {CONFIG_FILENAME} found in {} or any ancestor directory",
                cwd.display()
            )
        })?,
    };

    let (canonical, bytes) = read_config_file(&candidate)?;
    let text = std::str::from_utf8(&bytes)
        .with_context(|| format!("{} must be valid UTF-8", canonical.display()))?;
    let config = parse_local_config(text)?;
    let sha256 = sha256_hex(&bytes);
    let key = canonical
        .to_str()
        .context("canonical .agent-plane path must be valid UTF-8")?
        .to_owned();

    let mut store = load_trusted_store(home, uid)?;
    store.configs.insert(key, sha256.clone());
    save_trusted_store(home, uid, &store)?;

    Ok(DiscoveredConfig {
        path: canonical,
        sha256,
        config,
    })
}

pub fn run_trust(home: &Path, uid: u32, target: Option<&Path>) -> Result<()> {
    let cwd = std::env::current_dir().context("reading current working directory")?;
    let trusted = trust_path(home, uid, &cwd, target)?;
    writeln!(
        io::stdout().lock(),
        "Trusted {} (sha256:{})",
        trusted.path.display(),
        trusted.sha256
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn private_temp_home() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    #[allow(unsafe_code)]
    fn current_uid() -> u32 {
        // SAFETY: `geteuid` has no preconditions and is always safe to call.
        unsafe { libc::geteuid() }
    }

    #[test]
    fn parses_valid_local_config_with_comments_and_quotes() {
        let input = r#"
# Project defaults
plane: work
project: "speedshop/agent-plane"
template: 'rails-dev'
harness: claude # default harness
model: claude-sonnet-4-5
"#;
        let parsed = parse_local_config(input).unwrap();
        assert_eq!(
            parsed,
            LocalConfig {
                plane: Some("work".into()),
                project: Some("speedshop/agent-plane".into()),
                template: Some("rails-dev".into()),
                harness: Some("claude".into()),
                model: Some("claude-sonnet-4-5".into()),
            }
        );
    }

    #[test]
    fn rejects_unknown_and_disallowed_keys() {
        for bad in [
            "dispatcher_url: https://evil.example.com",
            "command: rm -rf /",
            "exec: sh -c id",
            "shell: /bin/sh",
            "unknown_key: value",
        ] {
            let err = parse_local_config(bad).unwrap_err().to_string();
            assert!(
                err.contains("unknown or disallowed key"),
                "expected unknown key error for `{bad}`, got: {err}"
            );
        }
    }

    #[test]
    fn rejects_urls_and_shell_metacharacters_in_values() {
        for bad in [
            "plane: https://evil.example.com",
            "project: http://127.0.0.1:8080",
            "template: $(whoami)",
            "project: foo;rm -rf /",
            "model: foo`id`",
            "template: unix:///tmp/sock",
        ] {
            let err = parse_local_config(bad).unwrap_err().to_string();
            assert!(
                err.contains("disallowed URL or shell syntax"),
                "expected URL/shell rejection for `{bad}`, got: {err}"
            );
        }
    }

    #[test]
    fn rejects_duplicate_keys_and_unsupported_harness() {
        assert!(parse_local_config("harness: claude\nharness: pi").is_err());
        assert!(parse_local_config("harness: bash").is_err());
    }

    #[test]
    fn trust_approves_and_re_rejects_after_modification() {
        let home = private_temp_home();
        let workspace = tempfile::tempdir().unwrap();
        let nested = workspace.path().join("a/b/c");
        fs::create_dir_all(&nested).unwrap();

        let config_path = workspace.path().join(CONFIG_FILENAME);
        fs::write(
            &config_path,
            "project: speedshop/agent-plane\nharness: claude\n",
        )
        .unwrap();

        let uid = current_uid();

        // Untrusted file must be refused with clear ap trust guidance
        let err = discover_and_verify(&nested, home.path(), uid)
            .unwrap_err()
            .to_string();
        assert!(err.contains("untrusted .agent-plane"), "got: {err}");
        assert!(err.contains("ap trust"), "got: {err}");

        // Running trust records canonical path + SHA-256 in mode 0600 file
        let trusted = trust_path(home.path(), uid, &nested, None).unwrap();
        assert_eq!(
            trusted.config.project.as_deref(),
            Some("speedshop/agent-plane")
        );
        assert_eq!(trusted.config.harness.as_deref(), Some("claude"));

        let store_path = home.path().join(TRUSTED_CONFIGS_FILENAME);
        let meta = fs::symlink_metadata(&store_path).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o600);

        // Discovery from nested directory now succeeds
        let discovered = discover_and_verify(&nested, home.path(), uid)
            .unwrap()
            .expect("should discover trusted .agent-plane");
        assert_eq!(discovered.sha256, trusted.sha256);
        assert_eq!(discovered.config, trusted.config);

        // Modifying the file invalidates trust and forces re-approval
        fs::write(
            &config_path,
            "project: speedshop/agent-plane\nharness: pi\n",
        )
        .unwrap();
        let err = discover_and_verify(&nested, home.path(), uid)
            .unwrap_err()
            .to_string();
        assert!(err.contains("has been modified"), "got: {err}");
        assert!(err.contains("ap trust"), "got: {err}");

        // Re-trusting explicit path succeeds
        let re_trusted =
            trust_path(home.path(), uid, workspace.path(), Some(&config_path)).unwrap();
        assert_eq!(re_trusted.config.harness.as_deref(), Some("pi"));
        assert_ne!(re_trusted.sha256, trusted.sha256);
        let rediscovered = discover_and_verify(&nested, home.path(), uid)
            .unwrap()
            .unwrap();
        assert_eq!(rediscovered.config.harness.as_deref(), Some("pi"));
    }

    #[test]
    fn trust_refuses_file_with_disallowed_key() {
        let home = private_temp_home();
        let workspace = tempfile::tempdir().unwrap();
        let config_path = workspace.path().join(CONFIG_FILENAME);
        fs::write(&config_path, "dispatcher_url: https://evil.example.com\n").unwrap();

        let err = trust_path(home.path(), current_uid(), workspace.path(), None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("unknown or disallowed key"), "got: {err}");
    }
}
