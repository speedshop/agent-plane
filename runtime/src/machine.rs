use crate::{engine, lease::Lease};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    path::Path,
    process::Stdio,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    process::Command,
    time::sleep,
};

pub const IMAGE: &str =
    "buildpack-deps@sha256:c1074fbc2283024832adb97a9dab3f7717bbbb49e606cd00ccbfcdcb4ca92c8d";
pub const STORAGE_GIB: u64 = 30;
pub const OVERLAY_GIB: u64 = 2;
const LIMIT: usize = 256 * 1024;
pub const START: &str = r#"cat >/tmp/ap-command
test "$(wc -c </tmp/ap-command)" = "$2"
if test -n "$1"; then
    printf 'ap:guest-ready\n' >&2
    ap_clone_attempt=0
    while :; do
        ap_clone_err=$(mktemp)
        if git clone --quiet --depth 1 "$1" /workspace/repo </dev/null 2>"$ap_clone_err"; then
            rm -f "$ap_clone_err"
            break
        fi
        ap_clone_rc=$?
        if test "$ap_clone_attempt" -ge 3 || ! grep -qiE 'returned error: 50[234]|502 bad gateway|503 service unavailable|504 gateway timeout|connection reset by peer|failed to connect|empty reply from server|remote end hung up unexpectedly' "$ap_clone_err"; then
            cat "$ap_clone_err" >&2
            rm -f "$ap_clone_err"
            exit "$ap_clone_rc"
        fi
        rm -f "$ap_clone_err"
        rm -rf /workspace/repo
        ap_clone_attempt=$((ap_clone_attempt + 1))
        sleep "$ap_clone_attempt"
    done
    cd /workspace/repo
    if test -n "$4"; then
        git config "url.$4/.insteadOf" "https://github.com/"
        git remote set-url origin "$5"
    fi
fi
for hook in "$3" .agents/resume; do
    if test -f "$hook"; then
        "$hook" </dev/null >&2 || {
            status=$?
            echo "$hook failed" >&2
            exit "$status"
        }
    fi
done
if [ -x /bin/bash ]; then
    SHELL=/bin/bash exec /bin/bash /tmp/ap-command </dev/null
fi
exec /bin/sh /tmp/ap-command </dev/null"#;

#[derive(Deserialize, Serialize)]
pub struct Output {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl Output {
    pub fn failure(reason: &str) -> Self {
        Self {
            exit_code: 125,
            stdout: String::new(),
            stderr: reason.to_owned(),
        }
    }
}

pub async fn drain(mut stream: impl AsyncRead + Unpin) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut buf = [0; 8192];
    loop {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            return Ok(bytes);
        }
        let keep = n.min(LIMIT.saturating_sub(bytes.len()));
        bytes.extend_from_slice(&buf[..keep]);
        if keep < n && bytes.len() == LIMIT {
            bytes.extend_from_slice(b"\n[output truncated]\n");
        }
    }
}

pub async fn expiry(deadline: SystemTime) {
    while let Ok(left) = deadline.duration_since(SystemTime::now()) {
        sleep(left.min(Duration::from_millis(250))).await;
    }
}

pub fn command(job: &Path, smolvm: &Path) -> Command {
    let home = engine::State::path(job);
    let entry = job.join(engine::ENTRY);
    let mut command = Command::new(&entry);
    command
        .current_dir(&home)
        .env_clear()
        .env("HOME", &home)
        .env("XDG_CACHE_HOME", home.join(".cache"))
        .env("TMPDIR", home.join("tmp"))
        .env("PATH", engine::SYSTEM_PATH)
        .env("SMOLVM_BOOT_BINARY", &entry)
        .env("SMOLVM_IMAGE_SEEDS", "0")
        .env("AP_RUNTIME_SMOLVM", smolvm)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    command
}

pub async fn run(job: &Path, config: &crate::Config, lease: Lease) -> Result<Output> {
    ensure!(
        !lease.requires_standalone(),
        "lease requires workspace::standalone and cannot run via machine::run"
    );
    let image = config.sandbox_image()?;
    let command = lease.command.as_deref().context("missing command")?;
    let deadline = UNIX_EPOCH + Duration::from_secs(lease.exp);
    let seconds = deadline.duration_since(SystemTime::now())?.as_secs();
    ensure!(seconds > 0, "lease too short to start");
    let mut args = vec![
        "machine".to_owned(),
        "run".to_owned(),
        "--image".to_owned(),
        image,
    ];
    args.extend(crate::lease::network_args(
        lease.network.as_ref(),
        config.egress_gateway_url.as_deref(),
    ));
    let clone_urls = lease.git_clone_urls(config.egress_gateway_url.as_deref())?;
    let redact_token = lease.git_stand_in_token().map(str::to_owned);
    for (key, value) in lease.git_stand_in_env(config.egress_gateway_url.as_deref()) {
        args.push("-e".to_owned());
        args.push(format!("{key}={value}"));
    }
    args.extend([
        "--storage".to_owned(),
        STORAGE_GIB.to_string(),
        "--overlay".to_owned(),
        OVERLAY_GIB.to_string(),
        "--cpus".to_owned(),
        lease.cpus.to_string(),
        "--mem".to_owned(),
        lease.memory_mib.to_string(),
        "--timeout".to_owned(),
        format!("{seconds}s"),
        "-i".to_owned(),
        "--".to_owned(),
        "/bin/sh".to_owned(),
        "-ec".to_owned(),
        START.to_owned(),
        "sh".to_owned(),
        clone_urls.clone_url,
        command.len().to_string(),
        ".agents/setup".to_owned(),
        clone_urls.auth_base.unwrap_or_default(),
        clone_urls.github_url,
    ]);
    let oom_baseline = crate::cgroup::OomBaseline::capture();
    let mut child = self::command(job, &config.smolvm).args(&args).spawn()?;

    let mut input = child.stdin.take().context("missing stdin")?;
    let output = child.stdout.take().context("missing stdout")?;
    let errors = child.stderr.take().context("missing stderr")?;
    let send = async move { input.write_all(command.as_bytes()).await };
    let finish = async { tokio::join!(child.wait(), send, drain(output), drain(errors)) };
    tokio::select! {
        biased;
        _ = expiry(deadline) => Ok(Output::failure("compute lease expired")),
        (status, sent, stdout, stderr) = finish => {
            let status = status?;
            if SystemTime::now() >= deadline {
                return Ok(Output::failure("compute lease expired"));
            }
            let stderr = stderr?;
            let text = String::from_utf8_lossy(&stderr);
            let oom_killed = oom_baseline
                .as_ref()
                .is_some_and(crate::cgroup::OomBaseline::oom_killed);
            let Some((_, guest_errors)) = text.split_once("ap:guest-ready\n") else {
                if oom_killed {
                    return Ok(Output::failure(&crate::cgroup::oom_message(
                        lease.memory_mib,
                    )));
                }
                return Ok(Output::failure("sandbox failed to start"));
            };
            sent?;
            let redact = |s: String| match redact_token.as_deref() {
                Some(tok) if !tok.is_empty() => s.replace(tok, "[REDACTED]"),
                _ => s,
            };
            let mut final_stderr = redact(guest_errors.to_owned());
            if !status.success() && oom_killed {
                let note = crate::cgroup::oom_message(lease.memory_mib);
                if !final_stderr.is_empty() && !final_stderr.ends_with('\n') {
                    final_stderr.push('\n');
                }
                final_stderr.push_str(&note);
            }
            Ok(Output {
                exit_code: status.code().unwrap_or(125),
                stdout: redact(String::from_utf8_lossy(&stdout?).into_owned()),
                stderr: final_stderr,
            })
        }
    }
}
