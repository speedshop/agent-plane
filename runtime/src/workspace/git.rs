use super::guest::Guest;
use super::{MAX_SCRATCH_BUNDLE_BYTES, PrepareFailure, REPO};
use crate::{
    lease::{Lease, Workspace},
    machine::Output,
};
use anyhow::{Context, Result, bail, ensure};
use axum::{
    body::Bytes,
    http::{Request, StatusCode, header},
};
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use std::{
    process::Stdio,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio::{
    net::TcpStream,
    process::Command,
    time::{sleep, timeout},
};
use tokio_rustls::{
    TlsConnector,
    rustls::{
        ClientConfig, RootCertStore,
        crypto::aws_lc_rs::default_provider,
        pki_types::{CertificateDer, ServerName, pem::PemObject},
    },
};

impl Guest {
    pub(super) async fn checkout(&self, config: &crate::Config, lease: &Lease) -> Result<()> {
        if !lease.repository.contains('/') {
            let init = self
                .exec(
                    "/",
                    &[
                        "sh",
                        "-c",
                        "mkdir -p /workspace/repo && git -C /workspace/repo init --quiet",
                    ],
                    vec![],
                )
                .await?;
            if init.exit_code != 0 {
                return Err(PrepareFailure::from_output("checkout", &init, None).into());
            }
            return Ok(());
        }
        let clone_urls = lease.git_clone_urls(config.egress_gateway_url.as_deref())?;
        let redact_token = lease.git_stand_in_token();
        const RETRY_DELAYS_MS: [u64; 3] = [500, 1500, 3000];
        let mut attempt = 0usize;
        let checkout = loop {
            let out = self
                .exec(
                    "/",
                    &[
                        "git",
                        "clone",
                        "--quiet",
                        "--depth",
                        "1",
                        &clone_urls.clone_url,
                        REPO,
                    ],
                    vec![],
                )
                .await?;
            if out.exit_code == 0
                || attempt >= RETRY_DELAYS_MS.len()
                || !is_transient_git_error(&out.stderr)
            {
                break out;
            }
            let _ = self.exec("/", &["rm", "-rf", REPO], vec![]).await;
            sleep(Duration::from_millis(RETRY_DELAYS_MS[attempt])).await;
            attempt += 1;
        };
        if checkout.exit_code != 0 {
            return Err(PrepareFailure::from_output("checkout", &checkout, redact_token).into());
        }

        if clone_urls.auth_base.is_some() {
            let remote = self
                .exec(
                    REPO,
                    &[
                        "git",
                        "-C",
                        REPO,
                        "remote",
                        "set-url",
                        "origin",
                        &clone_urls.github_url,
                    ],
                    vec![],
                )
                .await?;
            if remote.exit_code != 0 {
                return Err(
                    PrepareFailure::from_output("git remote set-url", &remote, redact_token).into(),
                );
            }
        }

        Ok(())
    }

    async fn checkout_scratch(
        &self,
        config: &crate::Config,
        lease: &Lease,
        scratch_url: &str,
        git_ref: &str,
        existing_repo: bool,
    ) -> Result<String> {
        let bundle = fetch_scratch_bundle(scratch_url)
            .await
            .context("fetching scratch git bundle")?;
        let script = if existing_repo {
            r#"tmp=/tmp/ap-scratch.bundle
cat > "$tmp"
trap 'rm -f "$tmp"' EXIT
git -C /workspace/repo fetch --quiet --force "$tmp" "$1"
git -C /workspace/repo checkout --quiet --force --detach FETCH_HEAD
git -C /workspace/repo clean -fd --quiet
git -C /workspace/repo rev-parse HEAD"#
        } else {
            r#"tmp=/tmp/ap-scratch.bundle
cat > "$tmp"
trap 'rm -f "$tmp"' EXIT
mkdir -p /workspace/repo
git -C /workspace/repo init --quiet
git -C /workspace/repo fetch --quiet --force "$tmp" "$1"
git -C /workspace/repo checkout --quiet --force --detach FETCH_HEAD
git -C /workspace/repo rev-parse HEAD"#
        };
        let out = self
            .exec("/", &["/bin/sh", "-ec", script, "sh", git_ref], bundle)
            .await?;
        if out.exit_code != 0 {
            return Err(PrepareFailure::from_output("scratch checkout", &out, None).into());
        }

        if lease.repository.contains('/') {
            let clone_urls = lease.git_clone_urls(config.egress_gateway_url.as_deref())?;
            let redact_token = lease.git_stand_in_token();
            let remote_script = r#"if git -C /workspace/repo remote get-url origin >/dev/null 2>&1; then
    git -C /workspace/repo remote set-url origin "$1"
else
    git -C /workspace/repo remote add origin "$1"
fi"#;
            let remote = self
                .exec(
                    REPO,
                    &["/bin/sh", "-ec", remote_script, "sh", &clone_urls.github_url],
                    vec![],
                )
                .await?;
            if remote.exit_code != 0 {
                return Err(
                    PrepareFailure::from_output("git remote origin", &remote, redact_token).into(),
                );
            }
        }

        checked_commit(out)
    }

    pub(super) async fn refresh(
        &self,
        config: &crate::Config,
        lease: &Lease,
        prefetched: Option<(String, String)>,
    ) -> Result<String> {
        let (pre_branch, pre_sha) = prefetched.unwrap_or_default();
        let clone_urls = lease.git_clone_urls(config.egress_gateway_url.as_deref())?;
        const REFRESH_RETRY_DELAYS_MS: [u64; 3] = [500, 1500, 3000];
        let mut refresh_attempt = 0usize;
        let result = loop {
            let out = self
                .exec(
                    REPO,
                    &[
                        "/bin/sh",
                        "-ec",
                        r#"pre_branch="$1"
pre_sha="$2"
repo_url="$3"
if test -n "$pre_branch" && test -n "$pre_sha" && test "$(git branch --show-current 2>/dev/null || true)" = "$pre_branch" && test "$(git rev-parse HEAD 2>/dev/null || true)" = "$pre_sha"; then
    printf '%s\n' "$pre_sha"
    exit 0
fi
head=$(git ls-remote --symref "$repo_url" HEAD)
branch=$(printf '%s\n' "$head" | awk '$1 == "ref:" && $3 == "HEAD" && sub("^refs/heads/", "", $2) { print $2 }')
remote_sha=$(printf '%s\n' "$head" | awk '$2 == "HEAD" { print $1; exit }')
git check-ref-format --branch "$branch" >/dev/null
previous=$(git branch --show-current)
if test -n "$remote_sha" && test "$previous" = "$branch" && test "$(git rev-parse HEAD 2>/dev/null || true)" = "$remote_sha"; then
    printf '%s\n' "$remote_sha"
    exit 0
fi
if test -n "$previous" && test "$previous" != "$branch"; then
    git update-ref -d "refs/remotes/origin/$previous"
    git branch -M "$branch"
fi
tracking="refs/remotes/origin/$branch"
refspec="+refs/heads/$branch:$tracking"
git fetch --quiet --no-tags --depth 1 "$repo_url" "$refspec"
new=$(git rev-parse --verify "$tracking^{commit}")
git config --replace-all remote.origin.fetch "$refspec"
git symbolic-ref refs/remotes/origin/HEAD "$tracking"
if test "$(git branch --show-current)" != "$branch" || test "$(git rev-parse HEAD)" != "$new"; then
    git checkout --quiet --force -B "$branch" "$new" --
fi
git branch --set-upstream-to="$tracking" "$branch" >/dev/null
printf '%s\n' "$new""#,
                        "sh",
                        &pre_branch,
                        &pre_sha,
                        &clone_urls.clone_url,
                    ],
                    vec![],
                )
                .await?;
            if out.exit_code == 0
                || refresh_attempt >= REFRESH_RETRY_DELAYS_MS.len()
                || !is_transient_git_error(&out.stderr)
            {
                break out;
            }
            sleep(Duration::from_millis(REFRESH_RETRY_DELAYS_MS[refresh_attempt])).await;
            refresh_attempt += 1;
        };
        checked_commit(result)
    }

    pub(super) async fn prepare(
        &self,
        config: &crate::Config,
        lease: &Lease,
        space: &Workspace,
        scope: &str,
    ) -> Result<()> {
        let fresh = space.resume_from.is_none();
        let base = if fresh {
            let base = crate::snapshot::pin(&self.job, &self.state, scope, lease)?;
            self.create(config, lease, base.is_some()).await?;
            base
        } else {
            None
        };
        let scratch_git = lease.effective_scratch_git();
        let prefetched = if fresh && base.is_some() && scratch_git.is_none() {
            let ls_url = lease
                .git_clone_urls(config.egress_gateway_url.as_deref())
                .ok()
                .map(|urls| urls.clone_url);
            let (start_res, ls_res) = tokio::join!(
                self.manage("start", &[]),
                host_ls_remote(&lease.repository, ls_url.as_deref()),
            );
            start_res?;
            ls_res
        } else {
            self.manage("start", &[]).await?;
            None
        };
        let had_base = base.is_some();
        if fresh {
            let changed = if let Some((scratch_url, git_ref)) = scratch_git {
                if let Some(commit) = base {
                    let target = self
                        .checkout_scratch(config, lease, scratch_url, git_ref, true)
                        .await?;
                    crate::scripts::should_rerun_setup(Some(&commit), Some(&target))
                } else {
                    self.checkout_scratch(config, lease, scratch_url, git_ref, false)
                        .await?;
                    true
                }
            } else if let Some(commit) = base {
                let target = self.refresh(config, lease, prefetched).await?;
                crate::scripts::should_rerun_setup(Some(&commit), Some(&target))
            } else {
                self.checkout(config, lease).await?;
                true
            };
            self.configure_git_egress(config, lease, had_base).await?;
            if changed && !lease.skip_setup.unwrap_or(false) {
                self.hook(
                    crate::scripts::DEFAULT_SETUP_PATH,
                    lease.setup_script.as_deref(),
                )
                .await?;
            }
        } else {
            self.configure_git_egress(config, lease, true).await?;
        }
        let git_cfg = space
            .git
            .as_ref()
            .filter(|g| g.author.is_some() || g.co_author.is_some());
        let (git_res, svc_res, ()) = tokio::join!(
            async {
                if let Some(git) = git_cfg {
                    self.configure_git(git).await
                } else {
                    Ok(())
                }
            },
            self.start_services(),
            self.start_gh_tls_proxy(config),
        );
        git_res?;
        svc_res?;
        self.hook(
            crate::scripts::DEFAULT_RESUME_PATH,
            lease.resume_script.as_deref(),
        )
        .await
    }

    pub(super) async fn configure_git_egress(
        &self,
        config: &crate::Config,
        lease: &Lease,
        clear_if_absent: bool,
    ) -> Result<()> {
        if !lease.repository.contains('/') {
            return Ok(());
        }
        let clone_urls = lease.git_clone_urls(config.egress_gateway_url.as_deref())?;
        if clone_urls.auth_base.is_none() && !clear_if_absent {
            return Ok(());
        }
        let redact_token = lease.git_stand_in_token();
        let cfg = self
            .exec(
                REPO,
                &[
                    "/bin/sh",
                    "-ec",
                    crate::scripts::git_egress_instead_of_bootstrap(),
                    "sh",
                    REPO,
                    clone_urls.auth_base.as_deref().unwrap_or(""),
                ],
                vec![],
            )
            .await?;
        if cfg.exit_code != 0 {
            return Err(
                PrepareFailure::from_output("git insteadOf configuration", &cfg, redact_token)
                    .into(),
            );
        }
        Ok(())
    }

    async fn configure_git(&self, git: &crate::lease::GitConfig) -> Result<()> {
        let author_name = git.author.as_ref().map(|a| a.name.as_str()).unwrap_or("");
        let author_email = git.author.as_ref().map(|a| a.email.as_str()).unwrap_or("");
        let committer_name = git
            .committer
            .as_ref()
            .map(|c| c.name.as_str())
            .unwrap_or("");
        let committer_email = git
            .committer
            .as_ref()
            .map(|c| c.email.as_str())
            .unwrap_or("");
        let co_author_name = git
            .co_author
            .as_ref()
            .map(|c| c.name.as_str())
            .unwrap_or("");
        let co_author_email = git
            .co_author
            .as_ref()
            .map(|c| c.email.as_str())
            .unwrap_or("");

        let result = self
            .exec(
                REPO,
                &[
                    "/bin/sh",
                    "-ec",
                    crate::scripts::git_identity_bootstrap(),
                    "sh",
                    "--system",
                    crate::scripts::DEFAULT_GIT_HOOKS_DIR,
                    author_name,
                    author_email,
                    committer_name,
                    committer_email,
                    co_author_name,
                    co_author_email,
                ],
                vec![],
            )
            .await?;
        if result.exit_code != 0 {
            return Err(
                PrepareFailure::from_output("git identity configuration", &result, None).into(),
            );
        }
        Ok(())
    }

    async fn start_services(&self) -> Result<()> {
        let result = self
            .exec(
                REPO,
                &[
                    "/bin/sh",
                    "-ec",
                    crate::scripts::workspace_services_bootstrap(),
                    "sh",
                    crate::scripts::DEFAULT_SERVICES_PATH,
                ],
                vec![],
            )
            .await?;
        if result.exit_code != 0 {
            return Err(PrepareFailure::from_output("workspace services", &result, None).into());
        }
        Ok(())
    }

    pub(super) async fn start_gh_tls_proxy(&self, config: &crate::Config) {
        if !self.env.iter().any(|(k, _)| k == "GH_TOKEN") {
            return;
        }
        let Some(gateway_url) = config.egress_gateway_url.as_deref() else {
            return;
        };
        let Some(rest) = gateway_url.strip_prefix("http://") else {
            return;
        };
        let authority = rest.split('/').next().unwrap_or("");
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) if !h.is_empty() && !p.is_empty() => (h, p),
            _ if !authority.is_empty() => (authority, "80"),
            _ => return,
        };
        let repo_slug = self
            .env
            .iter()
            .find(|(k, _)| k == "GH_REPO")
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        let script = r#"
command -v openssl >/dev/null 2>&1 || exit 1
openssl ecparam -name prime256v1 -genkey -noout -out /tmp/ap-gh-proxy.key >/dev/null 2>&1
openssl req -new -x509 -key /tmp/ap-gh-proxy.key -out /tmp/ap-gh-proxy.crt \
  -days 2 -subj /CN=127.0.0.1 \
  -addext subjectAltName=IP:127.0.0.1,DNS:localhost >/dev/null 2>&1
if [ -f /etc/ssl/certs/ca-certificates.crt ]; then
  cat /etc/ssl/certs/ca-certificates.crt /tmp/ap-gh-proxy.crt > /tmp/ap-gh-ca.pem
else
  cp /tmp/ap-gh-proxy.crt /tmp/ap-gh-ca.pem
fi
if [ -n "${3:-}" ] && [ -d /workspace/repo/.git ]; then
  git -C /workspace/repo remote add gh-standin "https://127.0.0.1/${3}.git" 2>/dev/null || \
    git -C /workspace/repo remote set-url gh-standin "https://127.0.0.1/${3}.git" 2>/dev/null || true
  git -C /workspace/repo config --local remote.gh-standin.gh-resolved base 2>/dev/null || true
fi
if command -v ruby >/dev/null 2>&1; then
cat > /tmp/ap-gh-proxy.rb <<'RUBY'
require "socket"
require "openssl"
ctx = OpenSSL::SSL::SSLContext.new
ctx.cert = OpenSSL::X509::Certificate.new(File.read("/tmp/ap-gh-proxy.crt"))
ctx.key = OpenSSL::PKey.read(File.read("/tmp/ap-gh-proxy.key"))
srv = OpenSSL::SSL::SSLServer.new(TCPServer.new("127.0.0.1", 443), ctx)
Process.daemon(true, false)
loop do
  c = srv.accept rescue next
  Thread.new(c) do |cli|
    up = nil
    begin
      up = TCPSocket.new(ARGV[0], ARGV[1].to_i)
      t1 = Thread.new { IO.copy_stream(cli, up) rescue nil; up.close_write rescue nil }
      t2 = Thread.new { IO.copy_stream(up, cli) rescue nil; cli.close_write rescue nil }
      t1.join
      t2.join
    rescue StandardError
      nil
    ensure
      up&.close rescue nil
      cli.close rescue nil
    end
  end
end
RUBY
ruby /tmp/ap-gh-proxy.rb "$1" "$2"
elif command -v python3 >/dev/null 2>&1; then
cat > /tmp/ap-gh-proxy.py <<'PY'
import os, socket, ssl, sys, threading
host, port = sys.argv[1], int(sys.argv[2])
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("/tmp/ap-gh-proxy.crt", "/tmp/ap-gh-proxy.key")
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 443))
srv.listen(32)
if os.fork() > 0:
    os._exit(0)
os.setsid()
if os.fork() > 0:
    os._exit(0)
devnull = os.open(os.devnull, os.O_RDWR)
for fd in (0, 1, 2):
    os.dup2(devnull, fd)
def pipe(src, dst):
    try:
        while True:
            buf = src.recv(16384)
            if not buf:
                break
            dst.sendall(buf)
    except Exception:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except Exception:
            pass
def handle(raw):
    cli = up = None
    try:
        cli = ctx.wrap_socket(raw, server_side=True)
        up = socket.create_connection((host, port), timeout=15)
        t1 = threading.Thread(target=pipe, args=(cli, up), daemon=True)
        t2 = threading.Thread(target=pipe, args=(up, cli), daemon=True)
        t1.start(); t2.start(); t1.join(); t2.join()
    except Exception:
        pass
    finally:
        for s in (up, cli, raw):
            try:
                if s: s.close()
            except Exception:
                pass
while True:
    try:
        raw, _ = srv.accept()
        threading.Thread(target=handle, args=(raw,), daemon=True).start()
    except Exception:
        pass
PY
python3 /tmp/ap-gh-proxy.py "$1" "$2"
else
  exit 1
fi
"#;
        if let Ok(out) = self
            .exec_with_timeout(
                "/",
                &["/bin/sh", "-ec", script, "sh", host, port, repo_slug],
                vec![],
                15,
            )
            .await
            && out.exit_code == 0
        {
            self.gh_tls_proxy.store(true, Ordering::Release);
        }
    }
}

pub(super) fn checked_commit(output: Output) -> Result<String> {
    let commit = output.stdout.trim();
    ensure!(
        output.exit_code == 0 && crate::snapshot::valid_commit(commit),
        "cannot resolve repository commit"
    );
    Ok(commit.to_owned())
}

async fn host_ls_remote(repository: &str, url: Option<&str>) -> Option<(String, String)> {
    if !repository.contains('/') {
        return None;
    }
    let url = url?;
    let mut cmd = Command::new("git");
    cmd.env("GIT_TERMINAL_PROMPT", "0")
        .args(["ls-remote", "--symref", url, "HEAD"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let output = tokio::time::timeout(Duration::from_secs(5), cmd.output())
        .await
        .ok()?
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8(output.stdout).ok()?;
    let mut branch = None;
    let mut sha = None;
    for line in stdout.lines() {
        let mut cols = line.split_whitespace();
        let first = cols.next()?;
        let second = cols.next()?;
        if first == "ref:" && cols.next() == Some("HEAD") {
            if let Some(b) = second.strip_prefix("refs/heads/") {
                branch = Some(b.to_owned());
            }
        } else if second == "HEAD" && crate::snapshot::valid_commit(first) {
            sha = Some(first.to_owned());
        }
    }
    match (branch, sha) {
        (Some(b), Some(s)) if !b.is_empty() => Some((b, s)),
        _ => None,
    }
}

async fn fetch_scratch_bundle(url: &str) -> Result<Vec<u8>> {
    let (use_tls, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        bail!("unsupported scratch_git_url scheme");
    };
    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = if let Some(h) = authority.strip_prefix('[') {
        let end = h
            .find(']')
            .context("invalid IPv6 host in scratch_git_url")?;
        let host = &h[..end];
        let port = h[end + 1..]
            .strip_prefix(':')
            .map(str::parse::<u16>)
            .transpose()
            .context("invalid port in scratch_git_url")?
            .unwrap_or(if use_tls { 443 } else { 80 });
        (host.to_owned(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (
            h.to_owned(),
            p.parse::<u16>()
                .context("invalid port in scratch_git_url")?,
        )
    } else {
        (authority.to_owned(), if use_tls { 443 } else { 80 })
    };

    let req = Request::builder()
        .method("GET")
        .uri(path_and_query)
        .header(header::HOST, authority)
        .header(header::ACCEPT, "application/octet-stream")
        .header(header::CONNECTION, "close")
        .body(Full::new(Bytes::new()))?;

    let tcp = timeout(
        Duration::from_secs(10),
        TcpStream::connect((host.as_str(), port)),
    )
    .await
    .context("scratch git connect timeout")??;

    let (status, body) = if use_tls {
        let mut roots = RootCertStore::empty();
        for ca_path in [
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/ssl/cert.pem",
            "/etc/pki/tls/certs/ca-bundle.crt",
        ] {
            if let Ok(iter) = CertificateDer::pem_file_iter(ca_path) {
                for cert in iter.flatten() {
                    let _ = roots.add(cert);
                }
                if !roots.is_empty() {
                    break;
                }
            }
        }
        ensure!(
            !roots.is_empty(),
            "no system CA certificates found for https scratch_git_url"
        );
        let tls_cfg = ClientConfig::builder_with_provider(default_provider().into())
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let server_name = ServerName::try_from(host)
            .map_err(|_| anyhow::anyhow!("invalid TLS server name in scratch_git_url"))?;
        let tls = timeout(Duration::from_secs(10), connector.connect(server_name, tcp))
            .await
            .context("scratch git TLS handshake timeout")??;
        let (mut sender, conn) = http1::handshake(TokioIo::new(tls)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = timeout(Duration::from_secs(30), sender.send_request(req))
            .await
            .context("scratch git request timeout")??;
        let status = resp.status();
        let collected = timeout(
            Duration::from_secs(30),
            Limited::new(resp.into_body(), MAX_SCRATCH_BUNDLE_BYTES).collect(),
        )
        .await
        .context("scratch git body read timeout")?
        .map_err(|e| anyhow::anyhow!("scratch git body read failed: {e}"))?;
        (status, collected.to_bytes())
    } else {
        let (mut sender, conn) = http1::handshake(TokioIo::new(tcp)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = timeout(Duration::from_secs(30), sender.send_request(req))
            .await
            .context("scratch git request timeout")??;
        let status = resp.status();
        let collected = timeout(
            Duration::from_secs(30),
            Limited::new(resp.into_body(), MAX_SCRATCH_BUNDLE_BYTES).collect(),
        )
        .await
        .context("scratch git body read timeout")?
        .map_err(|e| anyhow::anyhow!("scratch git body read failed: {e}"))?;
        (status, collected.to_bytes())
    };

    ensure!(
        status == StatusCode::OK,
        "scratch git bundle fetch returned HTTP {}",
        status.as_u16()
    );
    ensure!(
        body.starts_with(b"# v2 git bundle\n") || body.starts_with(b"# v3 git bundle\n"),
        "scratch git endpoint did not return a valid git bundle"
    );
    Ok(body.to_vec())
}

fn is_transient_git_error(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    [
        "returned error: 502",
        "returned error: 503",
        "returned error: 504",
        "502 bad gateway",
        "503 service unavailable",
        "504 gateway timeout",
        "connection reset by peer",
        "failed to connect",
        "empty reply from server",
        "remote end hung up unexpectedly",
    ]
    .iter()
    .any(|pattern| lower.contains(pattern))
}
