use crate::{
    command,
    hosted::{BROKER_HOST_KEY, Hosted},
    inference::GATEWAY_SOCKET,
    preview_install::{PREVIEW_SOCKET, RuntimePreview},
};
use anyhow::{Context, Result, bail, ensure};
use ed25519_dalek::{VerifyingKey, pkcs8::DecodePublicKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{MetadataExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::Path,
    process::{Child, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;

pub const RUNTIME_ONLY: &str = "runtime-only";

pub fn install_runtime(home: &Path, root: &Path) -> Result<()> {
    ensure!(
        fs::read_dir(home)?.next().is_none(),
        "installation requires an empty appliance home"
    );
    let stage = tempfile::tempdir_in(home)?;
    fs::create_dir(stage.path().join("tmp"))?;
    crate::install::Release::host()?.install_runtime(stage.path())?;
    fs::write(stage.path().join(RUNTIME_ONLY), b"1")?;
    fs::rename(stage.path(), root)?;
    println!("runtime installed; supervise ap start as this user");
    Ok(())
}

pub fn manage_runtime(root: &Path, action: crate::Action<'_>, lock: File) -> Result<()> {
    use crate::{Action, services::Services};
    use std::os::unix::process::CommandExt;
    let meta = fs::symlink_metadata(root)?;
    #[allow(unsafe_code)]
    // SAFETY: `geteuid` has no preconditions and is always safe to call.
    let euid = unsafe { libc::geteuid() };
    ensure!(
        meta.is_dir()
            && meta.mode() & 0o777 == 0o700
            && meta.uid() == euid
            && !root.join("agent.json").try_exists()?
            && !root.join(crate::existing::CONFIG).try_exists()?
            && fs::read(root.join(RUNTIME_ONLY))? == b"1",
        "invalid runtime-only installation"
    );
    if matches!(action, Action::Start) {
        drop(lock);
        while !root.join("services").try_exists()? {
            thread::sleep(Duration::from_millis(250));
        }
        Services::load(root)?
            .context("missing worker services")?
            .require_worker()?;
        let dir = root.join("services");
        return Err(command(root, dir.join("ap-runtime"))
            .arg(dir.join("runtime"))
            .exec())
        .context("starting restricted runtime");
    }
    let services = Services::load(root)?;
    if let Some(s) = &services {
        s.require_worker()?;
    }
    match action {
        Action::Worker(bundle) => {
            let enrollment = Enrollment::receive()?;
            if let Some(s) = services {
                s.verify_worker(&enrollment)?;
            } else {
                Services::worker(root, bundle, enrollment)?;
            }
            Ok(())
        }
        Action::Status => services.context("worker not enrolled")?.status(),
        Action::Upgrade(role, bundle) => services
            .context("worker not enrolled")?
            .upgrade_compute(role, bundle),
        _ => bail!(
            "runtime-only worker: supervise ap start externally; stop it through its supervisor"
        ),
    }
}

pub const STREAMLOCAL_PROBE: &str = "worker-streamlocal-probe";
const PROBE_PREFIX: &str = ".ap-ssh-";
const PROBE_RANDOM_LEN: usize = 12;
const PROBE_SOCKET: &str = "socket";
const SSH_PROBE_TIMEOUT: Duration = Duration::from_secs(25);
const SSH_POLL: Duration = Duration::from_millis(100);

fn stale_probe(home: &Path) -> Result<tempfile::TempDir> {
    let probe = tempfile::Builder::new()
        .prefix(PROBE_PREFIX)
        .rand_bytes(PROBE_RANDOM_LEN)
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(home)?;
    drop(UnixListener::bind(probe.path().join(PROBE_SOCKET))?);
    Ok(probe)
}

pub fn serve_streamlocal_probe(home: &Path) -> Result<()> {
    let probe = stale_probe(home)?;
    let name = probe
        .path()
        .file_name()
        .and_then(|s| s.to_str())
        .context("invalid probe directory name")?;
    {
        let mut output = io::stdout().lock();
        writeln!(output, "{name}")?;
        output.flush()?;
    }
    let mut input = io::stdin().lock();
    let mut fd = libc::pollfd {
        fd: input.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    #[allow(unsafe_code)]
    // SAFETY: `fd` is a valid single-element `pollfd` struct matching `nfds = 1`.
    match unsafe { libc::poll(&mut fd, 1, 60_000) } {
        -1 => return Err(io::Error::last_os_error()).context("waiting for probe cleanup"),
        0 => bail!("timed out waiting for probe cleanup"),
        _ => ensure!(input.read(&mut [0])? == 0, "unexpected probe input"),
    }
    probe.close().context("removing worker socket probe")
}

fn probe_name(ready: &str) -> Result<Option<&str>> {
    let Some(name) = ready.strip_suffix('\n') else {
        return Ok(None);
    };
    ensure!(
        name.strip_prefix(PROBE_PREFIX).is_some_and(|suffix| {
            suffix.len() == PROBE_RANDOM_LEN && suffix.bytes().all(|b| b.is_ascii_alphanumeric())
        }),
        "invalid worker socket probe reply"
    );
    Ok(Some(name))
}

fn wait_ssh(ssh: &mut Child, timeout: Duration, operation: &str) -> Result<ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = ssh.try_wait()? {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            ssh.kill()?;
            ssh.wait()?;
            bail!("{operation} timed out");
        }
        thread::sleep(SSH_POLL);
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Worker {
    host: String,
    port: u16,
    user: String,
    identity: String,
    known_hosts: String,
    ap: String,
    home: String,
    bundle: String,
}

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Enrollment {
    pub host_id: Uuid,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub nomad: bool,
    pub broker: String,
    pub token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hosted: Option<Hosted>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview: Option<RuntimePreview>,
}

impl Enrollment {
    pub fn receive() -> Result<Self> {
        let input = io::stdin().lock();
        let mut bytes = Vec::new();
        input.take(4097).read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= 4096, "enrollment too large");
        Self::decode(&bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let enrollment: Self = serde_json::from_slice(bytes)?;
        VerifyingKey::from_public_key_pem(&enrollment.broker)?;
        ensure!(
            enrollment.token.len() == 64 && enrollment.token.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid enrollment token"
        );
        if let Some(hosted) = &enrollment.hosted {
            hosted.validate()?;
        }
        if let Some(preview) = &enrollment.preview {
            preview
                .validate()
                .context("invalid worker preview identity")?;
        }
        Ok(enrollment)
    }

    pub fn load(dir: &Path, hosted_key_path: &str) -> Result<Self> {
        let runtime = dir.join("runtime");
        let config: Value = serde_json::from_slice(&fs::read(runtime.join("runtime.json"))?)?;
        Ok(Self {
            host_id: serde_json::from_value(config["host_id"].clone())?,
            nomad: config
                .get("nomad")
                .map(|v| serde_json::from_value(v.clone()))
                .transpose()?
                .unwrap_or(false),
            broker: fs::read_to_string(runtime.join("broker.pem"))?,
            token: fs::read_to_string(runtime.join("provisioner.token"))?,
            hosted: Hosted::load(dir, hosted_key_path)?,
            preview: RuntimePreview::load(dir)?,
        })
    }
}

impl Worker {
    pub fn ssh() -> &'static str {
        const STANDARD: &str = "/usr/bin/ssh";
        const NIXOS: &str = "/run/current-system/sw/bin/ssh";
        if cfg!(target_os = "linux") && !Path::new(STANDARD).is_file() && Path::new(NIXOS).is_file()
        {
            NIXOS
        } else {
            STANDARD
        }
    }

    pub fn load(path: &Path) -> Result<Self> {
        let worker: Self = serde_json::from_slice(&fs::read(path)?)?;
        worker.validate()?;
        for path in [&worker.known_hosts, &worker.identity] {
            let meta = fs::metadata(path).with_context(|| format!("opening SSH file {path}"))?;
            #[allow(unsafe_code)]
            // SAFETY: `geteuid` has no preconditions and is always safe to call.
            let euid = unsafe { libc::geteuid() };
            ensure!(
                meta.is_file()
                    && meta.len() > 0
                    && meta.mode() & 0o022 == 0
                    && (meta.uid() == euid || meta.uid() == 0),
                "expected trusted SSH file: {path}"
            );
        }
        ensure!(
            fs::metadata(&worker.identity)?.mode() & 0o077 == 0,
            "SSH key must be private"
        );
        Ok(worker)
    }

    pub fn validate(&self) -> Result<()> {
        for field in [&self.host, &self.user] {
            ensure!(
                field
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                    && field
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
                "invalid worker host or user"
            );
        }
        ensure!(self.port > 0, "invalid SSH port");
        for path in [
            &self.home,
            &self.bundle,
            &self.ap,
            &self.identity,
            &self.known_hosts,
        ] {
            ensure!(
                path.starts_with('/')
                    && path
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b)),
                "worker paths must be absolute and contain only letters, digits, /, ., _ or -"
            );
        }
        ensure!(self.remote_socket().len() < 100, "worker home is too long");
        Ok(())
    }

    fn remote_socket(&self) -> String {
        format!("{}/cluster/services/runtime/runtime.sock", self.home)
    }

    fn options(&self) -> Vec<String> {
        let mut options: Vec<String> = [
            "-F",
            "/dev/null",
            "-T",
            "-oBatchMode=yes",
            "-oIdentitiesOnly=yes",
            "-oIdentityAgent=none",
            "-oStrictHostKeyChecking=yes",
            "-oUpdateHostKeys=no",
            "-oGlobalKnownHostsFile=/dev/null",
            "-oConnectTimeout=10",
            "-oServerAliveInterval=10",
            "-oServerAliveCountMax=3",
            "-oForwardAgent=no",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        options.extend([
            format!("-oUserKnownHostsFile={}", self.known_hosts),
            format!("-i{}", self.identity),
            format!("-p{}", self.port),
            format!("-l{}", self.user),
        ]);
        options
    }

    pub fn check_streamlocal_unlink(&self, dir: &Path) -> Result<()> {
        self.probe_streamlocal_unlink(dir).context(
            "worker Unix forwarding check failed; use an updated worker ap and check both SSH forwarding directions, StreamLocalBindUnlink, AllowTcpForwarding and PermitOpen",
        )
    }

    fn probe_streamlocal_unlink(&self, dir: &Path) -> Result<()> {
        let scratch = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in("/tmp")?;
        let control = scratch.path().join("control");
        let ready = scratch.path().join("ready");
        let ssh_path = Self::ssh();
        let mut master = command(dir, ssh_path)
            .args(self.options())
            .args(["-M", "-S"])
            .arg(&control)
            .arg(&self.host)
            .args([&self.ap, "--home", &self.home, STREAMLOCAL_PROBE])
            .stdin(Stdio::piped())
            .stdout(File::create(&ready)?)
            .spawn()
            .context("starting worker socket probe")?;

        let result = (|| {
            let deadline = Instant::now() + SSH_PROBE_TIMEOUT;
            let name = loop {
                if let Some(status) = master.try_wait()? {
                    bail!("worker socket probe exited before becoming ready: {status}");
                }
                let mut reply = String::new();
                File::open(&ready)?.take(128).read_to_string(&mut reply)?;
                if let Some(name) = probe_name(&reply)?
                    && control.exists()
                {
                    break name.to_owned();
                }
                ensure!(
                    Instant::now() < deadline,
                    "waiting for worker socket probe timed out"
                );
                thread::sleep(SSH_POLL);
            };
            let remote = format!("{}/{name}/{PROBE_SOCKET}", self.home);
            let source = scratch.path().join("source");
            let sink = scratch.path().join("sink");
            let listener = UnixListener::bind(&sink)?;
            let local = format!("{}:{remote}", source.display());
            let reverse = format!("{remote}:{}", sink.display());
            let mut ssh = command(dir, ssh_path)
                .args(self.options())
                .arg("-S")
                .arg(&control)
                .args(["-O", "forward", "-L", &local, "-R", &reverse, &self.host])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .spawn()
                .context("requesting worker socket probe forward")?;
            let status = wait_ssh(&mut ssh, SSH_PROBE_TIMEOUT, "worker socket probe forward")?;
            ensure!(
                status.success(),
                "sshd refused to replace the stale probe socket: {status}"
            );
            let mut stream = UnixStream::connect(source)?;
            stream.set_read_timeout(Some(SSH_PROBE_TIMEOUT))?;
            let mut fds = [listener.as_raw_fd(), stream.as_raw_fd()].map(|fd| libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            });
            #[allow(unsafe_code)]
            // SAFETY: `fds` is a valid 2-element `pollfd` array matching `nfds = 2`.
            if unsafe {
                libc::poll(
                    fds.as_mut_ptr(),
                    2,
                    SSH_PROBE_TIMEOUT.as_millis().try_into()?,
                )
            } < 0
            {
                return Err(io::Error::last_os_error()).context("waiting for worker forwarding");
            }
            ensure!(
                fds[0].revents & libc::POLLIN != 0,
                "worker Unix socket round trip failed"
            );
            listener.set_nonblocking(true)?;
            let (mut peer, _) = listener.accept()?;
            let nonce = Uuid::new_v4();
            peer.write_all(nonce.as_bytes())?;
            let mut reply = [0; 16];
            stream.read_exact(&mut reply)?;
            ensure!(
                &reply == nonce.as_bytes(),
                "unexpected worker forwarding response"
            );
            Ok(())
        })();

        drop(master.stdin.take());
        let cleanup = wait_ssh(
            &mut master,
            SSH_PROBE_TIMEOUT,
            "worker socket probe cleanup",
        )
        .and_then(|status| {
            ensure!(
                status.success(),
                "worker socket probe cleanup exited with {status}"
            );
            Ok(())
        });
        if let (Err(probe), Err(cleanup)) = (&result, &cleanup) {
            bail!("{probe:#}; {cleanup:#}");
        }
        result.and(cleanup)
    }

    pub fn enroll(&self, dir: &Path) -> Result<()> {
        let bytes = serde_json::to_vec(&Enrollment::load(dir, BROKER_HOST_KEY)?)?;
        let mut ssh = command(dir, Self::ssh())
            .args(self.options())
            .arg(&self.host)
            .args([
                &self.ap,
                "--home",
                &self.home,
                "worker",
                "--bundle",
                &self.bundle,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let write = ssh
            .stdin
            .take()
            .context("missing SSH input")?
            .write_all(&bytes);
        let status = wait_ssh(&mut ssh, Duration::from_secs(600), "worker enrollment")?;
        ensure!(
            status.success(),
            "worker enrollment failed; check the pinned SSH connection, worker installation and existing enrollment"
        );
        write?;
        Ok(())
    }

    pub fn tunnel(
        &self,
        local: &Path,
        gateway: Option<&Path>,
        preview: Option<&Path>,
        dispatcher: Option<&Path>,
    ) -> Value {
        let mut args = self.options();
        args.extend([
            "-N".into(),
            "-oExitOnForwardFailure=yes".into(),
            "-oStreamLocalBindUnlink=yes".into(),
            "-oStreamLocalBindMask=0177".into(),
            "-L".into(),
            format!("{}:{}", local.display(), self.remote_socket()),
        ]);
        for (remote, local) in [
            (GATEWAY_SOCKET, gateway),
            (PREVIEW_SOCKET, preview),
            ("dispatcher.sock", dispatcher),
        ] {
            if let Some(local) = local {
                args.extend([
                    "-R".into(),
                    format!(
                        "{}/cluster/services/{remote}:{}",
                        self.home,
                        local.display()
                    ),
                ]);
            }
        }
        args.push(self.host.clone());
        json!({"command":Self::ssh(),"args":args})
    }
}

#[cfg(test)]
mod tests {
    use super::probe_name;

    #[test]
    fn probe_name_allows_only_a_generated_directory_component() {
        assert_eq!(
            probe_name(".ap-ssh-aZ0123456789\n").unwrap(),
            Some(".ap-ssh-aZ0123456789")
        );
        assert_eq!(probe_name(".ap-ssh-aZ0").unwrap(), None);
        for byte in ['/', ':', '$', '%', '\\', '.', ' ', '\n'] {
            assert!(probe_name(&format!(".ap-ssh-aZ012345678{byte}\n")).is_err());
        }
        assert!(probe_name("runtime/gateway.sock\n").is_err());
    }
}
