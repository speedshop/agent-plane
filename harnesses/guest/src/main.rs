mod container;
mod sandbox_mcp;

use anyhow::{Context, Result, bail, ensure};
use std::{
    env, io,
    net::UdpSocket,
    os::fd::AsRawFd,
    process::ExitCode,
    ptr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional},
    net::{TcpListener, TcpStream, UnixListener, UnixStream},
    process::Command,
    signal::unix::{SignalKind, signal},
    task::JoinSet,
    time::timeout,
};

fn check(rc: libc::c_int) -> io::Result<()> {
    if rc == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn isolate_vm(uid: u32) -> Result<()> {
    unsafe {
        check(libc::unshare(libc::CLONE_NEWNET | libc::CLONE_NEWNS))
            .context("isolating guest namespaces")?;
        check(libc::mount(
            ptr::null(),
            c"/".as_ptr(),
            ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            ptr::null(),
        ))?;
        check(libc::mount(
            ptr::null(),
            c"/data".as_ptr(),
            ptr::null(),
            libc::MS_BIND | libc::MS_REMOUNT | libc::MS_NOEXEC | libc::MS_NODEV | libc::MS_NOSUID,
            ptr::null(),
        ))
        .context("securing the transcript volume")?;
        let socket = UdpSocket::bind("0.0.0.0:0")?;
        let mut request: libc::ifreq = std::mem::zeroed();
        request.ifr_name[..2].copy_from_slice(&[b'l' as _, b'o' as _]);
        request.ifr_ifru.ifru_flags = libc::IFF_UP as _;
        check(libc::ioctl(
            socket.as_raw_fd(),
            libc::SIOCSIFFLAGS as _,
            &request,
        ))
        .context("bringing up loopback")?;
        check(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))?;
        check(libc::setgroups(0, ptr::null()))?;
        check(libc::setresgid(uid, uid, uid))?;
        check(libc::setresuid(uid, uid, uid))?;
        libc::umask(0o077);
    }
    Ok(())
}

async fn proxy(mut local: TcpStream, socket_path: &'static str) -> Result<()> {
    let mut upstream = UnixStream::connect(socket_path).await?;
    timeout(
        Duration::from_secs(300),
        copy_bidirectional(&mut local, &mut upstream),
    )
    .await??;
    Ok(())
}

async fn serve(mut command: Command, wait_for_editor: bool) -> Result<ExitCode> {
    let editor = if wait_for_editor {
        command.arg("--notify-editor");
        Some(UnixListener::bind("/tmp/ap-pi-editor.sock")?)
    } else {
        None
    };
    let listener = TcpListener::bind("127.0.0.1:18267").await?;
    let mcp_listener = if std::path::Path::new("/run/agent-plane/mcp.sock").exists() {
        Some(TcpListener::bind("127.0.0.1:18268").await?)
    } else {
        None
    };
    let mut connections = JoinSet::new();
    let mut mcp_connections = JoinSet::new();
    let mut control = UnixStream::connect("/run/agent-plane/control.sock").await?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut harness = command
        .env_clear()
        .kill_on_drop(true)
        .spawn()
        .context("starting hosted harness")?;
    if let Some(editor) = editor {
        tokio::select! {
            _ = control.read_u8() => bail!("guest stopped during startup"),
            status = harness.wait() => bail!("Pi exited before editor readiness: {}", status?),
            _ = terminate.recv() => bail!("guest terminated during startup"),
            result = timeout(Duration::from_secs(60), editor.accept()) => {
                result.context("waiting for Pi editor")??;
            }
        }
    }
    control.write_u8(1).await?;
    loop {
        tokio::select! {
            stop = control.read_u8() => {
                ensure!(stop? == 0, "invalid control message");
                harness.kill().await?;
                return Ok(ExitCode::SUCCESS);
            }
            status = harness.wait() => {
                let code = status?.code().context("harness terminated by signal")?;
                return Ok(ExitCode::from(u8::try_from(code)?));
            }
            _ = terminate.recv() => {
                harness.kill().await?;
                bail!("guest terminated")
            }
            result = listener.accept(), if connections.len() < 16 => {
                let (client, _) = result?;
                connections.spawn(proxy(client, "/run/agent-plane/model.sock"));
            }
            Some(outcome) = connections.join_next() => {
                if let Err(error) = outcome? {
                    eprintln!("model connection: {error}");
                }
            }
            result = async {
                match &mcp_listener {
                    Some(listener) => listener.accept().await,
                    None => std::future::pending().await,
                }
            }, if mcp_connections.len() < 16 => {
                let (client, _) = result?;
                mcp_connections.spawn(proxy(client, "/run/agent-plane/mcp.sock"));
            }
            Some(outcome) = mcp_connections.join_next() => {
                if let Err(error) = outcome? {
                    eprintln!("mcp connection: {error}");
                }
            }
        }
    }
}

async fn expiry(deadline: Option<SystemTime>) {
    let Some(deadline) = deadline else {
        return std::future::pending().await;
    };
    while let Ok(left) = deadline.duration_since(SystemTime::now()) {
        tokio::time::sleep(left.min(Duration::from_millis(250))).await;
    }
}

fn main() -> Result<ExitCode> {
    let args: Vec<_> = env::args().skip(1).collect();
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    if let Some((&"sandbox-mcp", rest)) = args.split_first() {
        return sandbox_mcp::run(rest);
    }
    let (deadline, harness, interface) = match args.as_slice() {
        ["container", harness, interface, expires] => {
            let deadline = UNIX_EPOCH
                .checked_add(Duration::from_secs(expires.parse()?))
                .context("invalid lease expiry")?;
            (Some(deadline), *harness, *interface)
        }
        ["vm", harness, interface] | [harness, interface] => (None, *harness, *interface),
        _ => bail!("expected [vm] harness interface or container harness interface expiry"),
    };
    let (vm_uid, binary, argv): (_, _, &[&str]) = match (harness, interface) {
        ("pi", "tui" | "rpc") => (1000, "/usr/local/bin/node", &["/app/launch.mjs"]),
        ("claude", "tui" | "stream-json") => (
            65532,
            "/usr/local/bin/python",
            &["-I", "-B", "/opt/agent-plane/launch.py"],
        ),
        ("codex", "tui" | "rpc" | "stream-json") => {
            (1000, "/usr/local/bin/node", &["/app/launch.mjs"])
        }
        ("agy", "tui" | "rpc" | "stream-json") => {
            (1000, "/usr/local/bin/node", &["/app/launch.mjs"])
        }
        _ => bail!("unsupported hosted harness interface"),
    };
    let mut command = Command::new(binary);
    if deadline.is_some() {
        container::check().context("validating hosted harness container")?;
        unsafe { libc::umask(0o077) };
        command.current_dir("/");
    } else {
        isolate_vm(vm_uid)?;
    }
    command.args(argv).arg(interface);
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            tokio::select! {
                biased;
                _ = expiry(deadline) => bail!("harness lease expired"),
                result = serve(command, harness == "pi" && interface == "tui") => result,
            }
        })
}
