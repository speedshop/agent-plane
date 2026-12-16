use crate::engine;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    env, fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixListener,
    process::Command,
    time::timeout,
};

/// Non-TUI harness interfaces kept pre-warmed (1 blank single-use microVM each)
/// when `Config::harness_pool` is enabled.
const SLOTS: &[(&str, &str)] = &[
    ("pi", "rpc"),
    ("claude", "stream-json"),
    ("codex", "rpc"),
    ("agy", "rpc"),
];

const IDLE_TTL: Duration = Duration::from_secs(3600);
const BOOT_TIMEOUT: Duration = Duration::from_secs(45);

#[derive(Serialize, Deserialize)]
pub struct ClaimedSlot {
    pub slot_id: String,
    pub harness: String,
    pub interface: String,
    pub dir: PathBuf,
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub sockets_dir: PathBuf,
    pub claim_sock: PathBuf,
}

fn new_slot_id() -> Result<String> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).map_err(|_| anyhow::anyhow!("random bytes unavailable"))?;
    Ok(format!("{:016x}", u64::from_be_bytes(bytes)))
}

/// Atomically claims a single-use pre-warmed blank harness microVM if one is
/// ready for `(harness, interface)`. Returns `None` if the pool is empty or
/// disabled, allowing the caller to fall back cleanly to cold boot.
pub fn try_claim(root: &Path, harness: &str, interface: &str, job_id: &str) -> Option<ClaimedSlot> {
    let ready_dir = root.join("pool").join("ready");
    let claimed_dir = root.join("pool").join("claimed");
    fs::create_dir_all(&claimed_dir).ok()?;
    let prefix = format!("{harness}-{interface}-");
    let entries = fs::read_dir(&ready_dir).ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with(&prefix) || !name_str.ends_with(".json") {
            continue;
        }
        let claimed_path = claimed_dir.join(format!("{job_id}.json"));
        if fs::rename(entry.path(), &claimed_path).is_err() {
            continue;
        }
        let Ok(raw) = fs::read(&claimed_path) else {
            let _ = fs::remove_file(&claimed_path);
            continue;
        };
        let Ok(slot) = serde_json::from_slice::<ClaimedSlot>(&raw) else {
            let _ = fs::remove_file(&claimed_path);
            continue;
        };
        if slot.claim_sock.exists() {
            return Some(slot);
        }
        let _ = fs::remove_file(&claimed_path);
    }
    None
}

/// Runs the background blank harness pool manager inside `ap-runtime`.
pub async fn run(smolvm: PathBuf, agy_home: Option<PathBuf>) {
    let Ok(root) = env::current_dir() else {
        return;
    };
    let pool_root = root.join("pool");
    if let Ok(entries) = fs::read_dir(pool_root.join("slots")) {
        for entry in entries.flatten() {
            if let Some(id) = entry.file_name().to_str() {
                let _ = fs::remove_dir_all(format!("/tmp/ap-pool-{id}"));
            }
        }
    }
    let _ = fs::remove_dir_all(&pool_root);
    if fs::create_dir_all(pool_root.join("ready")).is_err()
        || fs::create_dir_all(pool_root.join("claimed")).is_err()
        || fs::create_dir_all(pool_root.join("slots")).is_err()
    {
        return;
    }

    let bundle = root.join("harnesses");
    for &(harness, interface) in SLOTS {
        let image = bundle.join(format!("{harness}.tar"));
        if !image.is_file() || fs::metadata(&image).is_ok_and(|m| m.len() < 1024 * 1024) {
            continue;
        }
        let smolvm_bin = smolvm.clone();
        let agy_dir = agy_home.clone();
        let root_dir = root.clone();
        tokio::spawn(async move {
            maintain_slot(root_dir, smolvm_bin, agy_dir, harness, interface).await;
        });
    }
}

async fn maintain_slot(
    root: PathBuf,
    smolvm: PathBuf,
    agy_home: Option<PathBuf>,
    harness: &'static str,
    interface: &'static str,
) {
    loop {
        if let Err(err) =
            run_one_slot(&root, &smolvm, agy_home.as_deref(), harness, interface).await
        {
            eprintln!("harness pool ({harness}/{interface}): {err:#}");
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }
}

async fn run_one_slot(
    root: &Path,
    smolvm: &Path,
    agy_home: Option<&Path>,
    harness: &str,
    interface: &str,
) -> Result<()> {
    let slot_id = new_slot_id()?;
    let slot_dir = root.join("pool").join("slots").join(&slot_id);
    let config_dir = slot_dir.join("config");
    let data_dir = slot_dir.join("data");
    let home_dir = slot_dir.join("home");
    let sockets_dir = PathBuf::from(format!("/tmp/ap-pool-{slot_id}"));

    fs::create_dir_all(&config_dir)?;
    fs::create_dir_all(&data_dir)?;
    fs::create_dir_all(&home_dir)?;
    fs::create_dir_all(&sockets_dir)?;
    fs::set_permissions(&config_dir, fs::Permissions::from_mode(0o755))?;
    fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o777))?;
    fs::set_permissions(&sockets_dir, fs::Permissions::from_mode(0o700))?;
    engine::link_image_cache(&home_dir)?;

    let control_path = sockets_dir.join("control");
    let claim_path = sockets_dir.join("claim");
    let control_listener = UnixListener::bind(&control_path)?;
    let claim_listener = UnixListener::bind(&claim_path)?;

    let bundle = root.join("harnesses");
    let image = bundle.join(format!("{harness}.tar"));
    let boot = bundle.join("boot");

    let mut vm = Command::new(smolvm);
    vm.env_clear()
        .env("PATH", engine::SYSTEM_PATH)
        .env("HOME", &home_dir)
        .env("SMOLVM_IMAGE_SEEDS", "1")
        .current_dir(&home_dir)
        .args(["machine", "run", "--image"])
        .arg(&image)
        .args([
            "--cpus",
            "2",
            "--mem",
            "1536",
            "--storage",
            "2",
            "--overlay",
            "2",
            "--user",
            "0",
            "-i",
        ])
        .args([
            "-v",
            &format!("{}:/boot-ap:ro", boot.display()),
            "-v",
            &format!("{}:/config:ro", config_dir.display()),
            "-v",
            &format!("{}:/data:rw", data_dir.display()),
        ]);
    if harness == "agy" {
        vm.arg("--net");
        if let Some(agy_home) = agy_home {
            vm.args(["-v", &format!("{}:/agy-auth:ro", agy_home.display())]);
        }
    }
    for name in [
        "control",
        "session-control",
        "pane",
        "model",
        "sandbox",
        "mcp",
    ] {
        vm.args([
            "--mount-socket",
            &format!("{}:/run/agent-plane/{name}.sock", sockets_dir.join(name).display()),
        ]);
    }
    let mut child = vm
        .args(["--", "/boot-ap/ap-harness-guest", "pool", harness, interface])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .context("spawning pooled blank harness VM")?;

    let ready_res = timeout(BOOT_TIMEOUT, async {
        let (mut guest, _) = control_listener.accept().await?;
        let byte = guest.read_u8().await?;
        ensure!(byte == 2, "unexpected pool ready byte: {byte}");
        Ok::<_, anyhow::Error>(guest)
    })
    .await;

    let mut guest_ctrl = match ready_res {
        Ok(Ok(stream)) => stream,
        other => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            let _ = fs::remove_dir_all(&sockets_dir);
            let _ = fs::remove_dir_all(&slot_dir);
            match other {
                Ok(Err(e)) => return Err(e),
                Err(_) => anyhow::bail!("pooled blank harness boot timed out"),
                Ok(Ok(_)) => unreachable!(),
            }
        }
    };

    let slot_meta = ClaimedSlot {
        slot_id: slot_id.clone(),
        harness: harness.to_owned(),
        interface: interface.to_owned(),
        dir: slot_dir.clone(),
        config_dir,
        data_dir,
        sockets_dir: sockets_dir.clone(),
        claim_sock: claim_path,
    };
    let ready_file = root
        .join("pool")
        .join("ready")
        .join(format!("{harness}-{interface}-{slot_id}.json"));
    let tmp_ready = root.join("pool").join(format!(".{slot_id}.json"));
    fs::write(&tmp_ready, serde_json::to_vec(&slot_meta)?)?;
    fs::rename(&tmp_ready, &ready_file)?;

    let claimed = tokio::select! {
        res = claim_listener.accept() => {
            match res {
                Ok((mut stream, _)) => matches!(
                    timeout(Duration::from_secs(5), stream.read_u8()).await,
                    Ok(Ok(1))
                ),
                Err(_) => false,
            }
        }
        _ = child.wait() => {
            false
        }
        _ = tokio::time::sleep(IDLE_TTL) => {
            false
        }
    };

    let _ = fs::remove_file(&ready_file);
    if claimed {
        // Wake the pooled guest so it binds to the claimant's sockets and starts the harness.
        if guest_ctrl.write_u8(3).await.is_ok() {
            // Reap the single-use VM asynchronously after the session ends while immediately
            // returning so the pool replenishes a fresh blank VM in the background.
            tokio::spawn(async move {
                let _hold_ctrl = guest_ctrl;
                let _ = child.wait().await;
                let _ = fs::remove_dir_all(&sockets_dir);
                let _ = fs::remove_dir_all(&slot_dir);
            });
            return Ok(());
        }
    }

    let _ = guest_ctrl.write_u8(0).await;
    let _ = timeout(Duration::from_secs(3), child.wait()).await;
    let _ = child.kill().await;
    let _ = child.wait().await;
    let _ = fs::remove_dir_all(&sockets_dir);
    let _ = fs::remove_dir_all(&slot_dir);
    Ok(())
}
