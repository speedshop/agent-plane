use super::*;

fn build(n: u32) -> Value {
    let mut data = workload(n, 1, 512);
    data.as_object_mut().unwrap().remove("command");
    data["snapshot"] = json!({"project":"demo","compartment":"personal","build":true});
    data
}

#[test]
fn snapshot_authority_is_scoped_and_distinct_from_commands_and_workspaces() {
    let (_dir, vm) = fake_machine();
    let server = Server::new(vm);
    for snapshot in [
        Value::Null,
        json!({"project":"demo","compartment":"personal","build":false}),
        json!({"project":"demo","compartment":"personal","build":1}),
        json!({"project":"demo","compartment":"personal","build":true,"path":"/tmp"}),
        json!({"project":" ","compartment":"personal","build":true}),
        json!({"project":"demo","compartment":"x".repeat(257),"build":true}),
        json!(["demo", "personal", true]),
    ] {
        let mut data = build(1);
        data["snapshot"] = snapshot;
        server.request(TOKEN, Some(&server.sign(&data)), 403);
    }
    for mut data in [claims(), workspace(ID, None, TOKEN)] {
        data["snapshot"] = build(1)["snapshot"].take();
        server.request(TOKEN, Some(&server.sign(&data)), 403);
        data["snapshot"] = Value::Null;
        server.request(TOKEN, Some(&server.sign(&data)), 403);
    }
    let mut data = build(1);
    data["command"] = Value::Null;
    server.request(TOKEN, Some(&server.sign(&data)), 403);
    assert_eq!(
        fs::read_dir(server.dir.path().join("jobs"))
            .unwrap()
            .count(),
        0
    );
}

const CACHE: &str = if cfg!(target_os = "macos") {
    "Library/Caches"
} else {
    ".cache"
};

fn fixture() -> (TempDir, PathBuf) {
    let cache = CACHE;
    let script = format!(
        r#"
case "$1:$2" in
  machine:run)
    cat >/dev/null
    test ! -e snapshot-pin || exit 1
    printf 'ap:guest-ready\n' >&2
    printf 'base\n'
    exit 0;;
  machine:create)
    d={cache}/smolvm/vms/26f8567f25691822
    mkdir -p "$d"
    printf box >"$d/name"
    case "$8" in
      local:*)
        printf '%s\n' "$8" >>"$events/prepared-creates"
        test -f "{cache}/smolvm-image-archives/${{8#local:}}/archive.tar" || exit 1;;
      *)
        if ! test -e snapshot-pin; then
          for disk in storage overlay; do
            size=2048
            if test "$disk" = storage; then size=30720; fi
            dd if=/dev/null of="$d/$disk.raw" bs=1048576 seek="$size" 2>/dev/null || exit 1
            printf 1 >"$d/$disk.formatted"
          done
        fi;;
    esac;;
  machine:start)
    if test -f "$events/prepared-creates"; then
      id=${{SMOLVM_BOOT_BINARY%/*}}
      d={cache}/smolvm/vms/26f8567f25691822
      test "$(cat "$d/storage.formatted")$(cat "$d/overlay.formatted")" = 11 || exit 1
      dd if="$d/storage.raw" of="$events/start-${{id##*/}}" bs=1 count=1 2>/dev/null || exit 1
    fi;;
  machine:exec)
    for last do :; done
    if test "$last" = HEAD && test -f "$events/empty-repo"; then exit 128; fi
    if test "$last" = HEAD || test "$last" = https://github.com/octocat/Hello-World.git; then
      printf 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n'
    elif test -e "$events/fail-setup"; then
      exit 42
    elif test -f "$events/prepared-creates"; then
      case "$last" in
        *'.agents/setup </dev/null; fi; sync'*)
          seed=S
          if test -f "$events/rebuild"; then seed=T; fi
          printf '%s' "$seed" | dd of={cache}/smolvm/vms/26f8567f25691822/storage.raw bs=1 conv=notrunc 2>/dev/null || exit 1;;
      esac
    fi;;
esac
{WORKSPACE_ENGINE}
"#
    );
    engine(&script)
}

fn prepared_server(vm: PathBuf) -> (Server, PathBuf) {
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::FileExt;

    let dir = tempfile::tempdir_in("/tmp").unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let digest = format!("{:x}", Sha256::digest(b"archive"));
    let share = dir.path().join("public-images").join(&digest);
    fs::create_dir_all(&share).unwrap();
    let archive = share.join("archive.tar");
    fs::write(&archive, b"archive").unwrap();
    fs::set_permissions(&archive, fs::Permissions::from_mode(0o400)).unwrap();
    fs::set_permissions(&share, fs::Permissions::from_mode(0o500)).unwrap();
    let base = dir.path().join("sandbox-base");
    fs::create_dir(&base).unwrap();
    for disk in ["storage", "overlay"] {
        let path = base.join(format!("{disk}.raw"));
        let file = fs::File::create(&path).unwrap();
        file.set_len(if disk == "storage" { 30 << 30 } else { 2 << 30 })
            .unwrap();
        file.write_all_at(b"B", 0).unwrap();
        file.write_all_at(&[0x53, 0xef], 1080).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o400)).unwrap();
        fs::write(base.join(format!("{disk}.formatted")), "1").unwrap();
    }
    let config = json!({"host_id":"lab","smolvm":vm,"sandbox_sha256":digest,"sandbox_base":true});
    fs::write(dir.path().join("runtime.json"), config.to_string()).unwrap();
    let sealed = Command::new(env!("CARGO_BIN_EXE_ap-runtime"))
        .arg(dir.path())
        .arg("seal-sandbox-base")
        .output()
        .unwrap();
    assert!(sealed.status.success(), "{sealed:?}");
    (Server::with_dir(config, dir), archive)
}

#[test]
fn prepared_base_branches_privately_prefers_scoped_snapshot_and_wakes_its_own_disk() {
    use std::os::unix::fs::FileExt;

    let (_dir, vm) = fixture();
    let (server, archive) = prepared_server(vm);
    start_workspace(&server, ID, None);
    let cloned = workspace_disk(&server)
        .join(CACHE)
        .join("smolvm/vms/26f8567f25691822/storage.raw");
    let source = server.dir.path().join("sandbox-base/storage.raw");
    let inode = fs::metadata(&cloned).unwrap().ino();
    assert_ne!(inode, fs::metadata(&source).unwrap().ino());
    assert_eq!(fs::metadata(&source).unwrap().nlink(), 1);
    fs::OpenOptions::new()
        .write(true)
        .open(&cloned)
        .unwrap()
        .write_all_at(b"W", 0)
        .unwrap();
    suspend(&server, ID);

    assert_eq!(finished(&launch_build(&server, 1))["exit_code"], 0);
    fs::File::create(server.events.join("rebuild")).unwrap();
    assert_eq!(finished(&launch_build(&server, 2))["exit_code"], 0);
    for (n, data, seed) in [(3, scoped_command(3), b'T'), (4, workload(4, 1, 512), b'B')] {
        server.request(TOKEN, Some(&server.sign(&data)), 200);
        let id = format!("{n:032x}");
        assert_eq!(finished(&job(&server).with_file_name(&id))["exit_code"], 0);
        assert_eq!(
            fs::read(server.events.join(format!("start-{id}"))).unwrap(),
            [seed]
        );
    }
    let mut byte = [0];
    fs::File::open(source)
        .unwrap()
        .read_exact_at(&mut byte, 0)
        .unwrap();
    assert_eq!(byte, [b'B']);

    fs::remove_file(server.dir.path().join("sandbox-base/seal")).unwrap();
    start_workspace(&server, WAKE, Some(ID));
    assert_eq!(fs::metadata(cloned).unwrap().ino(), inode);
    assert_eq!(
        fs::read(server.events.join(format!("start-{WAKE}"))).unwrap(),
        b"W"
    );
    let creates = fs::read_to_string(server.events.join("prepared-creates")).unwrap();
    assert_eq!(creates.lines().count(), 5);
    assert!(creates.lines().all(|line| line.starts_with("local:")));
    suspend(&server, WAKE);
    lifecycle(&server, WAKE, "archive", 200);
    assert!(!workspace_disk(&server).exists());
    fs::set_permissions(archive.parent().unwrap(), fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn a_clean_base_runs_commands_even_without_a_repository_commit() {
    let (_dir, vm) = fixture();
    let (server, archive) = prepared_server(vm);
    fs::File::create(server.events.join("empty-repo")).unwrap();
    server.request(TOKEN, Some(&server.sign(&workload(1, 1, 512))), 200);
    let path = job(&server).with_file_name(format!("{:032x}", 1));
    let result = finished(&path);
    assert_eq!(result["exit_code"], 0);
    assert_eq!(finished(&launch_build(&server, 2))["exit_code"], 125);
    fs::set_permissions(archive.parent().unwrap(), fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn failed_base_stop_reaps_the_builder_before_discarding_state() {
    use sha2::{Digest, Sha256};
    let (events, vm) = engine(&format!(
        r#"
if test "$1:$2" = machine:start && test -z "$SMOLVM_BOOT_BINARY"; then
    exit 42
fi
if test "$1:$2" = machine:stop; then
    cp vm.pid "$events/builder"
    exit 1
fi
{WORKSPACE_ENGINE}
"#
    ));
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let digest = format!("{:x}", Sha256::digest(b"archive"));
    let config = json!({"host_id":"lab","smolvm":vm,"sandbox_sha256":digest,"sandbox_base":true});
    fs::write(dir.path().join("runtime.json"), config.to_string()).unwrap();
    let tar = dir.path().join("sandbox.tar");
    fs::write(&tar, "archive").unwrap();
    fs::set_permissions(tar, fs::Permissions::from_mode(0o400)).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_ap-runtime"))
        .arg(dir.path())
        .arg("prepare-sandbox-base")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(!dir.path().join("sandbox-base").exists());
    let share = dir.path().join("public-images").join(digest);
    fs::set_permissions(share, fs::Permissions::from_mode(0o700)).unwrap();
    let pid = fs::read_to_string(events.path().join("builder")).unwrap();
    assert_process_stopped(pid.trim().parse().unwrap());
}

#[test]
fn changed_prepared_archive_fails_closed_before_create_or_legacy_run() {
    let (_dir, vm) = fixture();
    let (mut server, archive) = prepared_server(vm);
    fs::set_permissions(&archive, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&archive, b"replace").unwrap();
    fs::set_permissions(&archive, fs::Permissions::from_mode(0o400)).unwrap();
    server.request(TOKEN, Some(&server.sign(&claims())), 200);
    assert_eq!(finished(&job(&server))["exit_code"], 125);
    assert!(!server.events.join("prepared-creates").exists());
    server.process.kill().unwrap();
    server.process.wait().unwrap();
    let failed = Command::new(env!("CARGO_BIN_EXE_ap-runtime"))
        .arg(server.dir.path())
        .output()
        .unwrap();
    assert!(!failed.status.success());
    assert!(String::from_utf8_lossy(&failed.stderr).contains("sandbox base seal mismatch"));
    fs::set_permissions(archive.parent().unwrap(), fs::Permissions::from_mode(0o700)).unwrap();
}

fn launch_build(server: &Server, n: u32) -> PathBuf {
    let data = build(n);
    server.request(TOKEN, Some(&server.sign(&data)), 200);
    job(server).with_file_name(data["sub"].as_str().unwrap())
}

fn finished(job: &Path) -> Value {
    let start = Instant::now();
    while !job.join("result").is_file() {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "no terminal result for {job:?}"
        );
        sleep(Duration::from_millis(20));
    }
    assert_clean(job);
    serde_json::from_slice(&fs::read(job.join("result")).unwrap()).unwrap()
}

fn catalog(server: &Server) -> PathBuf {
    fs::read_dir(server.dir.path().join("snapshots"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path()
}

#[test]
fn lost_builder_stops_its_create_group_before_releasing_capacity() {
    let (_dir, vm) = fixture();
    let mut server = one_slot(vm);
    fs::File::create(server.events.join("block-create")).unwrap();
    let path = launch_build(&server, 1);
    let group = wait_for_pids(&server.events.join("create-group"), 2);
    let pid = sandbox_supervisor(&server, path.file_name().unwrap().to_str().unwrap());
    assert_eq!(send_signal(pid as i32, libc::SIGKILL), 0);
    server.restart();
    assert_eq!(finished(&path)["stderr"], "sandbox supervisor lost");
    for pid in group {
        assert_process_stopped(pid);
    }
    assert!(!catalog(&server).join("current").exists());
}

#[test]
fn failed_snapshot_stop_terminates_the_detached_guest() {
    let (_dir, vm) = fixture();
    let server = one_slot(vm);
    fs::File::create(server.events.join("fail-stop")).unwrap();
    let path = launch_build(&server, 1);
    let pid = wait_for_pids(&path.join("engine/vm.pid"), 1)[0];
    fs::File::create(server.events.join("release-stop")).unwrap();
    assert_eq!(finished(&path)["exit_code"], 125);
    assert_process_stopped(pid);
    assert!(!catalog(&server).join("current").exists());
}

#[test]
fn bad_snapshot_does_not_replace_the_last_build_or_exhaust_capacity() {
    let (_dir, vm) = fixture();
    let server = one_slot(vm);
    assert_eq!(finished(&launch_build(&server, 1))["exit_code"], 0);
    let image = catalog(&server).join("current/image");
    let original = fs::read(&image).unwrap();
    fs::File::create(server.events.join("fail-setup")).unwrap();
    assert_eq!(finished(&launch_build(&server, 2))["exit_code"], 42);
    assert_eq!(fs::read(&image).unwrap(), original);
    fs::remove_file(server.events.join("fail-setup")).unwrap();
    fs::write(&image, "bad").unwrap();
    assert_eq!(finished(&launch_build(&server, 3))["exit_code"], 125);
    fs::write(&image, original).unwrap();
    assert_eq!(finished(&launch_build(&server, 4))["exit_code"], 0);
}

#[test]
fn pin_rejects_replaced_engine_state_before_linking_disks() {
    let (_dir, vm) = fixture();
    let mut server = one_slot(vm);
    assert_eq!(finished(&launch_build(&server, 1))["exit_code"], 0);
    let lock = fs::File::open(catalog(&server)).unwrap();
    lock.lock().unwrap();
    let path = launch_build(&server, 2);
    let state = path.join("engine");
    let owned = path.join("moved");
    fs::rename(&state, &owned).unwrap();
    fs::create_dir(&state).unwrap();
    drop(lock);
    wait_for_file(&path.join("pending-result"));
    fs::rename(&state, path.join("replacement")).unwrap();
    fs::rename(&owned, &state).unwrap();
    server.restart();
    assert_eq!(finished(&path)["exit_code"], 125);
    assert!(!path.join("replacement/snapshot-pin").exists());
}

#[test]
fn restart_recovers_a_published_snapshot_without_a_receipt() {
    let (_dir, vm) = fixture();
    let mut server = one_slot(vm);
    let path = launch_build(&server, 1);
    let expected = finished(&path);
    assert_eq!(expected["exit_code"], 0);
    server.process.kill().unwrap();
    server.process.wait().unwrap();
    fs::remove_file(path.join("result")).unwrap();
    server.process = start(&server.dir);
    assert_eq!(finished(&path), expected);
    assert_eq!(finished(&launch_build(&server, 2))["exit_code"], 0);
}

#[test]
fn overlapping_build_and_expired_writer_leave_the_snapshot_in_place() {
    let (_dir, vm) = fixture();
    let server = Server::new(vm);
    assert_eq!(finished(&launch_build(&server, 1))["exit_code"], 0);
    let image = catalog(&server).join("current/image");
    let original = fs::read(&image).unwrap();
    fs::File::create(server.events.join("block-create")).unwrap();
    let mut writer = build(2);
    writer["exp"] = json!(writer["iat"].as_u64().unwrap() + 4);
    server.request(TOKEN, Some(&server.sign(&writer)), 200);
    let path = job(&server).with_file_name(writer["sub"].as_str().unwrap());
    let group = wait_for_pids(&server.events.join("create-group"), 2);
    assert_eq!(finished(&launch_build(&server, 3))["exit_code"], 125);
    assert_eq!(finished(&path)["stderr"], "compute lease expired");
    for pid in group {
        assert_process_stopped(pid);
    }
    assert_eq!(fs::read(&image).unwrap(), original);
    fs::remove_file(server.events.join("block-create")).unwrap();
    assert_eq!(finished(&launch_build(&server, 4))["exit_code"], 0);
}

fn scoped_command(n: u32) -> Value {
    let mut data = build(n);
    data["snapshot"]["build"] = json!(false);
    data["command"] = json!("cat README");
    data
}

#[test]
fn only_matching_commands_pin_a_snapshot_and_cancellation_drops_the_pin() {
    let (_dir, vm) = fixture();
    let server = one_slot(vm);
    assert_eq!(finished(&launch_build(&server, 1))["exit_code"], 0);
    let disk = catalog(&server).join("current/storage.raw");
    fs::File::create(server.events.join("block-create")).unwrap();
    for (n, key) in [(2, "project"), (3, "compartment"), (4, "repository")] {
        let mut data = scoped_command(n);
        if key == "repository" {
            data[key] = json!("octocat/other");
        } else {
            data["snapshot"][key] = json!("other");
        }
        server.request(TOKEN, Some(&server.sign(&data)), 200);
        let path = job(&server).with_file_name(data["sub"].as_str().unwrap());
        assert_eq!(finished(&path)["stdout"], "base\n");
        assert!(!server.events.join("create-group").exists());
    }
    let command = scoped_command(5);
    let id = command["sub"].as_str().unwrap();
    server.request(TOKEN, Some(&server.sign(&command)), 200);
    let group = wait_for_pids(&server.events.join("create-group"), 2);
    assert_eq!(fs::metadata(&disk).unwrap().nlink(), 2);
    lifecycle(&server, id, "cancel", 200);
    assert_eq!(
        finished(&job(&server).with_file_name(id))["stderr"],
        "command canceled"
    );
    for pid in group {
        assert_process_stopped(pid);
    }
    assert_eq!(fs::metadata(&disk).unwrap().nlink(), 1);
}

#[test]
#[ignore = "requires AP_SMOLVM and outbound HTTPS"]
fn cold_snapshots_keep_setup_isolated_across_rebuilds_and_wakes() {
    let (dir, vm) = engine(
        r#"
if [ "$2" = exec ]; then
  for arg do
    shift
    if [ "$arg" = git ]; then
      set -- "$@" /bin/sh -ec "$(cat "$events/git")" sh
    else
      set -- "$@" "$arg"
    fi
  done
fi
exec "$events/smolvm" "$@"
"#,
    );
    std::os::unix::fs::symlink(real_engine(), dir.path().join("smolvm")).unwrap();
    fs::write(
        dir.path().join("git"),
        r#"git "$@"
if test "$1" = clone; then
  cd /workspace/repo
  mkdir .agents
  cat >.agents/setup <<'SETUP'
#!/bin/sh
set -e
if ! test -e /opt/history; then
  git clone -q --bare --no-local . /opt/remote
  git --git-dir=/opt/remote branch -m master master/stable
  git config url.file:///opt/remote.insteadOf https://github.com/octocat/Hello-World.git
  echo generated >>README
elif ! test -e /opt/advanced; then
  touch /opt/advanced
  commit=$(git -c user.name=test -c user.email=test@example.com commit-tree 'HEAD^{tree}' -p HEAD -m changed)
  git push -q /opt/remote "$commit:refs/heads/new-default"
  git --git-dir=/opt/remote symbolic-ref HEAD refs/heads/new-default
fi
echo setup >>/opt/history
SETUP
  printf '#!/bin/sh\necho resume >>/opt/history\n' >.agents/resume
  chmod +x .agents/*
fi"#,
    )
    .unwrap();
    let mut server = one_slot(vm);
    let launch = |server: &Server, data: Value| {
        let token = server.sign(&data);
        server.request(TOKEN, Some(&token), 200);
        let id = data["sub"].as_str().unwrap();
        let result = server.wait_for(id);
        assert_eq!(result["exit_code"], 0, "{result}");
        assert_clean(&job(server).with_file_name(id));
        result
    };
    let first = launch(&server, build(1));
    assert!(first["stdout"].as_str().unwrap().starts_with("7fd1a60"));
    lifecycle(&server, &format!("{:032x}", 1), "cancel", 404);
    server.restart();
    let mut command = scoped_command(2);
    command["command"] =
        json!("git branch --show-current; cat README /opt/history; echo changed >>README");
    assert_eq!(
        launch(&server, command)["stdout"],
        "master/stable\nHello World!\ngenerated\nsetup\nresume\n"
    );
    let space = |id, prev| {
        let mut data = workspace(id, prev, TOOL_TOKEN);
        data["workspace"]["project"] = json!("demo");
        data["workspace"]["compartment"] = json!("personal");
        data
    };
    server.request(TOKEN, Some(&server.sign(&space(ID, None))), 200);
    wait_status(&server, ID, "running");
    let read = |id| {
        workspace_tool(
            &server,
            id,
            TOOL_TOKEN,
            "bash",
            json!({"command":"cat README /opt/history"}),
            200,
        )
    };
    assert_eq!(
        read(ID)["stdout"],
        "Hello World!\ngenerated\nsetup\nresume\n"
    );
    suspend(&server, ID);
    let pin = server
        .dir
        .path()
        .join("spaces")
        .join(ID)
        .join("vm/snapshot-pin/storage.raw");
    let old = fs::File::open(&pin).unwrap();
    assert_eq!(old.metadata().unwrap().nlink(), 2);
    launch(&server, build(3));
    assert_eq!(old.metadata().unwrap().nlink(), 1);
    let mut refreshed = scoped_command(4);
    refreshed["command"] = json!(
        r#"git branch --show-current
git symbolic-ref refs/remotes/origin/HEAD
test "$(git rev-parse HEAD)" = "$(git rev-parse '@{u}')" || exit 1
cat /opt/history"#
    );
    assert_eq!(
        launch(&server, refreshed)["stdout"],
        "new-default\nrefs/remotes/origin/new-default\nsetup\nsetup\nsetup\nresume\n"
    );
    server.request(TOKEN, Some(&server.sign(&space(WAKE, Some(ID)))), 200);
    wait_status(&server, WAKE, "running");
    assert_eq!(
        read(WAKE)["stdout"],
        "Hello World!\ngenerated\nsetup\nresume\nresume\n"
    );
    suspend(&server, WAKE);
    lifecycle(&server, WAKE, "archive", 200);
    assert_eq!(old.metadata().unwrap().nlink(), 0);
}
