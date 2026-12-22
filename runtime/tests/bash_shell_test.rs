#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::{
    io::Write,
    process::{Command, Stdio},
};

#[test]
fn guest_exec_command_script_runs_real_bash_with_shell_env() {
    let script = concat!(
        "set -o pipefail\n",
        "! (false | true)\n",
        "test -n \"$BASH_VERSION\"\n",
        "printf '%s|%s|%s' \"$SHELL\" \"$(echo {a,b})\" \"$(cat <(printf ok))\"\n",
    );
    let mut child = Command::new("/bin/sh")
        .args([
            "-ec",
            ap_runtime::scripts::guest_exec_command_script(),
            "sh",
            &script.len().to_string(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn /bin/sh");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(script.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "expected guest_exec_command_script to execute command with bash, stdout={:?}, stderr={:?}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), "/bin/bash|a b|ok");
}
