#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::dbg_macro)]

use ap_runtime::upgrade::{ReleaseSpec, UpgradeStore, sha256_hex};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
};
use tempfile::TempDir;

fn harness_images(tag: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    map.insert(
        "claude".to_owned(),
        format!("sha256:{}", sha256_hex(format!("claude-{tag}").as_bytes())),
    );
    map.insert(
        "pi".to_owned(),
        format!("sha256:{}", sha256_hex(format!("pi-{tag}").as_bytes())),
    );
    map
}

#[test]
fn compute_host_upgrade_preserves_running_sandbox_cow_clone_while_new_builds_and_sandboxes_use_upgraded_release() {
    let tmp = TempDir::new().expect("tempdir");
    let store = UpgradeStore::open(tmp.path().join("host-runtime")).expect("open store");

    let runtime_v1 = b"ap-runtime-binary-v1";
    let sandbox_img_v1 = b"sandbox-rootfs-tar-v1";
    let v1_spec = ReleaseSpec {
        version: "v1.0.0".to_owned(),
        runtime_sha256: sha256_hex(runtime_v1),
        sandbox_image_sha256: sha256_hex(sandbox_img_v1),
        harness_images: harness_images("v1"),
    };
    let installed_v1 = store
        .install_release(&v1_spec, runtime_v1, sandbox_img_v1)
        .expect("install v1");
    assert_eq!(installed_v1.version, "v1.0.0");
    assert_eq!(store.current().expect("current").version, "v1.0.0");

    let v1_runtime_mode = fs::metadata(&installed_v1.runtime_path)
        .expect("v1 runtime meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(v1_runtime_mode & 0o222, 0, "release runtime must be read-only");

    let commit_1 = "1111111111111111111111111111111111111111";
    let snap_v1 = store
        .build_snapshot(
            "acme/app",
            "default",
            "https://example.invalid/acme/app.git",
            commit_1,
            b"snapshot-v1-base-filesystem-data",
        )
        .expect("build v1 snapshot");
    assert_eq!(snap_v1.release_version, "v1.0.0");
    assert_eq!(snap_v1.runtime_sha256, v1_spec.runtime_sha256);
    assert_eq!(snap_v1.sandbox_image_sha256, v1_spec.sandbox_image_sha256);

    let sb_a = store
        .launch_sandbox(
            "sb-alpha-01",
            "acme/app",
            "default",
            "https://example.invalid/acme/app.git",
        )
        .expect("launch sb_a");
    assert_eq!(sb_a.release_version, "v1.0.0");
    assert_eq!(sb_a.harness_images, v1_spec.harness_images);
    assert_eq!(sb_a.snapshot_scope.as_deref(), Some(snap_v1.scope.as_str()));
    assert_eq!(sb_a.snapshot_commit.as_deref(), Some(commit_1));
    assert!(sb_a.running);

    let snap_v1_meta = fs::metadata(&snap_v1.disk_path).expect("snap v1 meta");
    let sb_a_meta_before = fs::metadata(&sb_a.cow_clone_path).expect("sb_a clone meta");
    assert_ne!(
        (snap_v1_meta.dev(), snap_v1_meta.ino()),
        (sb_a_meta_before.dev(), sb_a_meta_before.ino()),
        "sandbox CoW clone must have its own distinct inode"
    );

    fs::write(&sb_a.cow_clone_path, b"sandbox-a-live-in-progress-work").expect("write sb_a clone");
    assert_eq!(
        fs::read(&snap_v1.disk_path).expect("read snap v1"),
        b"snapshot-v1-base-filesystem-data"
    );

    let runtime_v2 = b"ap-runtime-binary-v2-upgraded";
    let sandbox_img_v2 = b"sandbox-rootfs-tar-v2-upgraded";
    let v2_spec = ReleaseSpec {
        version: "v2.0.0".to_owned(),
        runtime_sha256: sha256_hex(runtime_v2),
        sandbox_image_sha256: sha256_hex(sandbox_img_v2),
        harness_images: harness_images("v2"),
    };
    let upgrade = store
        .upgrade_to(&v2_spec, runtime_v2, sandbox_img_v2)
        .expect("upgrade to v2");
    assert_eq!(upgrade.previous_version.as_deref(), Some("v1.0.0"));
    assert_eq!(upgrade.active_version, "v2.0.0");
    assert_eq!(upgrade.untouched_sandboxes, vec!["sb-alpha-01".to_owned()]);
    assert_eq!(store.current().expect("current after upgrade").version, "v2.0.0");

    let sb_a_after = store.sandbox_pin("sb-alpha-01").expect("sb_a pin after upgrade");
    assert!(sb_a_after.running);
    assert_eq!(sb_a_after.release_version, "v1.0.0");
    assert_eq!(sb_a_after.runtime_sha256, v1_spec.runtime_sha256);
    assert_eq!(sb_a_after.sandbox_image_sha256, v1_spec.sandbox_image_sha256);
    assert_eq!(sb_a_after.harness_images, v1_spec.harness_images);
    let sb_a_meta_after = fs::metadata(&sb_a_after.cow_clone_path).expect("sb_a clone meta after");
    assert_eq!(
        (sb_a_meta_before.dev(), sb_a_meta_before.ino()),
        (sb_a_meta_after.dev(), sb_a_meta_after.ino()),
        "running sandbox CoW clone inode must not change across host upgrade"
    );
    assert_eq!(
        fs::read(&sb_a_after.cow_clone_path).expect("read sb_a clone"),
        b"sandbox-a-live-in-progress-work"
    );
    assert!(
        store.release_dir("v1.0.0").expect("v1 dir").is_dir(),
        "v1 release directory must remain intact while sb_a is running"
    );

    let gc_while_running = store.gc_unreferenced_releases().expect("gc while running");
    assert!(
        gc_while_running.is_empty(),
        "GC must not remove v1 while pinned by running sandbox"
    );
    assert!(store.release_dir("v1.0.0").expect("v1 dir").is_dir());

    let commit_2 = "2222222222222222222222222222222222222222";
    let snap_v2 = store
        .build_snapshot(
            "acme/app",
            "default",
            "https://example.invalid/acme/app.git",
            commit_2,
            b"snapshot-v2-upgraded-filesystem-data",
        )
        .expect("build v2 snapshot");
    assert_eq!(snap_v2.release_version, "v2.0.0");
    assert_eq!(snap_v2.runtime_sha256, v2_spec.runtime_sha256);
    assert_eq!(snap_v2.sandbox_image_sha256, v2_spec.sandbox_image_sha256);
    assert_ne!(
        snap_v1.scope, snap_v2.scope,
        "upgraded runtime/image must produce a distinct snapshot scope"
    );

    let sb_b = store
        .launch_sandbox(
            "sb-beta-02",
            "acme/app",
            "default",
            "https://example.invalid/acme/app.git",
        )
        .expect("launch sb_b");
    assert!(sb_b.running);
    assert_eq!(sb_b.release_version, "v2.0.0");
    assert_eq!(sb_b.runtime_sha256, v2_spec.runtime_sha256);
    assert_eq!(sb_b.sandbox_image_sha256, v2_spec.sandbox_image_sha256);
    assert_eq!(sb_b.harness_images, v2_spec.harness_images);
    assert_eq!(sb_b.snapshot_scope.as_deref(), Some(snap_v2.scope.as_str()));
    assert_eq!(sb_b.snapshot_commit.as_deref(), Some(commit_2));
    assert_eq!(
        fs::read(&sb_b.cow_clone_path).expect("read sb_b clone"),
        b"snapshot-v2-upgraded-filesystem-data"
    );

    let stopped_a = store.stop_sandbox("sb-alpha-01").expect("stop sb_a");
    assert!(!stopped_a.running);
    let gc_after_stop = store.gc_unreferenced_releases().expect("gc after stop");
    assert_eq!(gc_after_stop, vec!["v1.0.0".to_owned()]);
    assert!(!store.release_dir("v1.0.0").expect("v1 dir").exists());
    assert!(store.release_dir("v2.0.0").expect("v2 dir").is_dir());
}

#[test]
fn upgrade_rejects_corrupted_digest_and_leaves_current_release_unchanged() {
    let tmp = TempDir::new().expect("tempdir");
    let store = UpgradeStore::open(tmp.path().join("host-runtime")).expect("open store");

    let runtime_v1 = b"runtime-v1";
    let sandbox_v1 = b"sandbox-v1";
    let v1 = ReleaseSpec {
        version: "v1".to_owned(),
        runtime_sha256: sha256_hex(runtime_v1),
        sandbox_image_sha256: sha256_hex(sandbox_v1),
        harness_images: harness_images("v1"),
    };
    store.install_release(&v1, runtime_v1, sandbox_v1).expect("install v1");

    let bad_v2 = ReleaseSpec {
        version: "v2".to_owned(),
        runtime_sha256: sha256_hex(b"expected-runtime-v2"),
        sandbox_image_sha256: sha256_hex(b"sandbox-v2"),
        harness_images: harness_images("v2"),
    };
    let err = store
        .upgrade_to(&bad_v2, b"tampered-runtime-v2", b"sandbox-v2")
        .expect_err("must reject digest mismatch");
    assert!(err.to_string().contains("digest mismatch"));
    assert_eq!(store.current().expect("current").version, "v1");
    assert!(!store.release_dir("v2").expect("v2 dir").exists());
}
