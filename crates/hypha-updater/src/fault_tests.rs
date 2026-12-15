use anyhow::{bail, Result};
use ed25519_dalek::SigningKey;
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    fs,
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    time::Duration,
};
use tempfile::tempdir;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

use crate::{
    archive::extract_target,
    commit::{commit_using, CommitOptions, InstallPlatform},
    health::DaemonHealth,
    journal::lock,
    keys::TrustedReleaseKey,
    manifest::{
        self, ArchiveFormat, Channel, Eligibility, Manifest, ReleaseTarget, TargetLayout,
        SCHEMA_VERSION,
    },
    stage::{finish_check, stage, CheckOptions},
    strategy::{self, InstallLayout, UpdateStrategy},
};

const SECRET: [u8; 32] = [42; 32];
fn keys() -> [TrustedReleaseKey; 2] {
    let key = |key_id, secret, revoked| TrustedReleaseKey {
        key_id,
        public_key_hex: Box::leak(
            hex::encode(SigningKey::from_bytes(&secret).verifying_key().as_bytes())
                .into_boxed_str(),
        ),
        revoked,
    };
    [key("key-1", [41; 32], true), key("key-2", SECRET, false)]
}
fn verify(bytes: &[u8], sig: &[u8]) -> Result<Manifest> {
    manifest::verify_with_keys(bytes, sig, &keys(), OffsetDateTime::now_utc())
}
fn signed(m: &Manifest, id: &str, secret: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
    let bytes = serde_json::to_vec(m).unwrap();
    let sig = serde_json::to_vec(&manifest::sign(id, secret, &bytes)).unwrap();
    (bytes, sig)
}
fn sample(target: ReleaseTarget, mirrors: Vec<String>) -> Manifest {
    let now = OffsetDateTime::now_utc();
    Manifest {
        schema_version: SCHEMA_VERSION,
        channel: Channel::Stable,
        version: "2.0.0".into(),
        release_seq: 20,
        published_at: (now - time::Duration::days(1)).format(&Rfc3339).unwrap(),
        expires_at: (now + time::Duration::days(90)).format(&Rfc3339).unwrap(),
        min_self_update_version: "1.0.0".into(),
        migration_notice: Some("manual migration".into()),
        notes_url: None,
        notes: None,
        mirrors,
        targets: BTreeMap::from([(key().into(), target)]),
    }
}
fn key() -> &'static str {
    strategy::target_key(std::env::consts::OS, std::env::consts::ARCH, false).unwrap()
}
fn target(path: &Path, names: Vec<String>) -> ReleaseTarget {
    let (sha256, size) = manifest::hash_file(path).unwrap();
    let filename = path.file_name().unwrap().to_str().unwrap().to_owned();
    ReleaseTarget {
        relative_path: filename.clone(),
        filename,
        sha256,
        size,
        format: ArchiveFormat::Zip,
        layout: TargetLayout::BinaryDir,
        expected_entries: names,
    }
}
fn zip(path: &Path, names: &[&str]) {
    let mut z = zip::ZipWriter::new(fs::File::create(path).unwrap());
    for name in names {
        z.start_file(
            *name,
            zip::write::SimpleFileOptions::default().unix_permissions(0o755),
        )
        .unwrap();
        let content = format!("new:{name}");
        z.write_all(content.as_bytes()).unwrap();
    }
    z.finish().unwrap();
}
struct Fixture {
    _root: tempfile::TempDir,
    state: PathBuf,
    staged: PathBuf,
    layout: InstallLayout,
    target: ReleaseTarget,
    manifest: Manifest,
}
impl Fixture {
    fn new() -> Self {
        let root = tempdir().unwrap();
        let state = root.path().join("state");
        let staged = root.path().join("user");
        let dir = root.path().join("bin");
        for path in [&state, &staged, &dir] {
            fs::create_dir(path).unwrap();
        }
        let names = [strategy::cli_bin_name(), strategy::daemon_bin_name()];
        for name in names {
            fs::write(dir.join(name), format!("old:{name}")).unwrap();
        }
        let archive = staged.join("asset.zip");
        zip(&archive, &names);
        let target = target(&archive, names.iter().map(|s| s.to_string()).collect());
        let manifest = sample(target.clone(), vec!["https://example.invalid".into()]);
        let (m, s) = signed(&manifest, "key-2", &SECRET);
        let (mf, sf) = Channel::Stable.filenames();
        fs::write(staged.join(mf), m).unwrap();
        fs::write(staged.join(sf), s).unwrap();
        Self {
            _root: root,
            state,
            staged,
            layout: InstallLayout::BinaryDir {
                dir,
                has_desktop: false,
            },
            target,
            manifest,
        }
    }
    fn options(&self) -> CommitOptions<'_> {
        CommitOptions {
            staged_dir: &self.staged,
            state_dir: &self.state,
            layout: &self.layout,
            target_key: key(),
            current_version: "1.0.0",
            channel: Channel::Stable,
            force: false,
            expected_sequence: None,
            no_restart: false,
        }
    }
    fn check_options(&self, current: &str) -> CheckOptions {
        CheckOptions {
            current_version: current.into(),
            channel: Channel::Stable,
            last_sequence: 0,
            force: false,
            strategy: UpdateStrategy::SelfReplace {
                layout: self.layout.clone(),
            },
            mirrors: Vec::new(),
            manifest_urls: None,
        }
    }
    fn old_bytes(&self) {
        for name in [strategy::cli_bin_name(), strategy::daemon_bin_name()] {
            assert_eq!(
                fs::read(self.layout.bin_dir().join(name)).unwrap(),
                format!("old:{name}").as_bytes()
            );
        }
    }
}

#[test]
fn t2_trusted_key_rotation_and_revocation() {
    let f = Fixture::new();
    for (id, key, ok) in [
        ("key-2", SECRET, true),
        ("key-1", [41; 32], false),
        ("unknown", SECRET, false),
    ] {
        let (m, s) = signed(&f.manifest, id, &key);
        assert_eq!(verify(&m, &s).is_ok(), ok);
    }
}
#[test]
fn t3_rejects_downgrade_replay_and_expiry() {
    let f = Fixture::new();
    assert_eq!(
        f.manifest
            .eligibility("2.0.0", 0, Channel::Stable, false)
            .unwrap(),
        Eligibility::Current
    );
    assert!(f
        .manifest
        .eligibility("2.1.0", 0, Channel::Stable, true)
        .is_err());
    assert!(f
        .manifest
        .eligibility("1.0.0", 20, Channel::Stable, true)
        .is_err());
    let mut expired = f.manifest;
    expired.expires_at = expired.published_at.clone();
    expired.published_at = (OffsetDateTime::now_utc() - time::Duration::days(2))
        .format(&Rfc3339)
        .unwrap();
    let (m, s) = signed(&expired, "key-2", &SECRET);
    assert!(verify(&m, &s).unwrap_err().to_string().contains("expired"));
}
#[test]
fn read_only_check_accepts_an_older_release_but_commit_rejects_it() {
    let f = Fixture::new();
    let (bytes, signature) = signed(&f.manifest, "key-2", &SECRET);
    let checked = finish_check(
        &f.check_options("2.1.0"),
        bytes,
        signature,
        f.manifest.clone(),
    )
    .unwrap();
    assert_eq!(checked.eligibility, Eligibility::Current);
    assert!(
        stage(&checked, &f._root.path().join("cache"), &mut |_| panic!(
            "unexpected download"
        ))
        .is_err()
    );
    let options = CommitOptions {
        current_version: "2.1.0",
        ..f.options()
    };
    let error = commit_using(&options, &Platform::default(), verify).unwrap_err();
    assert!(error.to_string().contains("downgrade"));
    f.old_bytes();
}

#[test]
fn t4_migration_never_stages_archive() {
    let f = Fixture::new();
    let (m, s) = signed(&f.manifest, "key-2", &SECRET);
    let check = finish_check(&f.check_options("0.9.0"), m, s, f.manifest.clone()).unwrap();
    assert_eq!(
        check.eligibility,
        Eligibility::MigrationRequired {
            notice: "manual migration".into()
        }
    );
    let cache = f._root.path().join("cache");
    assert!(stage(&check, &cache, &mut |_| panic!("unexpected download")).is_err());
    assert!(!cache.exists());
}
fn mirror(reply: Vec<u8>, expect_range: bool) -> (String, std::thread::JoinHandle<()>) {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = server.local_addr().unwrap();
    let thread = std::thread::spawn(move || {
        let (mut stream, _) = server.accept().unwrap();
        let mut lines = BufReader::new(&stream);
        let mut saw = false;
        loop {
            let mut line = String::new();
            if lines.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                break;
            }
            saw |= line.eq_ignore_ascii_case("range: bytes=3-\r\n");
        }
        assert_eq!(saw, expect_range);
        stream.write_all(&reply).unwrap();
    });
    (format!("http://{addr}"), thread)
}
#[test]
fn t5_falls_back_to_second_mirror_and_resumes() {
    let f = Fixture::new();
    let contents = fs::read(f.staged.join(&f.target.filename)).unwrap();
    let mut reply=format!("HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 3-{}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",contents.len()-1,contents.len(),contents.len()-3).into_bytes();
    reply.extend_from_slice(&contents[3..]);
    let (a, one) = mirror(
        b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
        true,
    );
    let (b, two) = mirror(reply, true);
    let mut release = f.manifest.clone();
    release.mirrors = vec![a, b];
    let (m, s) = signed(&release, "key-2", &SECRET);
    let checked = finish_check(&f.check_options("1.0.0"), m, s, release).unwrap();
    let cache = f._root.path().join("cache");
    let version = cache.join("2.0.0");
    fs::create_dir_all(&version).unwrap();
    fs::write(version.join("asset.zip.part"), &contents[..3]).unwrap();
    let staged = stage(&checked, &cache, &mut |p| {
        assert_eq!(p.mirror_index, 1);
        true
    })
    .unwrap();
    assert_eq!(fs::read(staged.dir.join("asset.zip")).unwrap(), contents);
    one.join().unwrap();
    two.join().unwrap();
}

#[derive(Default)]
struct Platform {
    running: Cell<bool>,
    fail_smoke: bool,
    bad_probe: Option<bool>,
    starts: Cell<u32>,
    events: RefCell<Vec<&'static str>>,
}
impl InstallPlatform for Platform {
    fn running(&self) -> Result<bool> {
        Ok(self.running.get())
    }
    fn stop(&self) -> Result<()> {
        self.running.set(false);
        self.events.borrow_mut().push("stop");
        Ok(())
    }
    fn start(&self) -> Result<()> {
        self.running.set(true);
        self.starts.set(self.starts.get() + 1);
        self.events.borrow_mut().push("start");
        Ok(())
    }
    fn probe(&self) -> Result<DaemonHealth> {
        if self.starts.get() == 1 && self.bad_probe == Some(true) {
            bail!("IPC timeout");
        }
        let reported = if self.starts.get() == 0 || self.fail_smoke || self.starts.get() > 1 {
            "1.0.0"
        } else if self.bad_probe == Some(false) {
            "0.9.0"
        } else {
            "2.0.0"
        };
        Ok(DaemonHealth {
            version: Some(reported.into()),
            tunnel_ready: true,
            paused: false,
        })
    }
    fn smoke(&self, cli: &Path, version: &str) -> Result<()> {
        if self.fail_smoke {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::write(cli, b"#!/bin/sh\nexit 17\n")?;
                fs::set_permissions(cli, fs::Permissions::from_mode(0o700))?;
                return crate::health::smoke_cli(cli, version);
            }
            #[cfg(windows)]
            bail!("injected nonzero CLI exit");
        }
        let _ = (cli, version);
        Ok(())
    }
    fn health_timeout(&self) -> Duration {
        Duration::from_millis(20)
    }
}
#[test]
fn t6_stage_archive_tampering_never_touches_installed_files() {
    let f = Fixture::new();
    let (m, s) = signed(&f.manifest, "key-2", &SECRET);
    let checked = finish_check(&f.check_options("1.0.0"), m, s, f.manifest.clone()).unwrap();
    let cache = f._root.path().join("cache");
    let cached_archive = cache.join("2.0.0").join(&f.target.filename);
    fs::create_dir_all(cached_archive.parent().unwrap()).unwrap();
    fs::copy(f.staged.join(&f.target.filename), &cached_archive).unwrap();
    let staged = stage(&checked, &cache, &mut |_| {
        panic!("already verified cache should be reused")
    })
    .unwrap();
    let path = staged.dir.join(&f.target.filename);
    let mut data = fs::read(&path).unwrap();
    data[0] ^= 1;
    fs::write(path, data).unwrap();
    let p = Platform::default();
    let mut options = f.options();
    options.staged_dir = &staged.dir;
    assert!(commit_using(&options, &p, verify)
        .unwrap_err()
        .to_string()
        .contains("SHA-256"));
    f.old_bytes();
    assert!(p.events.borrow().is_empty());
}
#[test]
fn t7_rejects_missing_entries_traversal_and_symlinks() {
    let root = tempdir().unwrap();
    for (i, names) in [vec!["harmless"], vec!["../escape"]].iter().enumerate() {
        let path = root.path().join(format!("{i}.zip"));
        zip(&path, names);
        assert!(extract_target(
            &path,
            &target(&path, vec!["expected".into()]),
            &root.path().join(format!("extract{i}"))
        )
        .is_err());
    }
    let path = root.path().join("links.zip");
    let mut writer = zip::ZipWriter::new(fs::File::create(&path).unwrap());
    writer
        .add_symlink("link", "outside", zip::write::SimpleFileOptions::default())
        .unwrap();
    writer.finish().unwrap();
    assert!(extract_target(
        &path,
        &target(&path, vec!["link".into()]),
        &root.path().join("links")
    )
    .is_err());
    assert!(!root.path().join("escape").exists());
}
#[test]
fn t8_smoke_check_rollback_restores_exact_binaries() {
    let f = Fixture::new();
    let p = Platform {
        fail_smoke: true,
        running: Cell::new(true),
        ..Default::default()
    };
    assert!(commit_using(&f.options(), &p, verify)
        .unwrap_err()
        .to_string()
        .contains("rolled back"));
    f.old_bytes();
    assert!(p.running.get());
}
#[test]
fn t9_wrong_ipc_version_and_timeout_restart_previous_daemon() {
    for no_response in [false, true] {
        let f = Fixture::new();
        let p = Platform {
            bad_probe: Some(no_response),
            running: Cell::new(true),
            ..Default::default()
        };
        assert!(commit_using(&f.options(), &p, verify)
            .unwrap_err()
            .to_string()
            .contains("rolled back"));
        f.old_bytes();
        assert_eq!(*p.events.borrow(), ["stop", "start", "stop", "start"]);
        assert!(!f.state.join("update-journal.json").exists());
    }
}
#[test]
fn t11_lock_child() {
    let Some(root) = std::env::var_os("HYPHA_TEST_LOCK_ROOT") else {
        return;
    };
    let f = Fixture::new();
    let (m, s) = signed(&f.manifest, "key-2", &SECRET);
    let checked = finish_check(&f.check_options("1.0.0"), m, s, f.manifest.clone()).unwrap();
    let root = Path::new(&root);
    assert!(stage(&checked, root, &mut |_| panic!(
        "download began while locked"
    ))
    .unwrap_err()
    .to_string()
    .contains("another update download"));
    let p = Platform::default();
    let mut options = f.options();
    options.state_dir = root;
    assert!(commit_using(&options, &p, verify)
        .unwrap_err()
        .to_string()
        .contains("another update installation"));
    f.old_bytes();
    assert!(p.events.borrow().is_empty());
}
#[test]
fn t11_parallel_processes_cannot_acquire_either_lock() {
    let root = tempdir().unwrap();
    let _download = lock(&root.path().join("download.lock"), "download busy").unwrap();
    let _update = lock(&root.path().join("update.lock"), "update busy").unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "fault_tests::t11_lock_child"])
        .env("HYPHA_TEST_LOCK_ROOT", root.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
}

#[cfg(unix)]
#[test]
fn crash_after_file_swap_recovers_before_retry() {
    use crate::journal::{atomic_json, Journal, Phase, Swap};
    let f = Fixture::new();
    let installed = f.layout.cli_path();
    let work = f._root.path().join("interrupted-swap");
    let private = f.state.join("interrupted-extract");
    fs::create_dir(&work).unwrap();
    fs::create_dir(&private).unwrap();
    let backup = work.join("old.hypha-bak");
    let candidate = work.join("new");
    fs::hard_link(&installed, &backup).unwrap();
    fs::write(&candidate, b"partly-installed").unwrap();
    fs::rename(&candidate, &installed).unwrap();
    atomic_json(
        &f.state.join("update-journal.json"),
        &Journal {
            phase: Phase::Swapping,
            swaps: vec![Swap {
                target: installed,
                prepared: candidate,
                backup,
                original: true,
                bundle_identity: None,
            }],
            work_dir: private,
            was_running: false,
            version: "2.0.0".into(),
            sequence: 20,
            previous_version: "1.0.0".into(),
        },
    )
    .unwrap();
    let p = Platform::default();
    for _ in 0..2 {
        crate::commit::recover(&f.state, &p).unwrap();
        f.old_bytes();
    }
    assert!(!work.exists());
    assert_eq!(crate::journal::last_sequence(&f.state).unwrap(), 0);
}

#[test]
fn verified_install_records_sequence_and_prevents_replay() {
    let f = Fixture::new();
    let p = Platform {
        running: Cell::new(true),
        ..Default::default()
    };
    let installed = commit_using(&f.options(), &p, verify).unwrap();
    assert_eq!(installed.version, "2.0.0");
    assert_eq!(crate::journal::last_sequence(&f.state).unwrap(), 20);
    assert!(!f.state.join("update-journal.json").exists());
    assert_eq!(*p.events.borrow(), ["stop", "start"]);
    assert_eq!(
        fs::read(f.layout.cli_path()).unwrap(),
        format!("new:{}", strategy::cli_bin_name()).as_bytes()
    );
    assert!(commit_using(&f.options(), &p, verify)
        .unwrap_err()
        .to_string()
        .contains("release sequence"));
    assert_eq!(*p.events.borrow(), ["stop", "start"]);
}
