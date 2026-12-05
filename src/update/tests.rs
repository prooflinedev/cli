use super::*;

fn archive(name: &str, kind: tar::EntryType, content: &[u8]) -> Vec<u8> {
    let gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let mut builder = tar::Builder::new(gzip);
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(kind);
    header.set_mode(0o755);
    header.set_size(content.len() as u64);
    if kind.is_symlink() {
        header.set_link_name("/tmp/foreign").unwrap();
    }
    header.set_cksum();
    builder.append_data(&mut header, name, content).unwrap();
    builder.into_inner().unwrap().finish().unwrap()
}

#[test]
fn integrity_and_archive_refusals_preserve_installed_binary() {
    let directory = tempfile::tempdir().unwrap();
    let destination = directory.path().join("proofline");
    fs::write(&destination, b"old binary").unwrap();
    let good = archive("proofline", tar::EntryType::Regular, b"new binary");
    let digest = format!("{:x}", Sha256::digest(&good));
    let sums = format!("{digest}  release.tar.gz\n");
    verify(&good, sums.as_bytes(), "release.tar.gz").unwrap();
    for invalid in [
        format!("{}  release.tar.gz\n", "0".repeat(64)),
        format!("{sums}{sums}"),
        format!("{digest}  other.tar.gz\n"),
    ] {
        assert!(
            verify_and_replace(&good, invalid.as_bytes(), "release.tar.gz", &destination).is_err()
        );
        assert_eq!(fs::read(&destination).unwrap(), b"old binary");
    }
    for bad in [
        archive("foreign", tar::EntryType::Regular, b"foreign"),
        archive("proofline", tar::EntryType::Symlink, b""),
        archive("proofline", tar::EntryType::Regular, b""),
        b"broken gzip".to_vec(),
    ] {
        assert!(replace(&bad, &destination).is_err());
        assert_eq!(fs::read(&destination).unwrap(), b"old binary");
    }
    replace(&good, &destination).unwrap();
    assert_eq!(fs::read(&destination).unwrap(), b"new binary");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            fs::metadata(destination).unwrap().permissions().mode() & 0o777,
            0o755
        );
    }
}

#[test]
fn versions_cannot_inject_paths_or_notices_or_trigger_a_downgrade() {
    for invalid in [
        "1.2",
        "1.2.3/evil",
        "1.2.3\nnotice",
        "1.2.3-beta",
        "-1.2.3",
        "1..3",
        "999999999999999999999999.2.3",
    ] {
        assert!(version(invalid).is_err(), "{invalid}");
        assert!(!newer(invalid));
    }
    // One major release above the build's own: the distribution bot raises
    // the crate's version, so a fixed version goes stale (main was red from
    // 2026-11-27 when it reached 0.10.0).
    let major: u64 = env!("CARGO_PKG_VERSION")
        .split('.')
        .next()
        .and_then(|major| major.parse().ok())
        .unwrap();
    assert!(newer(&format!("{}.0.0", major + 1)));
    assert!(!newer(env!("CARGO_PKG_VERSION")));
    assert!(!newer("0.0.9"));
}

#[test]
fn installer_directory_and_bounded_cache() {
    let directory = tempfile::tempdir().unwrap();
    let binary = directory.path().join("proofline");
    fs::write(&binary, b"binary").unwrap();
    let binary = fs::canonicalize(binary).unwrap();
    assert_eq!(install_path(&binary, directory.path()).unwrap(), binary);
    // A binary elsewhere gets the same refusal whether or not the installer
    // directory exists, and it names the variable for a custom one.
    let foreign = directory.path().join("cargo/proofline");
    let installer = directory.path().join("bin");
    fs::create_dir_all(&installer).unwrap();
    let existing = install_path(&foreign, &installer).unwrap_err().to_string();
    fs::remove_dir(&installer).unwrap();
    let missing = install_path(&foreign, &installer).unwrap_err().to_string();
    assert_eq!(existing, missing);
    assert!(missing.contains("PROOFLINE_INSTALL_DIR"), "{missing}");
    let cache = directory.path().join("cache/update.json");
    write_cache(
        &cache,
        &Cache {
            checked: now(),
            latest: Some("9.1.0".to_owned()),
        },
    )
    .unwrap();
    // A fresh cached result schedules no child, and survives the next invocation.
    prepare_check(&cache, &["--json".into()], true, true, || {
        anyhow::bail!("a fresh cache must not launch discovery")
    })
    .unwrap();
    assert_eq!(read_cache(&cache).unwrap().latest.as_deref(), Some("9.1.0"));
    fs::write(&cache, vec![b' '; 1025]).unwrap();
    assert!(read_cache(&cache).is_err());
}

#[test]
fn background_discovery_requires_console_output_only_on_windows() {
    for stdout in [false, true] {
        for stderr in [false, true] {
            assert!(detachable(false, stdout, stderr));
            assert_eq!(detachable(true, stdout, stderr), stdout && stderr);
        }
    }
}

#[test]
fn deferred_discovery_preserves_cache_and_the_next_console_attempt() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("update.json");
    let args = ["status".into()];
    assert!(
        prepare_check(&path, &args, true, false, || {
            panic!("deferred discovery must not launch a child")
        })
        .unwrap()
        .is_none()
    );
    assert!(!path.exists());
    write_cache(
        &path,
        &Cache {
            checked: 1,
            latest: Some("9.0.0".to_owned()),
        },
    )
    .unwrap();
    let original = fs::read(&path).unwrap();
    let latest = prepare_check(&path, &args, true, false, || {
        panic!("a stale cache must not bypass deferred discovery")
    })
    .unwrap();
    assert_eq!(latest.as_deref(), Some("9.0.0"));
    assert_eq!(fs::read(&path).unwrap(), original);
    assert!(
        prepare_check(&path, &["--json".into()], true, false, || {
            panic!("a quiet command must not bypass deferred discovery")
        })
        .unwrap()
        .is_none()
    );
    assert_eq!(fs::read(&path).unwrap(), original);
    let mut launched = false;
    prepare_check(&path, &args, true, true, || {
        launched = true;
        Ok(())
    })
    .unwrap();
    assert!(launched);
    let cache = read_cache(&path).unwrap();
    assert!(cache.checked > 1);
    assert_eq!(cache.latest.as_deref(), Some("9.0.0"));
    prepare_check(&path, &args, true, true, || {
        panic!("the successful attempt must still be throttled")
    })
    .unwrap();
}

#[tokio::test]
async fn discovery_rejects_bad_bounded_and_offline_responses() {
    use axum::{Router, routing::get};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new()
                .route("/valid", get(|| async { "10.2.0\n" }))
                .route("/invalid", get(|| async { "<html>" }))
                .route("/large", get(|| async { "9".repeat(129) }))
                .route(
                    "/slow",
                    get(|| async {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        "10.2.0"
                    }),
                ),
        )
        .await
        .unwrap();
    });
    let http = crate::api::client_builder()
        // Successful local requests still need scheduling time on a busy CI worker.
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    assert_eq!(
        latest_from(&http, &format!("{address}/valid"))
            .await
            .unwrap(),
        "10.2.0"
    );
    for path in ["invalid", "large", "missing"] {
        assert!(
            latest_from(&http, &format!("{address}/{path}"))
                .await
                .is_err()
        );
    }
    let short_deadline = crate::api::client_builder()
        .timeout(Duration::from_millis(50))
        .build()
        .unwrap();
    let timeout = latest_from(&short_deadline, &format!("{address}/slow"))
        .await
        .unwrap_err();
    assert!(
        timeout
            .downcast_ref::<reqwest::Error>()
            .is_some_and(reqwest::Error::is_timeout)
    );
    // Production clients refuse HTTP before a release request can leave the process.
    assert!(
        latest_from(
            &client(Duration::from_secs(1)).unwrap(),
            &format!("{address}/valid")
        )
        .await
        .is_err()
    );
    server.abort();
    assert!(server.await.unwrap_err().is_cancelled());
    assert!(
        latest_from(&http, &format!("{address}/valid"))
            .await
            .is_err()
    );
}

#[test]
fn notices_are_suppressed_for_machine_and_hook_commands() {
    let cache = Cache {
        checked: now(),
        latest: Some("9.0.0".to_owned()),
    };
    for args in [
        vec!["hook", "run", "pre-commit"],
        vec!["hooks", "install"],
        vec!["review", "--json"],
        vec!["findings", "--sarif"],
        vec!["ci", "review"],
    ]
    .into_iter()
    .chain(QUIET_ARGUMENTS.map(|argument| vec!["status", argument]))
    {
        let args: Vec<_> = args.into_iter().map(std::ffi::OsString::from).collect();
        assert!(suggestion(&cache, &args, true).is_none(), "{args:?}");
    }
    assert!(suggestion(&cache, &["status".into()], false).is_none());
    let latest = suggestion(&cache, &["status".into()], true).unwrap();
    // Only a binary `proofline update` replaces is told to run it.
    for (updater, suggests_command) in [
        (Updater::Command, true),
        (Updater::WindowsDownload, false),
        (Updater::Original, false),
    ] {
        let shown = notice(&latest, updater);
        assert!(shown.contains("9.0.0"), "{shown}");
        assert_eq!(
            shown.contains("proofline update"),
            suggests_command,
            "{shown}"
        );
    }
}

// This same test executable supplies a real child fixture. All endpoint and
// fixture-mode injection lives in cfg(test), never in the customer binary.
#[tokio::test]
async fn detached_discovery_is_serialized_and_notices_arrive_on_the_next_invocation() {
    use axum::{Router, routing::get};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    const MODE: &str = "PROOFLINE_DISCOVERY_FIXTURE_MODE";
    const CACHE: &str = "PROOFLINE_DISCOVERY_FIXTURE_CACHE";
    const ADDRESS: &str = "PROOFLINE_DISCOVERY_FIXTURE_ADDRESS";
    const TEST: &str =
        "update::tests::detached_discovery_is_serialized_and_notices_arrive_on_the_next_invocation";
    if let Ok(mode) = std::env::var(MODE) {
        let path = PathBuf::from(std::env::var_os(CACHE).unwrap());
        let address = std::env::var(ADDRESS).unwrap();
        if mode == "worker" {
            assert!(std::env::var_os("PROOFLINE_TOKEN").is_none());
            assert!(std::env::var_os("AWS_SECRET_ACCESS_KEY").is_none());
            let http = crate::api::client_builder()
                .timeout(Duration::from_secs(10))
                .build()
                .unwrap();
            refresh(&http, &address, path).await.unwrap();
        } else {
            assert_eq!(mode, "invocation");
            let mut worker = checker_command(&std::env::current_exe().unwrap());
            worker
                .args(["--exact", TEST, "--nocapture"])
                .env(MODE, "worker")
                .env(CACHE, &path)
                .env(ADDRESS, address);
            let latest = tokio::task::spawn_blocking(move || {
                prepare_check(&path, &["status".into()], true, may_detach(), || {
                    spawn_check(worker)
                })
            })
            .await
            .unwrap()
            .unwrap();
            if let Some(latest) = latest {
                println!("{}", notice(&latest, Updater::Command));
            }
        }
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let cache = directory.path().join("update.json");
    let received = Arc::new(AtomicUsize::new(0));
    let release = Arc::new(tokio::sync::Notify::new());
    let request_count = Arc::clone(&received);
    let response_gate = Arc::clone(&release);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}/latest", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new().route(
                "/latest",
                get(move || {
                    let count = Arc::clone(&request_count);
                    let gate = Arc::clone(&response_gate);
                    async move {
                        count.fetch_add(1, Ordering::SeqCst);
                        gate.notified().await;
                        "9.0.0\n"
                    }
                }),
            ),
        )
        .await
        .unwrap();
    });
    let invoke = || {
        let mut command = checker_command(&std::env::current_exe().unwrap());
        command
            .args(["--exact", TEST, "--nocapture"])
            .env(MODE, "invocation")
            .env(CACHE, &cache)
            .env(ADDRESS, &address)
            .env("PROOFLINE_TOKEN", "must-not-reach-worker")
            .env("AWS_SECRET_ACCESS_KEY", "must-not-reach-worker");
        tokio::process::Command::from(command)
    };
    let mut invocations = Vec::new();
    for _ in 0..4 {
        let mut command = invoke();
        invocations.push(tokio::spawn(async move { command.output().await.unwrap() }));
    }
    // Every invocation must finish with the server gated: Unix children keep
    // checking in the background; captured Windows invocations defer discovery.
    // Inherited output pipes would fail this deadline too.
    for invocation in invocations {
        let output = tokio::time::timeout(Duration::from_secs(5), invocation)
            .await
            .unwrap()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(
            !String::from_utf8(output.stdout)
                .unwrap()
                .contains("run 'proofline update'")
        );
    }
    if cfg!(windows) {
        assert_eq!(received.load(Ordering::SeqCst), 0);
        assert!(!cache.exists());
        // A previous console check's result still survives a deferred check.
        write_cache(
            &cache,
            &Cache {
                checked: 1,
                latest: Some("9.0.0".to_owned()),
            },
        )
        .unwrap();
    } else {
        tokio::time::timeout(Duration::from_secs(5), async {
            while received.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(received.load(Ordering::SeqCst), 1);
        assert!(read_cache(&cache).unwrap().latest.is_none());
        release.notify_one();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if read_cache(&cache).is_ok_and(|value| value.latest.as_deref() == Some("9.0.0")) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }
    let output = invoke().output().await.unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .contains("run 'proofline update'")
    );
    assert_eq!(received.load(Ordering::SeqCst), usize::from(!cfg!(windows)));
    server.abort();
    assert!(server.await.unwrap_err().is_cancelled());
}

/// `current_exe` is not canonical on every platform (macOS reports the path
/// the binary was started through), so an installer directory reached through
/// a symbolic link is still the installer directory.
#[cfg(unix)]
#[test]
fn installer_directory_reached_through_a_symlink() {
    let root = tempfile::tempdir().unwrap();
    let real = root.path().join("real-bin");
    fs::create_dir_all(&real).unwrap();
    fs::write(real.join("proofline"), b"binary").unwrap();
    let linked = root.path().join("linked-bin");
    std::os::unix::fs::symlink(&real, &linked).unwrap();

    let expected = fs::canonicalize(real.join("proofline")).unwrap();
    assert_eq!(
        install_path(&linked.join("proofline"), &linked).unwrap(),
        expected
    );
    assert_eq!(install_path(&expected, &linked).unwrap(), expected);
}

/// A package manager's symbolic link in the installer directory is reported
/// as such, whichever path `current_exe` gives for it: the link on macOS, its
/// target on Linux.
#[cfg(unix)]
#[test]
fn installed_symlink_is_reported_as_a_symlink() {
    let root = tempfile::tempdir().unwrap();
    let store = root.path().join("store");
    fs::create_dir_all(&store).unwrap();
    fs::write(store.join("proofline"), b"binary").unwrap();
    let bin = root.path().join("bin");
    fs::create_dir_all(&bin).unwrap();
    std::os::unix::fs::symlink(store.join("proofline"), bin.join("proofline")).unwrap();

    for executable in [
        bin.join("proofline"),
        fs::canonicalize(store.join("proofline")).unwrap(),
    ] {
        let error = install_path(&executable, &bin).unwrap_err().to_string();
        assert!(error.contains("symbolic link"), "{executable:?}: {error}");
    }
}
