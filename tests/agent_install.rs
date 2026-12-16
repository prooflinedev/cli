//! The noninteractive install contract exercised through the shipped binary.

use std::fs;
use std::io;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::thread;

use serde_json::{Value, json};
use tempfile::TempDir;

fn command(binary: &Path, home: &Path) -> Command {
    let mut command = Command::new(binary);
    command
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env_remove("CODEX_HOME")
        .env_remove("CLAUDE_CONFIG_DIR")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("PROOFLINE_CLERK_DISCOVERY")
        .env_remove("PROOFLINE_CLERK_ISSUER")
        .env_remove("PROOFLINE_CLERK_CLIENT_ID")
        .env_remove("PROOFLINE_CA_CERT")
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        // Sign-ins come from the credential file under `home`, never the
        // keychain of the person running the tests.
        .env("XDG_CONFIG_HOME", home)
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/proofline-test-unavailable-bus",
        )
        .stdin(Stdio::null());
    command
}

fn run_output(command: &mut Command) -> Output {
    // On Linux, a sibling test thread that forks while `fs::copy` holds a
    // write descriptor to the freshly copied binary can briefly trigger
    // `ETXTBSY` until the child reaches `execve`, a window of microseconds.
    for _ in 0..1000 {
        match command.output() {
            Ok(output) => return output,
            Err(error) if error.kind() == io::ErrorKind::ExecutableFileBusy => thread::yield_now(),
            Err(error) => panic!("failed to run command: {error}"),
        }
    }
    command.output().unwrap()
}

#[test]
fn unattended_registration_preserves_settings_and_uses_the_installed_binary() {
    let root = TempDir::new().unwrap();
    let home = root.path().join("home");
    let directory = root.path().join("install with spaces 東京");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&directory).unwrap();
    let binary = directory.join(if cfg!(windows) {
        "proofline.exe"
    } else {
        "proofline"
    });
    let source = Path::new(env!("CARGO_BIN_EXE_proofline"));
    if fs::hard_link(source, &binary).is_err() {
        fs::copy(source, &binary).unwrap();
    }
    let executable = binary.canonicalize().unwrap();
    for (client, relative) in [
        ("claude-code", ".claude.json"),
        ("cursor", ".cursor/mcp.json"),
        ("codex", ".codex/config.toml"),
    ] {
        let path = home.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let original = if client == "codex" {
            "# preserved\nmodel = 'chosen-model'\n".to_owned()
        } else {
            json!({"projects": {"private-project": {"hasTrustDialogAccepted": false}},
                "mcpServers": {"other": {"command": "other-server"}}})
            .to_string()
        };
        fs::write(&path, &original).unwrap();
        let installed =
            run_output(command(&binary, &home).args(["agent", "install", client, "--yes"]));
        assert!(
            installed.status.success(),
            "{}",
            String::from_utf8_lossy(&installed.stderr)
        );
        let bytes = fs::read_to_string(&path).unwrap();
        let server = if client == "codex" {
            assert!(bytes.starts_with(&original));
            let config: toml::Value = toml::from_str(&bytes).unwrap();
            serde_json::to_value(&config["mcp_servers"]["proofline"]).unwrap()
        } else {
            let mut config: Value = serde_json::from_str(&bytes).unwrap();
            let server = config["mcpServers"]
                .as_object_mut()
                .unwrap()
                .remove("proofline")
                .unwrap();
            assert_eq!(config, serde_json::from_str::<Value>(&original).unwrap());
            server
        };
        // `current_exe` does not resolve symlinks on macOS (`/var` -> `/private/var`),
        // so compare the recorded path after resolving it the same way.
        let recorded = Path::new(server["command"].as_str().unwrap());
        assert_eq!(recorded.canonicalize().unwrap(), executable);
        assert_eq!(
            server["args"],
            json!(["--base-url", "https://proofline.sh", "mcp"])
        );
        let replay =
            run_output(command(&binary, &home).args(["agent", "install", client, "--yes"]));
        assert!(replay.status.success());
        assert_eq!(fs::read_to_string(&path).unwrap(), bytes);
    }
}

#[test]
fn install_messages_name_the_configuration_by_its_plain_path() {
    let root = TempDir::new().unwrap();
    // A space and a backslash would show as escapes in a quoted Debug path;
    // Windows paths hold backslashes already.
    let home = root.path().join(if cfg!(windows) {
        "home with space"
    } else {
        "home with \\ space"
    });
    fs::create_dir_all(&home).unwrap();
    let target = home.join(".claude.json");
    let binary = Path::new(env!("CARGO_BIN_EXE_proofline"));
    let install = || {
        let output = command(binary, &home)
            .args(["agent", "install", "claude-code", "--yes"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stderr).unwrap()
    };

    let installed = install();
    assert!(
        installed.contains(&format!("Added Proofline to {}. ", target.display())),
        "{installed}"
    );
    let replay = install();
    assert!(
        replay.contains(&format!(
            "A proofline entry already exists in {}; ",
            target.display()
        )),
        "{replay}"
    );
}

#[test]
fn unattended_confirmation_keeps_refusals_and_manual_preview() {
    let home = TempDir::new().unwrap();
    let binary = Path::new(env!("CARGO_BIN_EXE_proofline"));
    let path = home.path().join(".claude.json");
    let private = "{\"private-canary\":true,\"mcpServers\":[]}";
    fs::write(&path, private).unwrap();
    let refused = command(binary, home.path())
        .args(["agent", "install", "claude", "--yes"])
        .output()
        .unwrap();
    assert!(!refused.status.success());
    assert!(!String::from_utf8_lossy(&refused.stderr).contains("private-canary"));
    assert_eq!(fs::read_to_string(&path).unwrap(), private);
    fs::remove_file(&path).unwrap();
    let custom = home.path().join("custom");
    let preview = command(binary, home.path())
        .env("CLAUDE_CONFIG_DIR", &custom)
        .args(["agent", "install", "claude-code", "--print"])
        .output()
        .unwrap();
    assert!(preview.status.success());
    assert!(serde_json::from_slice::<Value>(&preview.stdout).is_ok());
    assert!(!path.exists());
    assert!(!custom.exists());
    let installed = command(binary, home.path())
        .env("CLAUDE_CONFIG_DIR", &custom)
        .args([
            "agent",
            "install",
            "claude-code",
            "--scope",
            "user",
            "--yes",
        ])
        .output()
        .unwrap();
    assert!(
        installed.status.success(),
        "{}",
        String::from_utf8_lossy(&installed.stderr)
    );
    assert!(!path.exists());
    assert_eq!(
        fs::read(custom.join(".claude.json")).unwrap(),
        preview.stdout
    );

    let project = home.path().join("workspace");
    fs::create_dir_all(project.join(".git")).unwrap();
    let installed = command(binary, home.path())
        .env("CLAUDE_CONFIG_DIR", &custom)
        .current_dir(&project)
        .args(["agent", "install", "claude", "--scope", "project", "--yes"])
        .output()
        .unwrap();
    assert!(
        installed.status.success(),
        "{}",
        String::from_utf8_lossy(&installed.stderr)
    );
    assert_eq!(fs::read(project.join(".mcp.json")).unwrap(), preview.stdout);
}

#[cfg(unix)]
#[test]
fn without_git_registration_names_the_recovery_and_a_repository_still_refuses() {
    let root = TempDir::new().unwrap();
    let no_git = root.path().join("no-git");
    let home = root.path().join("home");
    fs::create_dir_all(&no_git).unwrap();
    fs::create_dir_all(&home).unwrap();
    let binary = Path::new(env!("CARGO_BIN_EXE_proofline"));
    let run = |args: &[&str]| {
        command(binary, &home)
            .env("PATH", &no_git)
            .args(args)
            .output()
            .unwrap()
    };
    let missing = run(&["agent", "install", "codex", "--yes"]);
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("install Git"));
    assert_eq!(fs::read_dir(&home).unwrap().count(), 0);
    let preview = run(&["agent", "install", "codex", "--print"]);
    assert!(preview.status.success());
    assert!(toml::from_str::<toml::Value>(std::str::from_utf8(&preview.stdout).unwrap()).is_ok());
    fs::create_dir_all(home.join(".git")).unwrap();
    let repository = run(&["agent", "install", "codex", "--yes"]);
    assert!(!repository.status.success());
    let refused = String::from_utf8_lossy(&repository.stderr);
    assert!(refused.contains("Git working tree") && !refused.contains("install Git"));
    assert_eq!(fs::read_dir(&home).unwrap().count(), 1);
}

#[test]
fn setup_flags_skip_absent_agents_and_report_one_line() {
    let home = TempDir::new().unwrap();
    let binary = Path::new(env!("CARGO_BIN_EXE_proofline"));
    let run = |args: &[&str]| {
        let output = command(binary, home.path())
            .args(["agent", "install"])
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stdout.is_empty());
        String::from_utf8(output.stderr).unwrap()
    };

    for client in ["claude-code", "cursor", "codex"] {
        assert_eq!(run(&[client, "--yes", "--if-present", "--quiet"]), "");
    }
    assert_eq!(fs::read_dir(home.path()).unwrap().count(), 0);
    let absent = run(&["codex", "--yes", "--if-present"]);
    assert_eq!(absent.lines().count(), 1, "{absent}");
    assert!(absent.starts_with("No Codex configuration in "), "{absent}");
    assert_eq!(fs::read_dir(home.path()).unwrap().count(), 0);

    // A `.claude` directory alone shows Claude Code is set up; Cursor shows
    // by its directory before it has an MCP file.
    fs::create_dir_all(home.path().join(".claude")).unwrap();
    fs::create_dir_all(home.path().join(".cursor")).unwrap();
    for (client, relative) in [
        ("claude-code", ".claude.json"),
        ("cursor", ".cursor/mcp.json"),
    ] {
        let target = home.path().canonicalize().unwrap().join(relative);
        let added = run(&[client, "--yes", "--if-present", "--quiet"]);
        assert_eq!(added, format!("Added Proofline to {}.\n", target.display()));
        assert!(target.is_file());
        let replay = run(&[client, "--yes", "--if-present", "--quiet"]);
        assert_eq!(replay.lines().count(), 1, "{replay}");
        assert!(replay.contains("already exists"), "{replay}");
    }
    assert!(!home.path().join(".codex").exists());

    for refused in [
        vec!["cursor", "--quiet"],
        vec!["cursor", "--if-present", "--print"],
    ] {
        let output = command(binary, home.path())
            .args(["agent", "install"])
            .args(&refused)
            .output()
            .unwrap();
        assert!(!output.status.success(), "{refused:?}");
    }
}

/// Installs into a fresh home for `origin`, with `environment` set and a device
/// sign-in stored in the credential file for the console `stored` names, and
/// returns the install message.
#[cfg(all(unix, not(target_vendor = "apple")))]
fn install_message(
    origin: Option<&str>,
    stored: Option<&str>,
    environment: &[(&str, &str)],
) -> String {
    use std::os::unix::fs::PermissionsExt as _;

    let root = TempDir::new().unwrap();
    let home = root.path();
    if let Some(key) = stored {
        let directory = home.join("proofline");
        fs::create_dir_all(&directory).unwrap();
        let file = directory.join("credentials.json");
        let record = json!({"token": "pl_test_token",
            "organization_id": "00000000-0000-4000-8000-000000000001",
            "scope": "reviews:read"});
        fs::write(&file, json!({ key: record }).to_string()).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let mut install = command(Path::new(env!("CARGO_BIN_EXE_proofline")), home);
    install.env(
        "PATH",
        prepend_path(Path::new(env!("CARGO_BIN_EXE_proofline")).parent().unwrap()),
    );
    install.envs(environment.iter().copied());
    if let Some(origin) = origin {
        install.args(["--base-url", origin]);
    }
    let output = install
        .args(["agent", "install", "claude-code", "--yes"])
        .output()
        .unwrap();
    let message = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "{message}");
    message
}

/// A console on a local port that answers every request with `status` and
/// `body`, as `/auth/clerk/cli-config` would, and returns its origin.
#[cfg(all(unix, not(target_vendor = "apple")))]
fn console(status: &'static str, body: &'static str) -> String {
    use std::io::{Read as _, Write as _};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut request = Vec::new();
            let mut buffer = [0; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                match stream.read(&mut buffer) {
                    Ok(0) | Err(_) => break,
                    Ok(read) => request.extend_from_slice(&buffer[..read]),
                }
            }
            let response = format!(
                "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes());
        }
    });
    origin
}

const CLERK_DEFAULT: &str =
    r#"{"issuer":"https://clerk.proofline.example","client_id":"cli","default":true}"#;

#[cfg(all(unix, not(target_vendor = "apple")))]
#[test]
fn without_a_sign_in_install_names_login_for_members_and_init_for_administrators() {
    let legacy = console("404 Not Found", "{}");
    let message = install_message(Some(&legacy), None, &[]);
    let proofline = format!("proofline --base-url {legacy} ");
    assert!(
        message.contains(&format!(
            "Run `{proofline}login` for review access, or `{proofline}init` if you are an administrator setting up the organization."
        )),
        "{message}"
    );
    assert!(!message.contains("--mcp"), "{message}");

    // A deployment that publishes Clerk settings without making Clerk its
    // default still signs in with the device sign-in.
    let optional = console(
        "200 OK",
        r#"{"issuer":"https://clerk.proofline.example","client_id":"cli","default":false}"#,
    );
    let message = install_message(Some(&optional), None, &[]);
    assert!(message.contains("for review access"), "{message}");
    assert!(!message.contains("--mcp"), "{message}");
}

#[cfg(all(unix, not(target_vendor = "apple")))]
#[test]
fn without_a_sign_in_on_clerk_install_names_the_mcp_consent_for_the_chosen_organization() {
    let clerk = console("200 OK", CLERK_DEFAULT);
    let message = install_message(Some(&clerk), None, &[]);
    let proofline = format!("proofline --base-url {clerk} ");
    assert!(
        message.contains(&format!(
            "Run `{proofline}login` to choose your organization and `{proofline}status` to read its ID, then `{proofline}login --mcp --org ORGANIZATION_ID` to let the coding agent use it. If you are an administrator setting up the organization, run `{proofline}init` first."
        )),
        "{message}"
    );

    // Explicit Clerk settings choose Clerk without asking the deployment, and
    // the default console needs no --base-url.
    let message = install_message(
        None,
        None,
        &[
            ("PROOFLINE_CLERK_ISSUER", "https://clerk.proofline.example"),
            ("PROOFLINE_CLERK_CLIENT_ID", "cli"),
        ],
    );
    assert!(
        message.contains(
            "Run `proofline login` to choose your organization and `proofline status` to read its ID, then `proofline login --mcp --org ORGANIZATION_ID`"
        ),
        "{message}"
    );
}

#[cfg(all(unix, not(target_vendor = "apple")))]
#[test]
fn with_a_stored_sign_in_install_names_no_sign_in_command() {
    for origin in [None, Some("https://staging.proofline.example")] {
        let console = origin.unwrap_or("https://proofline.sh");
        let message = install_message(origin, Some(console), &[]);
        assert!(
            message.contains(&format!(
                "The coding agent uses this CLI's sign-in to {console}.\n"
            )),
            "{message}"
        );
        assert!(!message.contains(" login"), "{message}");
        assert!(!message.contains(" init"), "{message}");
    }

    // A sign-in to another console is not the agent's.
    let legacy = console("404 Not Found", "{}");
    let message = install_message(Some(&legacy), Some("https://proofline.sh"), &[]);
    assert!(message.contains("none is stored yet"), "{message}");
}

#[cfg(all(unix, not(target_vendor = "apple")))]
#[test]
fn sign_in_commands_keep_the_installed_executable_and_trust_when_shadowed() {
    let binary = Path::new(env!("CARGO_BIN_EXE_proofline"))
        .canonicalize()
        .unwrap();
    for (origin, commands) in [
        (console("404 Not Found", "{}"), &["login", "init"][..]),
        (
            console("200 OK", CLERK_DEFAULT),
            &[
                "login",
                "status",
                "login --mcp --org ORGANIZATION_ID",
                "init",
            ][..],
        ),
    ] {
        let home = TempDir::new().unwrap();
        let root = home.path().canonicalize().unwrap();
        let bundle = "team's root.pem";
        fs::copy(
            concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/ca-cert.pem"),
            root.join(bundle),
        )
        .unwrap();
        std::os::unix::fs::symlink("/bin/false", root.join("proofline")).unwrap();
        let output = command(&binary, &root)
            .current_dir(&root)
            .env("PATH", prepend_path(&root))
            .args([
                "--base-url",
                &origin,
                "--ca-cert",
                bundle,
                "agent",
                "install",
                "claude-code",
                "--yes",
            ])
            .output()
            .unwrap();
        let message = String::from_utf8(output.stderr).unwrap();
        assert!(output.status.success(), "{message}");
        let prefix = format!(
            r"{} --base-url {origin} --ca-cert '{}/team'\''s root.pem'",
            binary.display(),
            root.display()
        );
        for subcommand in commands {
            assert!(
                message.contains(&format!("`{prefix} {subcommand}`")),
                "{message}"
            );
        }
    }
}

#[cfg(all(unix, not(target_vendor = "apple")))]
fn prepend_path(directory: &Path) -> std::ffi::OsString {
    std::env::join_paths(
        std::iter::once(directory.to_path_buf())
            .chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
    )
    .unwrap()
}
