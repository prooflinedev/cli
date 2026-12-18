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
fn unattended_registration_preserves_settings_and_adds_the_hosted_server() {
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
        let expected = match client {
            "claude-code" => json!({"type": "http", "url": "https://proofline.sh/mcp"}),
            _ => json!({"url": "https://proofline.sh/mcp"}),
        };
        assert_eq!(server, expected, "{client}");
        let replay =
            run_output(command(&binary, &home).args(["agent", "install", client, "--yes"]));
        assert!(replay.status.success());
        assert_eq!(fs::read_to_string(&path).unwrap(), bytes);
    }
}

#[test]
fn install_messages_name_the_configuration_by_its_plain_path() {
    let root = TempDir::new().unwrap();
    let root_path = root.path().canonicalize().unwrap();
    // A space and a backslash would show as escapes in a quoted Debug path;
    // Windows paths hold backslashes already.
    let home = root_path.join(if cfg!(windows) {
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

#[test]
fn install_names_the_hosted_endpoint_and_the_clients_sign_in_step() {
    let binary = Path::new(env!("CARGO_BIN_EXE_proofline"));
    for (origin, url) in [
        (None, "https://proofline.sh/mcp"),
        (
            Some("https://staging.proofline.example"),
            "https://staging.proofline.example/mcp",
        ),
    ] {
        let home = TempDir::new().unwrap();
        let mut install = command(binary, home.path());
        if let Some(origin) = origin {
            install.args(["--base-url", origin]);
        }
        let output = run_output(install.args(["agent", "install", "claude-code", "--yes"]));
        let message = String::from_utf8(output.stderr).unwrap();
        assert!(output.status.success(), "{message}");
        assert!(
            message.contains(&format!(
                "Claude Code connects to {url}; run /mcp in Claude Code and choose proofline to sign in.\n"
            )),
            "{message}"
        );
        assert!(!message.contains("proofline login"), "{message}");
    }
}

#[test]
fn install_replaces_a_legacy_bridge_entry_and_keeps_other_servers() {
    let home = TempDir::new().unwrap();
    let binary = Path::new(env!("CARGO_BIN_EXE_proofline"));
    let path = home.path().join(".claude.json");
    let other = json!({"command": "other-server", "args": ["x"]});
    fs::write(
        &path,
        json!({"mcpServers": {
            "proofline": {"type": "stdio", "command": "/usr/local/bin/proofline",
                "args": ["--base-url", "https://proofline.sh", "--ca-cert", "/etc/ssl/root.pem", "mcp"]},
            "other": other
        }})
        .to_string(),
    )
    .unwrap();
    let output = run_output(command(binary, home.path()).args([
        "--base-url",
        "https://staging.proofline.example",
        "agent",
        "install",
        "claude-code",
        "--yes",
    ]));
    let message = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "{message}");
    assert!(
        message.contains("Replace the retired proofline stdio entry in"),
        "{message}"
    );
    let config: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(
        config["mcpServers"],
        json!({
            "proofline": {"type": "http", "url": "https://staging.proofline.example/mcp"},
            "other": other
        })
    );
}
