//! Process-level contracts for `proofline agent status`.

use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[cfg(unix)]
use std::os::unix::ffi::OsStrExt as _;
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt as _, symlink};

use serde_json::{Value, json};
use tempfile::TempDir;

const SECRET: &str = "private-status-canary";
const CLIENTS: [(&str, &str); 5] = [
    ("claude-code", ".claude.json"),
    ("codex", ".codex/config.toml"),
    ("cursor", ".cursor/mcp.json"),
    ("gemini", ".gemini/settings.json"),
    ("kiro", ".kiro/settings/mcp.json"),
];

fn command(home: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_proofline"));
    command
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env("LOCALAPPDATA", home.join("cache"))
        .env_remove("CODEX_HOME")
        .env_remove("CLAUDE_CONFIG_DIR")
        .env_remove("PROOFLINE_NO_UPDATE_CHECK")
        .env_remove("PROOFLINE_ORGANIZATION_ID")
        .env("PROOFLINE_TOKEN", SECRET)
        .stdin(Stdio::null());
    command
}

fn entries(root: &Path) -> Vec<(PathBuf, Option<Vec<u8>>)> {
    fn visit(root: &Path, path: &Path, entries: &mut Vec<(PathBuf, Option<Vec<u8>>)>) {
        for entry in fs::read_dir(path).unwrap() {
            let path = entry.unwrap().path();
            let relative = path.strip_prefix(root).unwrap().to_owned();
            if path.is_dir() {
                entries.push((relative, None));
                visit(root, &path, entries);
            } else {
                entries.push((relative, Some(fs::read(path).unwrap())));
            }
        }
    }
    let mut found = Vec::new();
    visit(root, root, &mut found);
    found.sort();
    found
}

fn check(home: &Path, command: &mut Command, code: i32, expected: &str) -> String {
    let before = entries(home);
    let output = command.output().unwrap();
    assert_eq!(output.status.code(), Some(code), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains(expected), "{text}");
    assert!(!text.contains(SECRET), "{text}");
    assert!(text.contains("Executable availability and MCP connectivity were not checked."));
    assert!(!text.contains("operational"), "{text}");
    assert_eq!(entries(home), before);
    text
}

fn status(home: &Path, client: &str, code: i32, expected: &str) -> String {
    check(
        home,
        command(home).args(["agent", "status", client]),
        code,
        expected,
    )
}

fn seed(home: &Path, relative: &str, bytes: &[u8]) -> PathBuf {
    let path = home.join(relative);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, bytes).unwrap();
    path
}

fn registration(home: &Path, client: &str, relative: &str, server: Value) -> PathBuf {
    let key = if client == "codex" {
        "mcp_servers"
    } else {
        "mcpServers"
    };
    let document = json!({key: {"proofline": server}, "private": SECRET});
    let bytes = if client == "codex" {
        toml::to_string(&document).unwrap()
    } else {
        document.to_string()
    };
    seed(home, relative, bytes.as_bytes())
}

fn server() -> Value {
    json!({"command": env!("CARGO_BIN_EXE_proofline"), "args": ["mcp"]})
}

#[test]
fn all_clients_report_missing_then_accept_installer_generated_entries_without_writes() {
    let home = TempDir::new().unwrap();
    for (client, relative) in CLIENTS {
        let path = home.path().join(relative);
        let missing = status(home.path(), client, 1, "Missing registration:");
        assert!(missing.contains(&format!("{path:?}")));
        assert!(missing.contains(&format!("proofline agent install {client}")));
        assert!(!missing.contains("CLIENT"));
        let preview = command(home.path())
            .env("PROOFLINE_NO_UPDATE_CHECK", "1")
            .args(["agent", "install", client, "--print"])
            .output()
            .unwrap();
        assert!(preview.status.success(), "{preview:?}");
        seed(home.path(), relative, &preview.stdout);
        let metadata = fs::metadata(&path).unwrap();
        let text = status(home.path(), client, 0, "Configuration valid:");
        assert!(
            text.contains("Configuration valid: Proofline registration structure is valid."),
            "{text}"
        );
        assert!(
            text.contains("Executable availability and MCP connectivity were not checked."),
            "{text}"
        );
        assert!(!text.contains("operational"), "{text}");
        assert_eq!(
            fs::metadata(&path).unwrap().modified().unwrap(),
            metadata.modified().unwrap()
        );
        assert_eq!(
            fs::metadata(&path).unwrap().permissions(),
            metadata.permissions()
        );
    }
}

#[test]
fn existing_configuration_without_proofline_reports_missing() {
    let home = TempDir::new().unwrap();
    for (client, relative) in CLIENTS {
        let content = if client == "codex" {
            "[mcp_servers.other]\ncommand = 'other'\n"
        } else {
            r#"{"mcpServers":{"other":{"command":"other"}}}"#
        };
        seed(home.path(), relative, content.as_bytes());
        let text = status(home.path(), client, 1, "Missing registration:");
        assert!(text.contains("No Proofline MCP server is registered"));
    }
}

#[test]
fn malformed_json_and_toml_and_wrong_shapes_report_invalid() {
    let home = TempDir::new().unwrap();
    for (client, relative) in CLIENTS {
        // Syntax error
        let bad_syntax = if client == "codex" {
            "[mcp_servers.proofline"
        } else {
            "{\"mcpServers\": "
        };
        seed(home.path(), relative, bad_syntax.as_bytes());
        status(home.path(), client, 1, "Invalid registration:");

        // Wrong top-level shape
        let bad_root = if client == "codex" {
            "mcp_servers = 'string'\n"
        } else {
            "[]"
        };
        seed(home.path(), relative, bad_root.as_bytes());
        status(home.path(), client, 1, "Invalid registration:");

        // Malformed proofline entry
        let bad_proofline = if client == "codex" {
            "[mcp_servers]\nproofline = 42\n"
        } else {
            r#"{"mcpServers":{"proofline":null}}"#
        };
        seed(home.path(), relative, bad_proofline.as_bytes());
        status(home.path(), client, 1, "Invalid registration:");

        // Missing command in proofline
        let missing_cmd = if client == "codex" {
            "[mcp_servers.proofline]\nargs = ['mcp']\n"
        } else {
            r#"{"mcpServers":{"proofline":{"args":["mcp"]}}}"#
        };
        seed(home.path(), relative, missing_cmd.as_bytes());
        status(home.path(), client, 1, "Invalid registration:");
    }
}

#[test]
fn offline_and_updater_guard_does_not_call_the_network() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let home = TempDir::new().unwrap();
    for client in ["claude-code", "codex"] {
        check(
            home.path(),
            command(home.path())
                .env("PROOFLINE_BASE_URL", &address)
                .args(["agent", "status", client]),
            1,
            "Missing registration:",
        );
    }
    registration(home.path(), "claude-code", ".claude.json", server());
    registration(home.path(), "codex", ".codex/config.toml", server());
    for client in ["claude-code", "codex"] {
        check(
            home.path(),
            command(home.path())
                .env("PROOFLINE_BASE_URL", &address)
                .args(["agent", "status", client]),
            0,
            "Configuration valid:",
        );
    }
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn custom_homes_do_not_fall_back_to_default_configuration_or_misleading_hints() {
    let home = TempDir::new().unwrap();
    registration(home.path(), "codex", ".codex/config.toml", server());
    let custom = home.path().join("custom");
    let text = check(
        home.path(),
        command(home.path())
            .env("CODEX_HOME", &custom)
            .args(["agent", "status", "codex"]),
        1,
        "Missing registration:",
    );
    assert!(text.contains(&format!("{:?}", custom.join("config.toml"))));
    assert!(text.contains("proofline agent install codex --print"));
    registration(home.path(), "codex", "custom/config.toml", server());
    check(
        home.path(),
        command(home.path())
            .env("CODEX_HOME", &custom)
            .args(["agent", "status", "codex"]),
        0,
        "Configuration valid:",
    );
    check(
        home.path(),
        command(home.path())
            .env("CODEX_HOME", "relative")
            .args(["agent", "status", "codex"]),
        0,
        "Unable to verify: The configuration path is relative",
    );
    check(
        home.path(),
        command(home.path())
            .env("CLAUDE_CONFIG_DIR", custom)
            .args(["agent", "status", "claude"]),
        0,
        "Unable to verify: CLAUDE_CONFIG_DIR",
    );
}

#[cfg(unix)]
#[test]
fn executable_marker_and_external_symlink_targets_are_never_modified_or_executed() {
    let home = TempDir::new().unwrap();
    let targets = TempDir::new().unwrap();
    let executable = targets.path().join("proofline");
    fs::write(
        &executable,
        b"#!/bin/sh\nprintf executed > \"$0.executed\"\nexit 99\n",
    )
    .unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
    for (client, relative) in [
        ("claude-code", ".claude.json"),
        ("codex", ".codex/config.toml"),
    ] {
        let target = registration(
            targets.path(),
            client,
            relative,
            json!({"command": executable, "args": ["mcp"]}),
        );
        let path = home.path().join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        symlink(&target, &path).unwrap();
        let before = entries(targets.path());
        let metadata = fs::metadata(&target).unwrap();
        status(home.path(), client, 0, "Configuration valid:");
        assert_eq!(entries(targets.path()), before);
        assert!(!targets.path().join("proofline.executed").exists());
        assert_eq!(
            fs::metadata(&target).unwrap().modified().unwrap(),
            metadata.modified().unwrap()
        );
        assert_eq!(
            fs::metadata(&target).unwrap().permissions(),
            metadata.permissions()
        );
        assert_eq!(fs::read_link(&path).unwrap(), target);
        fs::write(&target, vec![b' '; 1024 * 1024 + 1]).unwrap();
        let before = entries(targets.path());
        status(
            home.path(),
            client,
            0,
            "Unable to verify: Configuration exceeds",
        );
        assert_eq!(entries(targets.path()), before);
    }
}

#[test]
fn valid_local_status_ignores_malformed_and_irrelevant_environment_variables() {
    let home = TempDir::new().unwrap();
    registration(home.path(), "claude-code", ".claude.json", server());

    // Malformed PROOFLINE_ORGANIZATION_ID is ignored by status
    check(
        home.path(),
        command(home.path())
            .env("PROOFLINE_ORGANIZATION_ID", "not-a-valid-uuid")
            .args(["agent", "status", "claude-code"]),
        0,
        "Configuration valid:",
    );

    // Malformed PROOFLINE_BASE_URL is ignored by status
    check(
        home.path(),
        command(home.path())
            .env("PROOFLINE_BASE_URL", ":::not a valid url:::")
            .args(["agent", "status", "claude-code"]),
        0,
        "Configuration valid:",
    );

    // Unusable PROOFLINE_CA_CERT is ignored by status
    check(
        home.path(),
        command(home.path())
            .env(
                "PROOFLINE_CA_CERT",
                home.path().join("nonexistent_cert.pem"),
            )
            .args(["agent", "status", "claude-code"]),
        0,
        "Configuration valid:",
    );

    // Inherited PROOFLINE_TOKEN is ignored and never leaked by status
    let output = command(home.path())
        .env("PROOFLINE_TOKEN", SECRET)
        .args(["agent", "status", "claude-code"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("Configuration valid:"));
    assert!(!stdout.contains(SECRET));

    // Non-UTF-8 PROOFLINE_BASE_URL on Unix is ignored
    #[cfg(unix)]
    {
        check(
            home.path(),
            command(home.path())
                .env(
                    "PROOFLINE_BASE_URL",
                    std::ffi::OsStr::from_bytes(b"\xFF\xFE\xFD"),
                )
                .args(["agent", "status", "claude-code"]),
            0,
            "Configuration valid:",
        );
    }
}

#[test]
fn explicit_irrelevant_global_flags_are_rejected_with_usage_error() {
    let home = TempDir::new().unwrap();
    registration(home.path(), "claude-code", ".claude.json", server());

    // Explicit --base-url before and after subcommand
    for args in [
        vec![
            "--base-url",
            "https://example.com",
            "agent",
            "status",
            "claude-code",
        ],
        vec![
            "agent",
            "status",
            "claude-code",
            "--base-url",
            "https://example.com",
        ],
    ] {
        let output = command(home.path()).args(&args).output().unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(
            stderr.contains("--base-url is not supported for 'agent status'"),
            "{stderr}"
        );
    }

    // Explicit --org before and after subcommand
    for args in [
        vec![
            "--org",
            "00000000-0000-0000-0000-000000000000",
            "agent",
            "status",
            "claude-code",
        ],
        vec![
            "agent",
            "status",
            "claude-code",
            "--org",
            "00000000-0000-0000-0000-000000000000",
        ],
    ] {
        let output = command(home.path()).args(&args).output().unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(
            stderr.contains("--org is not supported for 'agent status'"),
            "{stderr}"
        );
    }

    // Explicit --ca-cert before and after subcommand
    for args in [
        vec!["--ca-cert", "cert.pem", "agent", "status", "claude-code"],
        vec!["agent", "status", "claude-code", "--ca-cert", "cert.pem"],
    ] {
        let output = command(home.path()).args(&args).output().unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(
            stderr.contains("--ca-cert is not supported for 'agent status'"),
            "{stderr}"
        );
    }
}

#[test]
fn ordinary_non_status_commands_retain_environment_parsing_and_validation() {
    let home = TempDir::new().unwrap();

    // 1. Invalid UUID fails ordinary command
    let output = command(home.path())
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .env("PROOFLINE_ORGANIZATION_ID", "bad-org-uuid")
        .args(["reviews"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains("invalid PROOFLINE_ORGANIZATION_ID"),
        "{stderr}"
    );

    // 2. Empty string organization ID fails ordinary command
    let output = command(home.path())
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .env("PROOFLINE_ORGANIZATION_ID", "")
        .args(["reviews"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains("invalid PROOFLINE_ORGANIZATION_ID"),
        "{stderr}"
    );

    // 3. Whitespace-only organization ID fails ordinary command
    let output = command(home.path())
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .env("PROOFLINE_ORGANIZATION_ID", "   ")
        .args(["reviews"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains("invalid PROOFLINE_ORGANIZATION_ID"),
        "{stderr}"
    );

    // 4. UUID surrounded by whitespace fails ordinary command
    let output = command(home.path())
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .env(
            "PROOFLINE_ORGANIZATION_ID",
            "  0190f3a0-0000-7000-8000-000000000001  ",
        )
        .args(["reviews"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains("invalid PROOFLINE_ORGANIZATION_ID"),
        "{stderr}"
    );

    // 5. Valid organization UUID is stored and sent to the API
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_server = stop.clone();
    let server = std::thread::spawn(move || {
        use std::io::{Read as _, Write as _};
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut stream = loop {
            match listener.accept() {
                Ok((s, _)) => break s,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if stop_server.load(std::sync::atomic::Ordering::Relaxed)
                        || std::time::Instant::now() >= deadline
                    {
                        return String::new();
                    }
                    std::thread::yield_now();
                }
                Err(e) => panic!("accept failed: {e}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let mut buf = [0u8; 4096];
        let mut req = Vec::new();
        loop {
            let n = stream.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            req.extend_from_slice(&buf[..n]);
            if req.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let req = String::from_utf8_lossy(&req).into_owned();
        let body = r#"{"reviews":[],"next_cursor":null}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(resp.as_bytes()).unwrap();
        req
    });
    let output = command(home.path())
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .env("PROOFLINE_BASE_URL", &address)
        .env(
            "PROOFLINE_ORGANIZATION_ID",
            "0190f3a0-0000-7000-8000-000000000001",
        )
        .args(["reviews"])
        .output()
        .unwrap();
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let recorded_req = server.join().unwrap();
    assert!(
        recorded_req.contains("/api/v1/organizations/0190f3a0-0000-7000-8000-000000000001/reviews"),
        "{recorded_req}"
    );
    assert!(output.status.success(), "{output:?}");

    // 6. Non-UTF-8 PROOFLINE_ORGANIZATION_ID on Unix fails ordinary command
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        let output = command(home.path())
            .env("PROOFLINE_NO_UPDATE_CHECK", "1")
            .env(
                "PROOFLINE_ORGANIZATION_ID",
                std::ffi::OsStr::from_bytes(b"\xFF\xFE\xFD"),
            )
            .args(["reviews"])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("PROOFLINE_ORGANIZATION_ID must be valid UTF-8"),
            "{stderr}"
        );
    }

    // 7. Malformed PROOFLINE_BASE_URL fails ordinary command (URL validation preserved)
    let output = command(home.path())
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .env("PROOFLINE_BASE_URL", ":::not a valid url:::")
        .args(["reviews"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("is not an absolute URL"), "{stderr}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("is not an absolute URL"), "{stderr}");

    // 8. Unusable PROOFLINE_CA_CERT fails ordinary command (CA cert handling preserved)
    let output = command(home.path())
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .env(
            "PROOFLINE_CA_CERT",
            home.path().join("nonexistent_cert.pem"),
        )
        .args(["reviews"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("nonexistent_cert.pem") || stderr.contains("certificate"),
        "{stderr}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("nonexistent_cert.pem") || stderr.contains("certificate"),
        "{stderr}"
    );

    // 9. Early-return review --schema rejects invalid organization UUID before printing schema
    let output = command(home.path())
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .env("PROOFLINE_ORGANIZATION_ID", "bad-org-uuid")
        .args(["review", "--schema"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stderr.contains("invalid PROOFLINE_ORGANIZATION_ID"),
        "{stderr}"
    );
    assert!(!stdout.contains("$schema"), "{stdout}");

    // 10. Early-return review --schema succeeds with malformed base URL (no premature URL validation)
    let output = command(home.path())
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .env("PROOFLINE_BASE_URL", ":::not a valid url:::")
        .args(["review", "--schema"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("$schema"), "{stdout}");

    // 11. Early-return completions bash rejects invalid organization UUID
    let output = command(home.path())
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .env("PROOFLINE_ORGANIZATION_ID", "bad-org-uuid")
        .args(["completions", "bash"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stderr.contains("invalid PROOFLINE_ORGANIZATION_ID"),
        "{stderr}"
    );
    assert!(!stdout.contains("complete -F _proofline"), "{stdout}");
}

#[test]
fn env_entries_are_validated_and_secrets_never_leaked() {
    let home = TempDir::new().unwrap();

    // JSON registration with invalid env entry containing secret canary
    let bad_json = json!({
        "mcpServers": {
            "proofline": {
                "command": "proofline",
                "env": {
                    "TOKEN": format!("bad\0{}", SECRET),
                }
            }
        }
    });
    seed(home.path(), ".claude.json", bad_json.to_string().as_bytes());
    let output = command(home.path())
        .args(["agent", "status", "claude-code"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stdout.contains("Invalid registration:"), "{stdout}");
    assert!(
        stdout.contains("env contains an invalid environment entry"),
        "{stdout}"
    );
    assert!(!stdout.contains(SECRET), "{stdout}");
    assert!(!stderr.contains(SECRET), "{stderr}");

    // JSON registration with numeric env value
    let bad_json_port = json!({
        "mcpServers": {
            "proofline": {
                "command": "proofline",
                "env": {
                    "PORT": 1234,
                }
            }
        }
    });
    seed(
        home.path(),
        ".claude.json",
        bad_json_port.to_string().as_bytes(),
    );
    let output = command(home.path())
        .args(["agent", "status", "claude-code"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("Invalid registration:"), "{stdout}");

    // TOML registration with invalid env entry containing secret canary
    let bad_toml = format!(
        "[mcp_servers.proofline]\ncommand = 'proofline'\n[mcp_servers.proofline.env]\nTOKEN = \"bad\\u0000{SECRET}\"\n"
    );
    seed(home.path(), ".codex/config.toml", bad_toml.as_bytes());
    let output = command(home.path())
        .args(["agent", "status", "codex"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stdout.contains("Invalid registration:"), "{stdout}");
    assert!(
        stdout.contains("env contains an invalid environment entry"),
        "{stdout}"
    );
    assert!(!stdout.contains(SECRET), "{stdout}");
    assert!(!stderr.contains(SECRET), "{stderr}");
}

#[test]
fn deeply_nested_inline_table_terminates_normally_without_stack_overflow_or_canary_leak() {
    let home = TempDir::new().unwrap();
    let codex_home = home.path().join("codex");
    fs::create_dir_all(&codex_home).unwrap();
    let key = vec!["x"; 60].join(".");
    let nested_prefix = format!("{{{key} = ");
    let config = format!(
        "a = {nested}1{closing}\nsecret_canary = \"{SECRET}\"\n[mcp_servers.proofline]\ncommand = \"{cmd}\"\nargs = [\"mcp\"]\n",
        nested = nested_prefix.repeat(10),
        closing = "}".repeat(10),
        cmd = env!("CARGO_BIN_EXE_proofline"),
    );
    fs::write(codex_home.join("config.toml"), config).unwrap();

    let output = command(home.path())
        .env("CODEX_HOME", &codex_home)
        .args(["agent", "status", "codex"])
        .output()
        .unwrap();

    assert!(output.status.success(), "subprocess failed: {output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stdout.contains("Configuration valid:"), "{stdout}");
    assert!(!stdout.contains(SECRET), "{stdout}");
    assert!(!stderr.contains(SECRET), "{stderr}");
    assert!(!stdout.contains(&key), "{stdout}");
}
