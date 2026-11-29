//! The noninteractive removal contract exercised through the shipped binary.

use std::fs;
use std::path::Path;
use std::process::{Command, Output, Stdio};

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
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .stdin(Stdio::null());
    command
}

fn run(home: &Path, args: &[&str]) -> Output {
    command(Path::new(env!("CARGO_BIN_EXE_proofline")), home)
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn unattended_install_then_remove_leaves_other_settings() {
    let home = TempDir::new().unwrap();
    for (client, relative) in [
        ("claude-code", ".claude.json"),
        ("cursor", ".cursor/mcp.json"),
        ("codex", ".codex/config.toml"),
    ] {
        let path = home.path().join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let original = if client == "codex" {
            "# preserved\nmodel = 'chosen-model'\n\n[mcp_servers.other]\ncommand = 'other-server'\n"
                .to_owned()
        } else {
            json!({"projects": {"private-project": {"hasTrustDialogAccepted": false}},
                "mcpServers": {"other": {"command": "other-server"}}})
            .to_string()
        };
        fs::write(&path, &original).unwrap();
        let installed = run(home.path(), &["agent", "install", client, "--yes"]);
        assert!(installed.status.success());
        let preview = run(home.path(), &["agent", "remove", client, "--print"]);
        assert!(preview.status.success());
        assert!(String::from_utf8_lossy(&preview.stdout).contains("proofline"));
        assert!(!String::from_utf8_lossy(&preview.stdout).contains("other-server"));
        let removed = run(home.path(), &["agent", "remove", client, "--yes"]);
        assert!(
            removed.status.success(),
            "{}",
            String::from_utf8_lossy(&removed.stderr)
        );
        let bytes = fs::read_to_string(&path).unwrap();
        if client == "codex" {
            assert_eq!(bytes, original);
        } else {
            assert_eq!(
                serde_json::from_str::<Value>(&bytes).unwrap(),
                serde_json::from_str::<Value>(&original).unwrap()
            );
        }
        let again = run(home.path(), &["agent", "remove", client, "--yes"]);
        assert!(again.status.success());
        assert!(String::from_utf8_lossy(&again.stderr).contains("nothing to remove"));
        assert_eq!(fs::read_to_string(&path).unwrap(), bytes);
    }
}

#[test]
fn custom_configuration_directories_refuse_even_a_preview() {
    let home = TempDir::new().unwrap();
    let path = home.path().join(".claude.json");
    let original = "{\"mcpServers\":{\"proofline\":{\"command\":\"x\"}}}";
    fs::write(&path, original).unwrap();
    for args in [
        ["agent", "remove", "claude-code", "--yes"],
        ["agent", "remove", "claude", "--print"],
    ] {
        let refused = command(Path::new(env!("CARGO_BIN_EXE_proofline")), home.path())
            .env("CLAUDE_CONFIG_DIR", home.path().join("custom"))
            .args(args)
            .output()
            .unwrap();
        assert!(!refused.status.success());
        assert!(String::from_utf8_lossy(&refused.stderr).contains("CLAUDE_CONFIG_DIR"));
        assert!(refused.stdout.is_empty());
    }
    assert_eq!(fs::read_to_string(&path).unwrap(), original);
    let refused = command(Path::new(env!("CARGO_BIN_EXE_proofline")), home.path())
        .env("CODEX_HOME", home.path().join("custom-codex"))
        .args(["agent", "remove", "codex", "--print"])
        .output()
        .unwrap();
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("CODEX_HOME"));
}
