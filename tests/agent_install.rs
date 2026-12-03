//! The noninteractive install contract exercised through the shipped binary.

use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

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
    fs::copy(env!("CARGO_BIN_EXE_proofline"), &binary).unwrap();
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
        let installed = command(&binary, &home)
            .args(["agent", "install", client, "--yes"])
            .output()
            .unwrap();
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
        assert_eq!(server["command"], executable.to_str().unwrap());
        assert_eq!(
            server["args"],
            json!(["--base-url", "https://proofline.sh", "mcp"])
        );
        let replay = command(&binary, &home)
            .args(["agent", "install", client, "--yes"])
            .output()
            .unwrap();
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
    let refused = command(binary, home.path())
        .env("CLAUDE_CONFIG_DIR", &custom)
        .args(["agent", "install", "claude-code", "--yes"])
        .output()
        .unwrap();
    assert!(!refused.status.success());
    assert!(!path.exists());
    assert!(!custom.exists());
    let preview = command(binary, home.path())
        .env("CLAUDE_CONFIG_DIR", &custom)
        .args(["agent", "install", "claude-code", "--print"])
        .output()
        .unwrap();
    assert!(preview.status.success());
    assert!(serde_json::from_slice::<Value>(&preview.stdout).is_ok());
    assert!(!path.exists());
    assert!(!custom.exists());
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

// The Claude Code review hook: one Stop entry in ~/.claude/settings.json.

fn settings(home: &Path) -> std::path::PathBuf {
    home.join(".claude").join("settings.json")
}

/// Runs `proofline` with `args` in `home`, with `stdin` as the confirmation.
fn run(home: &Path, args: &[&str], stdin: &str) -> std::process::Output {
    let mut child = command(Path::new(env!("CARGO_BIN_EXE_proofline")), home)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(&mut child.stdin.take().unwrap(), stdin.as_bytes()).unwrap();
    child.wait_with_output().unwrap()
}

/// The settings with the review hook's group taken out, and that hook.
fn without_hook(mut settings: Value) -> (Value, Value) {
    let stop = settings["hooks"]["Stop"].as_array_mut().unwrap();
    let position = stop
        .iter()
        .position(|group| group["hooks"][0]["args"].to_string().contains("agent-stop"))
        .unwrap();
    let hook = stop.remove(position)["hooks"][0].clone();
    // Install creates `Stop` and `hooks` when absent; drop them once empty.
    let hooks = settings["hooks"].as_object_mut().unwrap();
    if hooks["Stop"].as_array().is_some_and(Vec::is_empty) {
        hooks.remove("Stop");
    }
    if hooks.is_empty() {
        settings.as_object_mut().unwrap().remove("hooks");
    }
    (settings, hook)
}

#[test]
fn the_review_hook_installs_beside_other_settings_and_uninstalls_to_the_original() {
    let other_stop = json!({"hooks": [{"type": "command", "command": "notify-me"}]});
    for original in [
        None,
        Some(
            json!({"model": "opus", "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "guard"}]}]}}),
        ),
        Some(json!({"permissions": {"allow": ["Read"]}, "hooks": {"Stop": [other_stop]}})),
    ] {
        let home = TempDir::new().unwrap();
        let path = settings(home.path());
        if let Some(original) = &original {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, serde_json::to_vec_pretty(original).unwrap()).unwrap();
        }
        let installed = run(
            home.path(),
            &["agent", "install", "claude-code", "--review-hook", "--yes"],
            "",
        );
        assert!(installed.status.success(), "{installed:?}");
        let bytes = fs::read(&path).unwrap();
        let (rest, hook) = without_hook(serde_json::from_slice(&bytes).unwrap());
        let executable = Path::new(env!("CARGO_BIN_EXE_proofline"))
            .canonicalize()
            .unwrap();
        assert_eq!(
            hook,
            json!({
                "type": "command",
                "command": executable.to_str().unwrap(),
                "args": ["--base-url", "https://proofline.sh", "hook", "agent-stop"],
                "timeout": 1860,
            })
        );
        assert_eq!(rest, original.clone().unwrap_or_else(|| json!({})));

        let replay = run(
            home.path(),
            &["agent", "install", "claude-code", "--review-hook", "--yes"],
            "",
        );
        assert!(replay.status.success());
        assert!(String::from_utf8_lossy(&replay.stderr).contains("already exists"));
        assert_eq!(fs::read(&path).unwrap(), bytes);

        let removed = run(
            home.path(),
            &[
                "agent",
                "uninstall",
                "claude-code",
                "--review-hook",
                "--yes",
            ],
            "",
        );
        assert!(removed.status.success(), "{removed:?}");
        let after: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(after, original.unwrap_or_else(|| json!({})));
    }
}

#[test]
fn the_review_hook_previews_asks_and_refuses_without_writing() {
    let home = TempDir::new().unwrap();
    let path = settings(home.path());

    let preview = run(
        home.path(),
        &[
            "agent",
            "install",
            "claude-code",
            "--review-hook",
            "--print",
            "--max-findings",
            "5",
        ],
        "",
    );
    assert!(preview.status.success(), "{preview:?}");
    let printed: Value = serde_json::from_slice(&preview.stdout).unwrap();
    let args = &printed["hooks"]["Stop"][0]["hooks"][0]["args"];
    assert_eq!(args[4], "--max-findings");
    assert_eq!(args[5], "5");
    assert!(!path.exists());

    let declined = run(
        home.path(),
        &["agent", "install", "claude-code", "--review-hook"],
        "n\n",
    );
    assert!(declined.status.success());
    assert!(!path.exists());

    for refused in [
        vec!["agent", "install", "kiro", "--review-hook", "--yes"],
        vec![
            "agent",
            "install",
            "claude-code",
            "--max-findings",
            "5",
            "--yes",
        ],
        vec![
            "agent",
            "install",
            "claude-code",
            "--review-hook",
            "--max-findings",
            "101",
            "--yes",
        ],
        vec!["agent", "uninstall", "claude-code", "--yes"],
    ] {
        let output = run(home.path(), &refused, "");
        assert!(!output.status.success(), "{refused:?}");
        assert!(!path.exists(), "{refused:?}");
    }

    let custom = home.path().join("custom");
    let output = command(Path::new(env!("CARGO_BIN_EXE_proofline")), home.path())
        .env("CLAUDE_CONFIG_DIR", &custom)
        .args(["agent", "install", "claude-code", "--review-hook", "--yes"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(!path.exists() && !custom.exists());

    fs::create_dir_all(path.parent().unwrap()).unwrap();
    for broken in [
        "{\"hooks\": ",
        "{\"hooks\": []}",
        "{\"hooks\": {\"Stop\": {}}}",
    ] {
        fs::write(&path, broken).unwrap();
        let output = run(
            home.path(),
            &["agent", "install", "claude-code", "--review-hook", "--yes"],
            "",
        );
        assert!(!output.status.success(), "{broken}");
        assert_eq!(fs::read_to_string(&path).unwrap(), broken);
        let refusal = String::from_utf8_lossy(&output.stderr);
        assert!(
            refusal.contains(&path.display().to_string())
                && refusal.contains("--print")
                && !refusal.contains("server entry"),
            "{refusal}"
        );
    }
    fs::write(&path, "{\"hooks\": {\"Stop\": {}}}").unwrap();
    let output = run(
        home.path(),
        &["agent", "install", "claude-code", "--review-hook", "--yes"],
        "",
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("hooks.Stop must be an array"));
}

#[test]
fn uninstall_keeps_an_edited_review_hook_and_matches_the_installed_cap() {
    let home = TempDir::new().unwrap();
    let path = settings(home.path());
    let installed = run(
        home.path(),
        &[
            "agent",
            "install",
            "claude-code",
            "--review-hook",
            "--max-findings",
            "3",
            "--yes",
        ],
        "",
    );
    assert!(installed.status.success(), "{installed:?}");

    // Without the same cap the entry is not the one this command would write.
    let mismatch = run(
        home.path(),
        &[
            "agent",
            "uninstall",
            "claude-code",
            "--review-hook",
            "--yes",
        ],
        "",
    );
    assert!(mismatch.status.success());
    assert!(String::from_utf8_lossy(&mismatch.stderr).contains("left unchanged"));
    let removed = run(
        home.path(),
        &[
            "agent",
            "uninstall",
            "claude-code",
            "--review-hook",
            "--max-findings",
            "3",
            "--yes",
        ],
        "",
    );
    assert!(removed.status.success(), "{removed:?}");
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(&path).unwrap()).unwrap(),
        json!({})
    );

    let absent = run(
        home.path(),
        &[
            "agent",
            "uninstall",
            "claude-code",
            "--review-hook",
            "--yes",
        ],
        "",
    );
    assert!(absent.status.success());
    assert!(String::from_utf8_lossy(&absent.stderr).contains("No Proofline review hook"));
}

#[test]
fn a_second_review_hook_with_other_settings_is_refused() {
    let home = TempDir::new().unwrap();
    let path = settings(home.path());
    let first = run(
        home.path(),
        &["agent", "install", "claude-code", "--review-hook", "--yes"],
        "",
    );
    assert!(first.status.success(), "{first:?}");
    let bytes = fs::read(&path).unwrap();
    let second = run(
        home.path(),
        &[
            "agent",
            "install",
            "claude-code",
            "--review-hook",
            "--max-findings",
            "20",
            "--yes",
        ],
        "",
    );
    assert!(!second.status.success(), "{second:?}");
    assert!(String::from_utf8_lossy(&second.stderr).contains("uninstall"));
    assert_eq!(fs::read(&path).unwrap(), bytes);
}

/// The review hook entries for the agents that take one shell string, from
/// a settings file: `(hook entry, its containing array)`.
fn shell_hook(client: &str, settings: &Value) -> Value {
    match client {
        "codex" => settings["hooks"]["Stop"][0]["hooks"][0].clone(),
        "gemini" => settings["hooks"]["AfterAgent"][0]["hooks"][0].clone(),
        _ => settings["hooks"]["stop"][0].clone(),
    }
}

#[cfg(unix)]
#[test]
fn codex_gemini_and_cursor_install_round_trip_and_run_as_written() {
    let gemini_original = json!({
        "theme": "Dracula",
        "mcpServers": {"other": {"command": "other-server"}},
        "hooks": {"BeforeTool": [{"matcher": "*", "hooks": [{"type": "command", "command": "guard"}]}]},
    });
    for (client, relative, original, timeout) in [
        ("codex", ".codex/hooks.json", None, 1860),
        (
            "gemini",
            ".gemini/settings.json",
            Some(gemini_original),
            1_860_000,
        ),
        ("cursor", ".cursor/hooks.json", None, 1860),
    ] {
        let root = TempDir::new().unwrap();
        let home = root.path().join("home");
        // A quote and a space in the executable's path must survive the shell.
        let directory = root.path().join("it's installed here");
        fs::create_dir_all(&directory).unwrap();
        let binary = directory.join("proofline");
        fs::copy(env!("CARGO_BIN_EXE_proofline"), &binary).unwrap();
        let path = home.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        if let Some(original) = &original {
            fs::write(&path, serde_json::to_vec_pretty(original).unwrap()).unwrap();
        }
        let installed = command(&binary, &home)
            .args(["agent", "install", client, "--review-hook", "--yes"])
            .output()
            .unwrap();
        assert!(installed.status.success(), "{client}: {installed:?}");
        let message = String::from_utf8_lossy(&installed.stderr);
        assert_eq!(message.contains("`/hooks`"), client == "codex", "{message}");
        let installed_bytes = fs::read(&path).unwrap();
        let settings: Value = serde_json::from_slice(&installed_bytes).unwrap();
        let hook = shell_hook(client, &settings);
        assert_eq!(hook["timeout"], timeout, "{client}: {settings}");
        if client == "cursor" {
            assert_eq!(settings["version"], 1);
            assert_eq!(hook["loop_limit"], 1);
        }
        if let Some(original) = &original {
            assert_eq!(settings["mcpServers"], original["mcpServers"]);
            assert_eq!(settings["theme"], original["theme"]);
            assert_eq!(
                settings["hooks"]["BeforeTool"],
                original["hooks"]["BeforeTool"]
            );
        }
        let line = hook["command"].as_str().unwrap();
        assert!(line.contains("--agent") && line.contains(client), "{line}");

        // The agent runs the string through a shell, outside any repository.
        let mut shell = Command::new("sh");
        shell
            .args(["-c", line])
            .current_dir(root.path())
            .env("PROOFLINE_NO_UPDATE_CHECK", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        let mut child = shell.spawn().unwrap();
        std::io::Write::write_all(&mut child.stdin.take().unwrap(), b"{}").unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "{client}: {output:?}");
        assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "{}");

        let replay = command(&binary, &home)
            .args(["agent", "install", client, "--review-hook", "--yes"])
            .output()
            .unwrap();
        assert!(replay.status.success());
        assert_eq!(fs::read(&path).unwrap(), installed_bytes, "{client}");
        assert!(
            !line.contains("TOKEN") && !line.contains("Bearer"),
            "{line}"
        );
        let removed = command(&binary, &home)
            .args(["agent", "uninstall", client, "--review-hook", "--yes"])
            .output()
            .unwrap();
        assert!(removed.status.success(), "{client}: {removed:?}");
        let after: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(after, original.unwrap_or_else(|| json!({})), "{client}");
    }
}

#[test]
fn kiro_and_a_relocated_gemini_home_are_refused_without_writing() {
    let home = TempDir::new().unwrap();
    let kiro = run(
        home.path(),
        &["agent", "install", "kiro", "--review-hook", "--yes"],
        "",
    );
    assert!(!kiro.status.success());
    assert!(
        String::from_utf8_lossy(&kiro.stderr).contains("Kiro"),
        "{kiro:?}"
    );
    let custom = home.path().join("custom");
    let gemini = command(Path::new(env!("CARGO_BIN_EXE_proofline")), home.path())
        .env("GEMINI_CLI_HOME", &custom)
        .args(["agent", "install", "gemini", "--review-hook", "--yes"])
        .output()
        .unwrap();
    assert!(!gemini.status.success());
    assert!(String::from_utf8_lossy(&gemini.stderr).contains("GEMINI_CLI_HOME"));
    assert_eq!(fs::read_dir(home.path()).unwrap().count(), 0);
}
