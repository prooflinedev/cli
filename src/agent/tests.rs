//! Only synthetic user homes reach the production installer core in these tests.

use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Cursor, Read};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};

use clap::Parser as _;
use serde_json::{Value, json};
use tempfile::TempDir;

use super::config::ClaudeEntry;
use super::{
    Client, InstallArgs, InstallEnvironment, InstallError, ManagedSettings, McpPolicy, Outcome,
    Registration, Scope, install, printed_claude_entry, sign_in_hint,
};
use crate::origin::Origin;
use crate::{Cli, Command as CliCommand};

const PRIVATE: &str = "installer-private-config-canary";
const CLIENTS: [Client; 5] = [
    Client::ClaudeCode,
    Client::Codex,
    Client::Cursor,
    Client::Gemini,
    Client::Kiro,
];

#[derive(Debug)]
struct Invocation {
    result: Result<Outcome, InstallError>,
    output: String,
    diagnostics: String,
}

fn invoke(
    home: &Path,
    client: Client,
    print: bool,
    input: &mut impl BufRead,
    origin: &Origin,
    codex_home: Option<&Path>,
) -> Invocation {
    let mut output = Vec::new();
    let mut diagnostics = Vec::new();
    let result = install(
        &InstallEnvironment {
            home,
            codex_home: codex_home.map(Path::as_os_str),
            claude_profile: None,
            managed: &home.join("managed-mcp.json"),
            managed_settings: &|| ManagedSettings::in_files(&home.join("managed-settings.json")),
        },
        &InstallArgs {
            client,
            scope: Scope::User,
            print,
            yes: false,
            if_present: false,
            quiet: false,
        },
        origin,
        input,
        &mut output,
        &mut diagnostics,
    );
    Invocation {
        result,
        output: String::from_utf8(output).unwrap(),
        diagnostics: String::from_utf8(diagnostics).unwrap(),
    }
}

fn confirmed(home: &Path, client: Client) -> Invocation {
    invoke(
        home,
        client,
        false,
        &mut Cursor::new(b"yes\n"),
        &origin(),
        None,
    )
}

fn origin() -> Origin {
    Origin::parse("https://proofline.sh").unwrap()
}

fn target(home: &Path, client: Client) -> PathBuf {
    home.join(client.relative_path())
}

fn seed(home: &Path, client: Client, bytes: &[u8]) -> PathBuf {
    let path = target(home, client);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, bytes).unwrap();
    path
}

fn configuration(client: Client) -> Vec<u8> {
    match client {
        Client::Codex => format!(
            "# keep this comment\nmodel = \"chosen-model\"\nlabels = [\"one\", \"two\"]\n\n[mcp_servers.other]\ncommand = \"other-server\"\nargs = [\"a b\"]\n\n[mcp_servers.other.env]\nSECRET = \"{PRIVATE}\"\n"
        ).into_bytes(),
        Client::ClaudeCode | Client::Cursor | Client::Gemini | Client::Kiro => serde_json::to_vec_pretty(&json!({
            "theme": "chosen-theme",
            "policy": {"trust": false, "autoApprove": [], "excluded": ["untrusted"]},
            "mcpServers": {
                "other": {"command": "other-server", "args": ["a b"], "env": {"SECRET": PRIVATE}}
            },
            "privateSetting": PRIVATE
        })).unwrap(),
    }
}

fn assert_new_server(client: Client, server: &Value, selected_origin: &str) {
    let url = format!("{selected_origin}/mcp");
    let expected = match client {
        Client::ClaudeCode => json!({"type": "http", "url": url}),
        Client::Gemini => json!({"httpUrl": url}),
        Client::Codex | Client::Cursor | Client::Kiro => json!({"url": url}),
    };
    assert_eq!(server, &expected, "{client}");
}

fn entries(root: &Path) -> Vec<(PathBuf, Option<Vec<u8>>)> {
    fn visit(root: &Path, current: &Path, found: &mut Vec<(PathBuf, Option<Vec<u8>>)>) {
        for entry in fs::read_dir(current).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path).unwrap();
            let relative = path.strip_prefix(root).unwrap().to_owned();
            if metadata.is_dir() {
                found.push((relative, None));
                visit(root, &path, found);
            } else {
                assert!(metadata.is_file() && !metadata.file_type().is_symlink());
                found.push((relative, Some(fs::read(&path).unwrap())));
            }
        }
    }
    let mut found = Vec::new();
    visit(root, root, &mut found);
    found.sort_by(|left, right| left.0.cmp(&right.0));
    found
}

#[test]
fn all_clients_preserve_private_settings_and_add_only_the_hosted_server() {
    for client in CLIENTS {
        let home = TempDir::new().unwrap();
        let original = configuration(client);
        let path = seed(home.path(), client, &original);
        #[cfg(unix)]
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        let result = confirmed(home.path(), client);
        assert_eq!(result.result.unwrap(), Outcome::Installed);
        assert!(result.output.is_empty());
        assert!(!result.diagnostics.contains(PRIVATE));
        assert!(result.diagnostics.contains("Write this entry? [y/N]"));
        let actual = fs::read_to_string(&path).unwrap();
        match client {
            Client::Codex => {
                assert!(actual.contains("# keep this comment\nmodel = \"chosen-model\""));
                let expected: toml::Value =
                    toml::from_str(std::str::from_utf8(&original).unwrap()).unwrap();
                let mut parsed: toml::Value = toml::from_str(&actual).unwrap();
                let server = parsed["mcp_servers"]
                    .as_table_mut()
                    .unwrap()
                    .remove("proofline")
                    .unwrap();
                assert_new_server(
                    client,
                    &serde_json::to_value(&server).unwrap(),
                    "https://proofline.sh",
                );
                assert_eq!(parsed, expected);
            }
            Client::ClaudeCode | Client::Cursor | Client::Gemini | Client::Kiro => {
                let expected: Value = serde_json::from_slice(&original).unwrap();
                let mut parsed: Value = serde_json::from_str(&actual).unwrap();
                let server = parsed["mcpServers"]
                    .as_object_mut()
                    .unwrap()
                    .remove("proofline")
                    .unwrap();
                assert_new_server(client, &server, "https://proofline.sh");
                assert_eq!(parsed, expected);
                assert_eq!(
                    parsed.as_object().unwrap().keys().collect::<Vec<_>>(),
                    expected.as_object().unwrap().keys().collect::<Vec<_>>()
                );
            }
        }
        let lock = path.parent().unwrap().join(".proofline-agent-install.lock");
        assert_eq!(fs::read(&lock).unwrap(), b"");
        #[cfg(unix)]
        {
            assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o640);
            assert_eq!(fs::metadata(&lock).unwrap().mode() & 0o777, 0o600);
        }
        assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 2);
    }
}

#[test]
fn install_replaces_a_legacy_stdio_entry_with_the_hosted_server_of_its_base_url() {
    let staging = Origin::parse("https://staging.example:8443").unwrap();
    for client in CLIENTS {
        let home = TempDir::new().unwrap();
        let legacy = if client == Client::Codex {
            format!(
                "[mcp_servers.proofline]\ncommand = \"/usr/local/bin/proofline\"\nargs = [\"--base-url\", \"https://old.example\", \"--ca-cert\", \"/etc/ssl/root.pem\", \"mcp\"]\n\n[mcp_servers.other]\ncommand = \"other\"\nenv = {{ SECRET = \"{PRIVATE}\" }}\n"
            )
            .into_bytes()
        } else {
            serde_json::to_vec(&json!({"mcpServers": {
                "proofline": {"command": "/usr/local/bin/proofline", "args": ["--base-url", "https://old.example", "mcp"]},
                "other": {"command": "other", "env": {"SECRET": PRIVATE}}
            }}))
            .unwrap()
        };
        let path = seed(home.path(), client, &legacy);
        let result = invoke(
            home.path(),
            client,
            false,
            &mut Cursor::new(b"yes\n"),
            &staging,
            None,
        );
        assert_eq!(result.result.unwrap(), Outcome::Installed, "{client}");
        assert!(
            result.diagnostics.contains(&format!(
                "Replace the retired proofline stdio entry in {} with this {client} server",
                path.display()
            )),
            "{}",
            result.diagnostics
        );
        assert!(!result.diagnostics.contains(PRIVATE));
        let actual = fs::read_to_string(&path).unwrap();
        assert!(actual.contains(PRIVATE), "{client}");
        let server = if client == Client::Codex {
            let parsed: toml::Value = toml::from_str(&actual).unwrap();
            serde_json::to_value(&parsed["mcp_servers"]["proofline"]).unwrap()
        } else {
            serde_json::from_str::<Value>(&actual).unwrap()["mcpServers"]["proofline"].clone()
        };
        assert_new_server(client, &server, "https://staging.example:8443");

        let replay = confirmed(home.path(), client);
        assert_eq!(replay.result.unwrap(), Outcome::Existing);
        assert_eq!(fs::read_to_string(&path).unwrap(), actual);
    }
}

#[test]
fn a_custom_base_url_reaches_the_printed_hosted_entry() {
    let staging = Origin::parse("https://staging.example").unwrap();
    for client in CLIENTS {
        let home = TempDir::new().unwrap();
        let result = invoke(home.path(), client, true, &mut io::empty(), &staging, None);
        assert_eq!(result.result.unwrap(), Outcome::Printed);
        assert!(
            result.output.contains("https://staging.example/mcp"),
            "{client}: {}",
            result.output
        );
        assert!(!result.output.contains("proofline.sh"));
        assert!(!result.output.contains("command"));
    }
}

#[test]
fn print_decline_and_replay_never_replace_an_existing_configuration() {
    for client in CLIENTS {
        let home = TempDir::new().unwrap();
        let path = seed(home.path(), client, &configuration(client));
        let before = entries(home.path());
        let printed = invoke(
            home.path(),
            client,
            true,
            &mut Cursor::new(b"yes\n"),
            &origin(),
            None,
        );
        assert_eq!(printed.result.unwrap(), Outcome::Printed);
        assert!(printed.output.contains("proofline"));
        assert!(!printed.output.contains(PRIVATE));
        assert!(printed.diagnostics.is_empty());
        assert_eq!(entries(home.path()), before);
        for answer in [
            b"".as_slice(),
            b"\n",
            b"no\n",
            b"yes please\n",
            b"yes",
            b"y",
        ] {
            let declined = invoke(
                home.path(),
                client,
                false,
                &mut Cursor::new(answer),
                &origin(),
                None,
            );
            assert_eq!(declined.result.unwrap(), Outcome::Cancelled);
            assert_eq!(entries(home.path()), before);
        }
        assert_eq!(
            confirmed(home.path(), client).result.unwrap(),
            Outcome::Installed
        );
        let installed = entries(home.path());
        let modified = fs::metadata(&path).unwrap().modified().unwrap();
        let second = invoke(
            home.path(),
            client,
            false,
            &mut Cursor::new(b""),
            &origin(),
            None,
        );
        assert_eq!(second.result.unwrap(), Outcome::Existing);
        assert!(!second.diagnostics.contains("Write this entry?"));
        assert_eq!(entries(home.path()), installed);
        assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), modified);
    }
    let empty = TempDir::new().unwrap();
    let printed = invoke(
        &empty.path().join("does-not-exist"),
        Client::Codex,
        true,
        &mut Cursor::new(b""),
        &origin(),
        Some(Path::new("/unused/custom")),
    );
    assert_eq!(printed.result.unwrap(), Outcome::Printed);
    assert!(entries(empty.path()).is_empty());
    assert_eq!(
        invoke(
            empty.path(),
            Client::Kiro,
            false,
            &mut Cursor::new(b""),
            &origin(),
            None
        )
        .result
        .unwrap(),
        Outcome::Cancelled
    );
    assert!(entries(empty.path()).is_empty());
}

#[test]
fn custom_existing_entries_and_codex_home_are_never_overwritten() {
    for client in CLIENTS {
        let home = TempDir::new().unwrap();
        let original = match client {
            Client::Codex => format!("# {PRIVATE}\nmcp_servers.proofline = {{ command = \"custom-launcher\", args = [\"custom\"] }}\n").into_bytes(),
            Client::ClaudeCode | Client::Cursor | Client::Gemini | Client::Kiro => format!("{{\"mcpServers\":{{\"proofline\":null}},\"private\":\"{PRIVATE}\"}}").into_bytes(),
        };
        let path = seed(home.path(), client, &original);
        let modified = fs::metadata(&path).unwrap().modified().unwrap();
        #[cfg(unix)]
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        let before = entries(home.path());
        let existing = confirmed(home.path(), client);
        assert_eq!(existing.result.unwrap(), Outcome::Existing);
        assert!(!existing.diagnostics.contains(PRIVATE));
        assert!(!existing.diagnostics.contains("Write this entry?"));
        assert_eq!(entries(home.path()), before);
        assert_eq!(fs::metadata(path).unwrap().modified().unwrap(), modified);
    }
    let home = TempDir::new().unwrap();
    let custom = home.path().join("custom-codex");
    let refusal = invoke(
        home.path(),
        Client::Codex,
        false,
        &mut Cursor::new(b"yes\n"),
        &origin(),
        Some(&custom),
    );
    assert!(matches!(refusal.result, Err(InstallError::CustomCodexHome)));
    assert!(entries(home.path()).is_empty());
    let ordinary = home.path().join(".codex");
    assert_eq!(
        invoke(
            home.path(),
            Client::Codex,
            false,
            &mut Cursor::new(b"yes\n"),
            &origin(),
            Some(&ordinary)
        )
        .result
        .unwrap(),
        Outcome::Installed
    );
}

#[derive(Debug)]
struct FailedInput;

impl Read for FailedInput {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "synthetic confirmation failure",
        ))
    }
}

impl BufRead for FailedInput {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "synthetic confirmation failure",
        ))
    }

    fn consume(&mut self, _amount: usize) {}
}

#[test]
fn toml_inline_tables_and_separate_arguments_round_trip_in_unicode_homes() {
    let root = TempDir::new().unwrap();
    let home = root.path().join("User with spaces Δ 東京");
    fs::create_dir_all(&home).unwrap();
    let path = seed(
        &home,
        Client::Codex,
        b"# inline survives\nmcp_servers = { other = { command = 'other', args = ['x y'] } }\n",
    );
    let selected = Origin::parse("http://[::1]:8080/").unwrap();
    let result = invoke(
        &home,
        Client::Codex,
        false,
        &mut Cursor::new(b"Y\r\n"),
        &selected,
        None,
    );
    assert_eq!(result.result.unwrap(), Outcome::Installed);
    let actual = fs::read_to_string(path).unwrap();
    assert!(actual.starts_with("# inline survives\n"));
    let parsed: toml::Value = toml::from_str(&actual).unwrap();
    assert_eq!(
        parsed["mcp_servers"]["other"]["args"][0].as_str(),
        Some("x y")
    );
    assert_eq!(
        parsed["mcp_servers"]["proofline"]["url"].as_str(),
        Some("http://[::1]:8080/mcp")
    );
    for client in [
        Client::ClaudeCode,
        Client::Cursor,
        Client::Gemini,
        Client::Kiro,
    ] {
        let precision = "{\"mcpServers\":{\"other\":{\"value\":184467440737095516170}},\"precision\":1.2345678901234567890123456789}";
        seed(&home, client, precision.as_bytes());
        let result = invoke(
            &home,
            client,
            false,
            &mut Cursor::new(b"yes\n"),
            &selected,
            None,
        );
        assert_eq!(result.result.unwrap(), Outcome::Installed);
        let actual = fs::read_to_string(target(&home, client)).unwrap();
        assert!(actual.contains("184467440737095516170"));
        assert!(actual.contains("1.2345678901234567890123456789"));
        let parsed: Value = serde_json::from_str(&actual).unwrap();
        assert_new_server(
            client,
            &parsed["mcpServers"]["proofline"],
            "http://[::1]:8080",
        );
    }
}

#[derive(Debug)]
struct AtConfirmation<F> {
    input: Cursor<Vec<u8>>,
    action: Option<F>,
}

impl<F: FnOnce()> AtConfirmation<F> {
    fn new(action: F) -> Self {
        Self {
            input: Cursor::new(b"yes\n".to_vec()),
            action: Some(action),
        }
    }

    fn act(&mut self) {
        if let Some(action) = self.action.take() {
            action();
        }
    }
}

impl<F: FnOnce()> Read for AtConfirmation<F> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.act();
        self.input.read(buffer)
    }
}

impl<F: FnOnce()> BufRead for AtConfirmation<F> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        self.act();
        self.input.fill_buf()
    }

    fn consume(&mut self, amount: usize) {
        self.input.consume(amount);
    }
}

#[test]
fn confirmation_drift_refuses_unrelated_changes_but_adopts_an_existing_entry() {
    let home = TempDir::new().unwrap();
    let path = seed(home.path(), Client::Gemini, &configuration(Client::Gemini));
    let changed = format!("{{\"mcpServers\":{{}},\"private\":\"{PRIVATE}\",\"newSetting\":42}}\n");
    let mut input = AtConfirmation::new(|| fs::write(&path, changed.as_bytes()).unwrap());
    let result = invoke(
        home.path(),
        Client::Gemini,
        false,
        &mut input,
        &origin(),
        None,
    );
    assert!(matches!(result.result, Err(InstallError::Changed(_))));
    assert_eq!(fs::read(&path).unwrap(), changed.as_bytes());
    assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);
    let added = format!(
        "{{\"mcpServers\":{{\"proofline\":{{\"command\":\"other\"}}}},\"private\":\"{PRIVATE}\"}}\n"
    );
    let mut input = AtConfirmation::new(|| fs::write(&path, added.as_bytes()).unwrap());
    let result = invoke(
        home.path(),
        Client::Gemini,
        false,
        &mut input,
        &origin(),
        None,
    );
    assert_eq!(result.result.unwrap(), Outcome::Existing);
    assert_eq!(fs::read(&path).unwrap(), added.as_bytes());
    assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);
    assert!(!result.diagnostics.contains(PRIVATE));
}

#[test]
fn a_separate_writer_lock_refuses_without_replacement_and_retry_converges() {
    let home = TempDir::new().unwrap();
    let path = seed(home.path(), Client::Cursor, &configuration(Client::Cursor));
    let original = fs::read(&path).unwrap();
    let lock_path = path.parent().unwrap().join(".proofline-agent-install.lock");
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let worker = {
        let lock_path = lock_path.clone();
        let entered = Arc::clone(&entered);
        let release = Arc::clone(&release);
        std::thread::spawn(move || {
            let lease = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(lock_path)
                .unwrap();
            lease.try_lock().unwrap();
            entered.wait();
            release.wait();
            drop(lease);
        })
    };
    entered.wait();
    let busy = confirmed(home.path(), Client::Cursor);
    let retained = fs::read(&path).unwrap();
    release.wait();
    worker.join().unwrap();
    assert!(matches!(busy.result, Err(InstallError::Busy(_))));
    assert_eq!(retained, original);
    assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 2);
    #[cfg(unix)]
    let lock_inode = fs::metadata(&lock_path).unwrap().ino();
    // Another test in this process can spawn a process while the worker holds
    // the lease. The child keeps an inherited copy of the lock descriptor
    // until its exec, so the first retry can still find the lock taken. Retry
    // within a bound; a lock that stays held still fails.
    let deadline = Instant::now() + Duration::from_secs(10);
    let retried = loop {
        match confirmed(home.path(), Client::Cursor).result {
            Err(InstallError::Busy(_)) if Instant::now() < deadline => {
                std::thread::park_timeout(Duration::from_millis(20));
            }
            result => break result,
        }
    };
    assert_eq!(retried.unwrap(), Outcome::Installed);
    assert_eq!(
        confirmed(home.path(), Client::Cursor).result.unwrap(),
        Outcome::Existing
    );
    assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 2);
    #[cfg(unix)]
    assert_eq!(fs::metadata(lock_path).unwrap().ino(), lock_inode);
    let parsed: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    assert_eq!(parsed["mcpServers"].as_object().unwrap().len(), 2);
}

fn git(root: &Path, args: &[&str]) -> std::process::Output {
    let output = Command::new("git")
        .args(args)
        .current_dir(root)
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_COMMON_DIR")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_CONFIG_COUNT")
        .env_remove("GIT_CONFIG_PARAMETERS")
        .output()
        .unwrap();
    assert!(output.status.success(), "Git fixture command failed");
    output
}

#[test]
fn actual_git_homes_and_linked_worktrees_refuse_without_repository_edits() {
    let home = TempDir::new().unwrap();
    git(home.path(), &["init", "--quiet", "--template="]);
    seed(home.path(), Client::Codex, &configuration(Client::Codex));
    let status = git(home.path(), &["status", "--porcelain"]).stdout;
    let before = entries(home.path());
    let refused = confirmed(home.path(), Client::Codex);
    assert!(matches!(refused.result, Err(InstallError::Repository(_))));
    assert_eq!(entries(home.path()), before);
    assert_eq!(git(home.path(), &["status", "--porcelain"]).stdout, status);
    git(home.path(), &["add", ".codex/config.toml"]);
    git(
        home.path(),
        &[
            "-c",
            "user.name=Installer fixture",
            "-c",
            "user.email=fixture@invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "--quiet",
            "-m",
            "Fixture",
        ],
    );
    let holder = TempDir::new().unwrap();
    let worktree = holder.path().join("linked-home");
    git(
        home.path(),
        &[
            "worktree",
            "add",
            "--quiet",
            "--detach",
            worktree.to_str().unwrap(),
        ],
    );
    assert!(fs::metadata(worktree.join(".git")).unwrap().is_file());
    let before = entries(&worktree);
    let refused = confirmed(&worktree, Client::Codex);
    assert!(matches!(refused.result, Err(InstallError::Repository(_))));
    assert_eq!(entries(&worktree), before);
    assert!(git(&worktree, &["status", "--porcelain"]).stdout.is_empty());
}

#[cfg(unix)]
#[test]
fn symlink_targets_parents_locks_and_confirmation_redirects_refuse() {
    let root = TempDir::new().unwrap();
    let foreign = root.path().join("foreign");
    fs::create_dir_all(&foreign).unwrap();
    let foreign_file = foreign.join("mcp.json");
    fs::write(&foreign_file, configuration(Client::Cursor)).unwrap();
    let original = fs::read(&foreign_file).unwrap();
    let home = root.path().join("home");
    fs::create_dir_all(home.join(".cursor")).unwrap();
    symlink(&foreign_file, target(&home, Client::Cursor)).unwrap();
    assert!(matches!(
        confirmed(&home, Client::Cursor).result,
        Err(InstallError::File(_))
    ));
    fs::remove_file(target(&home, Client::Cursor)).unwrap();
    fs::remove_dir(home.join(".cursor")).unwrap();
    symlink(&foreign, home.join(".cursor")).unwrap();
    assert!(matches!(
        confirmed(&home, Client::Cursor).result,
        Err(InstallError::Directory(_))
    ));
    fs::remove_file(home.join(".cursor")).unwrap();
    fs::create_dir_all(home.join(".cursor")).unwrap();
    symlink(
        &foreign_file,
        home.join(".cursor/.proofline-agent-install.lock"),
    )
    .unwrap();
    assert!(matches!(
        confirmed(&home, Client::Cursor).result,
        Err(InstallError::File(_))
    ));
    fs::remove_file(home.join(".cursor/.proofline-agent-install.lock")).unwrap();
    let mut input = AtConfirmation::new(|| {
        fs::remove_dir(home.join(".cursor")).unwrap();
        symlink(&foreign, home.join(".cursor")).unwrap();
    });
    let refused = invoke(&home, Client::Cursor, false, &mut input, &origin(), None);
    assert!(matches!(refused.result, Err(InstallError::Directory(_))));
    assert_eq!(fs::read(foreign_file).unwrap(), original);
    assert_eq!(fs::read_dir(foreign).unwrap().count(), 1);
}

#[test]
fn invalid_duplicate_oversized_and_readonly_documents_stay_private_and_intact() {
    for client in CLIENTS {
        let home = TempDir::new().unwrap();
        let invalid = match client {
            Client::Codex => vec![
                format!("private = '{PRIVATE}'\ninvalid = ["),
                "mcp_servers = []\n".to_owned(),
                "mcp_servers = 42\n".to_owned(),
                "mcp_servers = []\nmcp_servers = {}\n".to_owned(),
            ],
            Client::ClaudeCode | Client::Cursor | Client::Gemini | Client::Kiro => vec![
                format!("{{\"private\":\"{PRIVATE}\", \"unfinished\": "),
                "[]".to_owned(),
                "{\"mcpServers\": []}".to_owned(),
                format!("{{\"private\":\"{PRIVATE}\",\"nested\":{{\"same\":1,\"same\":2}}}}"),
                "{ /* comment */ \"mcpServers\": {} }".to_owned(),
            ],
        };
        for document in invalid {
            let path = seed(home.path(), client, document.as_bytes());
            let before = entries(home.path());
            let refused = confirmed(home.path(), client);
            assert!(matches!(
                refused.result,
                Err(InstallError::InvalidConfig(_) | InstallError::ConfigShape { .. })
            ));
            assert!(!refused.diagnostics.contains(PRIVATE));
            let error = refused.result.unwrap_err();
            assert!(!format!("{error:?} {error}").contains(PRIVATE));
            assert_eq!(entries(home.path()), before);
            assert_eq!(fs::read(path).unwrap(), document.as_bytes());
        }
        let path = seed(home.path(), client, &vec![b' '; 1024 * 1024 + 1]);
        let before = entries(home.path());
        assert!(matches!(
            confirmed(home.path(), client).result,
            Err(InstallError::TooLarge)
        ));
        assert_eq!(entries(home.path()), before);
        fs::write(&path, configuration(client)).unwrap();
        let mut readonly = fs::metadata(&path).unwrap().permissions();
        readonly.set_readonly(true);
        fs::set_permissions(&path, readonly).unwrap();
        let before = entries(home.path());
        assert!(matches!(
            confirmed(home.path(), client).result,
            Err(InstallError::ReadOnly(_))
        ));
        assert_eq!(entries(home.path()), before);
        #[cfg(unix)]
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        #[cfg(not(unix))]
        {
            let mut permissions = fs::metadata(&path).unwrap().permissions();
            permissions.set_readonly(false);
            fs::set_permissions(&path, permissions).unwrap();
        }
        fs::remove_file(&path).unwrap();
        fs::create_dir_all(&path).unwrap();
        assert!(matches!(
            confirmed(home.path(), client).result,
            Err(InstallError::File(_))
        ));
        assert_eq!(fs::read_dir(&path).unwrap().count(), 0);
    }
}

#[test]
fn an_overlong_answer_and_unknown_client_or_output_flag_cannot_write() {
    let home = TempDir::new().unwrap();
    let answer = format!("yes{}\n", " ".repeat(1024));
    assert_eq!(
        invoke(
            home.path(),
            Client::Gemini,
            false,
            &mut Cursor::new(answer),
            &origin(),
            None
        )
        .result
        .unwrap(),
        Outcome::Cancelled
    );
    assert!(entries(home.path()).is_empty());
    assert!(matches!(
        invoke(
            home.path(),
            Client::Kiro,
            false,
            &mut FailedInput,
            &origin(),
            None
        )
        .result,
        Err(InstallError::Console { .. })
    ));
    assert!(entries(home.path()).is_empty());
    for args in [
        vec!["proofline", "agent", "install", "unknown"],
        vec![
            "proofline",
            "agent",
            "install",
            "codex",
            "--output",
            ".codex/config.toml",
        ],
        vec![
            "proofline",
            "agent",
            "install",
            "gemini",
            "--yes",
            "--print",
        ],
        vec!["proofline", "agent", "install", "cursor", "--quiet"],
        vec![
            "proofline",
            "agent",
            "install",
            "cursor",
            "--if-present",
            "--print",
        ],
    ] {
        assert!(Cli::try_parse_from(args).is_err());
    }
    let cli = Cli::try_parse_from(["proofline", "agent", "install", "kiro", "--print"]).unwrap();
    assert!(matches!(cli.command, CliCommand::Agent(_)));
    for invalid in [
        "https://user:private@proofline.sh",
        "https://proofline.sh/path",
        "https://proofline.sh/?token=private",
    ] {
        assert!(Origin::parse(invalid).is_err());
    }
}

#[test]
fn managed_policy_returns_a_copyable_entry_without_writing_the_user_config() {
    let dir = TempDir::new().unwrap();
    let managed = dir.path().join("managed-mcp.json");
    fs::write(&managed, b"{}").unwrap();
    let mut permissions = fs::metadata(&managed).unwrap().permissions();
    permissions.set_readonly(true);
    fs::set_permissions(&managed, permissions).unwrap();
    let result = confirmed(dir.path(), Client::ClaudeCode);
    assert!(matches!(result.result, Err(InstallError::Managed(_))));
    let snippet: Value = serde_json::from_str(&result.output).unwrap();
    assert_new_server(
        Client::ClaudeCode,
        &snippet["mcpServers"]["proofline"],
        "https://proofline.sh",
    );
    assert_eq!(fs::read(&managed).unwrap(), b"{}");
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

fn claude_mcp_policy(path: &Path, entry: Option<&ClaudeEntry>) -> McpPolicy {
    super::claude_mcp_policy(&ManagedSettings::in_files(path), entry, Registration::User).1
}

fn policy(settings: &Value) -> McpPolicy {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("managed-settings.json");
    fs::write(&path, serde_json::to_vec(settings).unwrap()).unwrap();
    let entry = super::config::claude_entry(
        br#"{"mcpServers":{"proofline":{
            "command":"/usr/local/bin/proofline",
            "args":["--base-url","https://proofline.sh","mcp"]
        }}}"#,
    )
    .unwrap();
    claude_mcp_policy(&path, Some(&entry))
}

#[test]
fn managed_settings_lists_decide_whether_claude_code_starts_proofline() {
    let proofline = json!({"serverName": "proofline"});
    let command = json!({"serverCommand": ["/usr/local/bin/proofline", "--base-url", "https://proofline.sh", "mcp"]});
    let other = json!({"serverName": "github"});
    for (settings, expected) in [
        (
            json!({"allowedMcpServers": [other]}),
            McpPolicy::Blocks("allowedMcpServers"),
        ),
        (
            json!({"allowedMcpServers": []}),
            McpPolicy::Blocks("allowedMcpServers"),
        ),
        (
            json!({"deniedMcpServers": [proofline]}),
            McpPolicy::Blocks("deniedMcpServers"),
        ),
        (
            json!({"allowedMcpServers": [proofline], "deniedMcpServers": [command]}),
            McpPolicy::Blocks("deniedMcpServers"),
        ),
        // Command rules admit stdio servers only by command.
        (
            json!({"allowedMcpServers": [proofline, {"serverCommand": ["npx", "server"]}]}),
            McpPolicy::Blocks("allowedMcpServers"),
        ),
        (
            json!({"allowedMcpServers": [proofline, other]}),
            McpPolicy::Admits,
        ),
        (json!({"allowedMcpServers": [command]}), McpPolicy::Admits),
        (
            json!({"allowedMcpServers": [{"serverCommand":["${BIN}"]}, command]}),
            McpPolicy::Admits,
        ),
        (
            json!({"deniedMcpServers": [other], "model": "chosen"}),
            McpPolicy::Admits,
        ),
        (json!({}), McpPolicy::Admits),
    ] {
        assert_eq!(policy(&settings), expected, "{settings}");
    }
}

#[test]
fn a_server_in_managed_mcp_json_needs_no_allowlist_entry() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("managed-settings.json");
    let decide = |settings: &Value, command: &str, args: &[&str], registration| {
        fs::write(&path, settings.to_string()).unwrap();
        let server = json!({"mcpServers": {"proofline": {"command": command, "args": args}}});
        let entry = super::config::claude_entry(server.to_string().as_bytes()).unwrap();
        super::claude_mcp_policy(
            &ManagedSettings::in_files(&path),
            Some(&entry),
            registration,
        )
        .1
    };
    let installed = "/usr/local/bin/proofline";
    let other = json!({"allowedMcpServers": [{"serverName": "github"}]});
    assert_eq!(
        decide(&other, installed, &["mcp"], Registration::Managed),
        McpPolicy::Admits
    );
    assert_eq!(
        decide(&other, installed, &["mcp"], Registration::User),
        McpPolicy::Blocks("allowedMcpServers")
    );
    // A variable outside env brings the allowlist back, in the command or in
    // an argument.
    assert_eq!(
        decide(
            &other,
            "${HOME}/bin/proofline",
            &["mcp"],
            Registration::Managed
        ),
        McpPolicy::Blocks("allowedMcpServers")
    );
    assert_eq!(
        decide(
            &other,
            installed,
            &["--base-url", "${PROOFLINE_URL}", "mcp"],
            Registration::Managed
        ),
        McpPolicy::Blocks("allowedMcpServers")
    );
    let denied = json!({"deniedMcpServers": [{"serverName": "proofline"}]});
    assert_eq!(
        decide(&denied, installed, &["mcp"], Registration::Managed),
        McpPolicy::Blocks("deniedMcpServers")
    );
    let broken = json!({"allowedMcpServers": "github"});
    assert_eq!(
        decide(&broken, installed, &["mcp"], Registration::Managed),
        McpPolicy::Admits
    );
    // A managed file that could not be read leaves its entry unknown, so only
    // an answer that holds for any entry is given.
    let unknown = |settings: &Value| {
        fs::write(&path, settings.to_string()).unwrap();
        super::claude_mcp_policy(
            &ManagedSettings::in_files(&path),
            None,
            Registration::Managed,
        )
        .1
    };
    assert!(matches!(unknown(&other), McpPolicy::Unsettled(_)));
    let command = json!({"allowedMcpServers": [{"serverCommand": [installed, "mcp"]}]});
    assert!(matches!(unknown(&command), McpPolicy::Unsettled(_)));
    assert_eq!(unknown(&denied), McpPolicy::Blocks("deniedMcpServers"));
    let named = json!({"allowedMcpServers": [{"serverName": "proofline"}]});
    assert_eq!(unknown(&named), McpPolicy::Admits);
    assert!(matches!(
        decide(&broken, installed, &["mcp"], Registration::User),
        McpPolicy::Unreadable(_)
    ));
}

#[test]
fn install_applies_the_rules_of_the_file_that_registers_proofline() {
    let settings =
        br#"{"allowedMcpServers":[{"serverName":"github"}],"strictPluginOnlyCustomization":true}"#;
    let user = TempDir::new().unwrap();
    fs::write(user.path().join("managed-settings.json"), settings).unwrap();
    let result = confirmed(user.path(), Client::ClaudeCode);
    assert!(matches!(result.result, Ok(Outcome::Installed)));
    assert!(
        result
            .diagnostics
            .contains("excludes the proofline server through strictPluginOnlyCustomization"),
        "{}",
        result.diagnostics
    );
    let managed = TempDir::new().unwrap();
    fs::write(managed.path().join("managed-settings.json"), settings).unwrap();
    fs::write(
        managed.path().join("managed-mcp.json"),
        json!({"mcpServers": {"proofline": {"command": "/usr/local/bin/proofline", "args": ["mcp"]}}})
            .to_string(),
    )
    .unwrap();
    let result = confirmed(managed.path(), Client::ClaudeCode);
    assert!(
        matches!(result.result, Ok(Outcome::Existing)),
        "{:?}",
        result.result
    );
    assert!(
        !result.diagnostics.contains("excludes"),
        "{}",
        result.diagnostics
    );
    // So does the entry it prints for a managed file without one.
    let proposed = TempDir::new().unwrap();
    fs::write(proposed.path().join("managed-settings.json"), settings).unwrap();
    fs::write(
        proposed.path().join("managed-mcp.json"),
        br#"{"mcpServers":{}}"#,
    )
    .unwrap();
    let result = confirmed(proposed.path(), Client::ClaudeCode);
    assert!(
        matches!(result.result, Err(InstallError::Managed(_))),
        "{:?}",
        result.result
    );
    assert!(result.output.contains("\"proofline\""), "{}", result.output);
    assert!(
        !result.diagnostics.contains("excludes"),
        "{}",
        result.diagnostics
    );
}

#[test]
fn the_doctor_judges_the_entry_install_prints() {
    let home = TempDir::new().unwrap();
    let staging = Origin::parse("https://staging.proofline.example").unwrap();
    for origin in [origin(), staging] {
        let printed = invoke(
            home.path(),
            Client::ClaudeCode,
            true,
            &mut Cursor::new(b""),
            &origin,
            None,
        );
        assert_eq!(printed.result.unwrap(), Outcome::Printed);
        assert_eq!(
            printed_claude_entry(&origin),
            Some(super::config::claude_entry(printed.output.as_bytes()).unwrap()),
            "{}",
            printed.output
        );
    }
}

#[test]
fn an_entry_added_during_confirmation_is_judged_as_the_users() {
    let dir = TempDir::new().unwrap();
    fs::write(
        dir.path().join("managed-settings.json"),
        br#"{"strictPluginOnlyCustomization":true}"#,
    )
    .unwrap();
    let user = dir.path().join(".claude.json");
    let config =
        json!({"mcpServers":{"proofline":{"command":"/usr/local/bin/proofline","args":["mcp"]}}});
    let mut input = AtConfirmation::new(|| fs::write(&user, config.to_string()).unwrap());
    let result = invoke(
        dir.path(),
        Client::ClaudeCode,
        false,
        &mut input,
        &origin(),
        None,
    );
    assert!(matches!(result.result, Ok(Outcome::Existing)));
    // Once for the entry it proposed and once for the one it found.
    assert_eq!(
        result
            .diagnostics
            .matches("excludes the proofline server through strictPluginOnlyCustomization")
            .count(),
        2,
        "{}",
        result.diagnostics
    );
}

#[test]
fn an_absent_or_unreadable_policy_is_not_reported_as_admitting() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("managed-settings.json");
    assert_eq!(claude_mcp_policy(&path, None), McpPolicy::Absent);
    for malformed in [
        format!("{{\"allowedMcpServers\": \"{PRIVATE}\"}}"),
        format!("{{\"env\": {{\"SECRET\": \"{PRIVATE}\"}}"),
    ] {
        fs::write(&path, malformed).unwrap();
        let McpPolicy::Unreadable(reason) = claude_mcp_policy(&path, None) else {
            panic!("malformed policy was readable");
        };
        assert!(!reason.contains(PRIVATE), "{reason}");
    }
    assert!(matches!(
        claude_mcp_policy(dir.path(), None),
        McpPolicy::Unreadable(_)
    ));
}

#[test]
fn install_warns_when_the_managed_policy_blocks_proofline_and_still_writes() {
    let dir = TempDir::new().unwrap();
    fs::write(
        dir.path().join("managed-settings.json"),
        br#"{"deniedMcpServers": [{"serverName": "proofline"}]}"#,
    )
    .unwrap();
    let result = confirmed(dir.path(), Client::ClaudeCode);
    assert!(matches!(result.result, Ok(Outcome::Installed)));
    assert!(
        result
            .diagnostics
            .contains("excludes the proofline server through deniedMcpServers"),
        "{}",
        result.diagnostics
    );
    let codex = TempDir::new().unwrap();
    fs::copy(
        dir.path().join("managed-settings.json"),
        codex.path().join("managed-settings.json"),
    )
    .unwrap();
    let result = confirmed(codex.path(), Client::Codex);
    assert!(!result.diagnostics.contains("deniedMcpServers"));
}

#[test]
fn install_reads_the_managed_policy_only_to_warn_about_claude_code() {
    let reads = std::cell::Cell::new(0);
    let run = |client, print, quiet| {
        let dir = TempDir::new().unwrap();
        fs::write(
            dir.path().join("managed-settings.json"),
            br#"{"policyHelper": {"path": "/opt/policy"}}"#,
        )
        .unwrap();
        let mut diagnostics = Vec::new();
        install(
            &InstallEnvironment {
                home: dir.path(),
                codex_home: None,
                claude_profile: None,
                managed: &dir.path().join("managed-mcp.json"),
                managed_settings: &|| {
                    reads.set(reads.get() + 1);
                    ManagedSettings::in_files(&dir.path().join("managed-settings.json"))
                },
            },
            &InstallArgs {
                client,
                scope: Scope::User,
                print,
                yes: true,
                if_present: false,
                quiet,
            },
            &origin(),
            &mut Cursor::new(b""),
            &mut Vec::new(),
            &mut diagnostics,
        )
        .unwrap();
        String::from_utf8(diagnostics).unwrap()
    };
    run(Client::Codex, false, false);
    run(Client::ClaudeCode, true, false);
    run(Client::ClaudeCode, false, true);
    assert_eq!(reads.get(), 0);

    let warned = run(Client::ClaudeCode, false, false);
    assert_eq!(reads.get(), 1);
    assert!(
        warned.contains("Could not verify the proofline server against")
            && warned.contains("policyHelper")
            && warned.contains("/status"),
        "{warned}"
    );
}

#[test]
fn sign_in_hint_names_each_clients_oauth_step_at_the_selected_deployment() {
    let staging = Origin::parse("https://staging.proofline.example").unwrap();
    assert_eq!(
        sign_in_hint(Client::ClaudeCode, &staging),
        "Claude Code connects to https://staging.proofline.example/mcp; run /mcp in Claude Code and choose proofline to sign in."
    );
    assert_eq!(
        sign_in_hint(Client::Codex, &origin()),
        "Codex connects to https://proofline.sh/mcp; run `codex mcp login proofline` to sign in."
    );
    for client in CLIENTS {
        let hint = sign_in_hint(client, &staging);
        assert!(
            hint.contains("https://staging.proofline.example/mcp"),
            "{hint}"
        );
        assert!(!hint.contains("proofline login"), "{hint}");
    }
    let home = TempDir::new().unwrap();
    let result = invoke(
        home.path(),
        Client::Gemini,
        false,
        &mut Cursor::new(b"yes\n"),
        &staging,
        None,
    );
    assert_eq!(result.result.unwrap(), Outcome::Installed);
    assert!(
        result
            .diagnostics
            .ends_with(&format!("{}\n", sign_in_hint(Client::Gemini, &staging))),
        "{}",
        result.diagnostics
    );
}

#[test]
fn a_variable_outside_env_marks_the_entry() {
    let expands = |server: Value| {
        let config = json!({"mcpServers": {"proofline": server}}).to_string();
        match super::config::claude_entry(config.as_bytes()).unwrap() {
            ClaudeEntry::Present { expands, .. } => expands,
            ClaudeEntry::Missing => panic!("no proofline entry"),
        }
    };
    assert!(!expands(
        json!({"type": "http", "url": "https://proofline.sh/mcp"})
    ));
    assert!(!expands(
        json!({"command": "/opt/server", "args": ["--port", "1"], "env": {"TOKEN": "${TOKEN}"}})
    ));
    assert!(expands(json!({"type": "http", "url": "${BASE}/mcp"})));
    assert!(expands(json!({
        "type": "http",
        "url": "https://proofline.sh/mcp",
        "headers": {"Authorization": "Bearer ${TOKEN}"}
    })));
    assert!(expands(json!({"command": "${HOME}/bin/server"})));
    assert!(expands(
        json!({"command": "server", "args": ["--token", "${TOKEN}"]})
    ));
}

#[test]
fn the_claude_entry_names_a_stdio_command_or_a_remote_url() {
    let entry = |raw: &str| super::config::claude_entry(raw.as_bytes()).unwrap();
    let present = |command: Option<&str>| ClaudeEntry::Present {
        command: command.map(str::to_owned),
        args: Some(Vec::new()),
        url: None,
        expands: false,
    };
    assert_eq!(
        entry(r#"{"mcpServers":{"other":{"command":"/x"}}}"#),
        ClaudeEntry::Missing
    );
    assert_eq!(
        entry(r#"{"mcpServers":{"proofline":{"command":"/opt/proofline"}}}"#),
        present(Some("/opt/proofline"))
    );
    assert_eq!(
        entry(r#"{"mcpServers":{"proofline":{"type":"stdio","command":"proofline"}}}"#),
        present(Some("proofline"))
    );
    assert_eq!(
        entry(r#"{"mcpServers":{"proofline":{"type":"http","url":"https://x","command":"/x"}}}"#),
        ClaudeEntry::Present {
            command: None,
            args: Some(Vec::new()),
            url: Some("https://x".to_owned()),
            expands: false,
        }
    );
    assert_eq!(entry(r#"{"mcpServers":{"proofline":[]}}"#), present(None));
}

#[test]
fn install_checks_the_retained_command_instead_of_the_executable_stem() {
    let dir = TempDir::new().unwrap();
    let user = dir.path().join(".claude.json");
    let settings = dir.path().join("managed-settings.json");
    let entry =
        json!({"mcpServers":{"proofline":{"command":"/other/proofline","args":[PRIVATE,"mcp"]}}});
    fs::write(&user, entry.to_string()).unwrap();
    let rule = json!({"serverCommand":["/approved/proofline", PRIVATE, "mcp"]});
    let policy = json!({"allowedMcpServers":[rule]}).to_string();
    fs::write(&settings, &policy).unwrap();
    let result = confirmed(dir.path(), Client::ClaudeCode);
    assert!(matches!(result.result, Ok(Outcome::Existing)));
    assert!(
        result.diagnostics.contains("allowedMcpServers"),
        "{}",
        result.diagnostics
    );
    assert!(!result.diagnostics.contains(PRIVATE));
    assert_eq!(fs::read_to_string(user).unwrap(), entry.to_string());
    assert_eq!(fs::read_to_string(settings).unwrap(), policy);
}

#[test]
fn command_rules_require_all_arguments_in_order_and_deny_wins() {
    let dir = TempDir::new().unwrap();
    let settings = dir.path().join("managed-settings.json");
    let server = json!({
        "type":"stdio", "command":"proofline",
        "args":["--base-url","https://example.test","--ca-cert","corp root.pem","mcp"],
        "env":{"PRIVATE":PRIVATE}
    });
    let config = json!({"mcpServers":{"proofline":server}});
    let entry = super::config::claude_entry(&serde_json::to_vec(&config).unwrap()).unwrap();
    let decide = |allowed: Value, denied: Value| {
        let rules = json!({
            "allowedMcpServers":[{"serverName":"proofline"},{"serverCommand":allowed}],
            "deniedMcpServers":[{"serverCommand":denied}]
        });
        fs::write(&settings, rules.to_string()).unwrap();
        claude_mcp_policy(&settings, Some(&entry))
    };
    let exact = json!([
        "proofline",
        "--base-url",
        "https://example.test",
        "--ca-cert",
        "corp root.pem",
        "mcp"
    ]);
    for other in [
        json!(["proofline", "mcp"]),
        json!(["proofline", "--base-url", "https://example.test", "mcp"]),
        json!([
            "proofline",
            "--ca-cert",
            "corp root.pem",
            "--base-url",
            "https://example.test",
            "mcp"
        ]),
        json!([
            "proofline",
            "--base-url",
            "https://other.test",
            "--ca-cert",
            "corp root.pem",
            "mcp"
        ]),
        json!([
            "proofline",
            "--base-url",
            "https://example.test",
            "--ca-cert",
            "corp root.pem",
            "mcp",
            "extra"
        ]),
    ] {
        assert_eq!(
            decide(other.clone(), json!(["other"])),
            McpPolicy::Blocks("allowedMcpServers")
        );
        assert_eq!(decide(exact.clone(), other), McpPolicy::Admits);
    }
    assert_eq!(
        decide(exact.clone(), exact),
        McpPolicy::Blocks("deniedMcpServers")
    );
}

fn hosted_policy(settings: &Value, url: &str) -> McpPolicy {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("managed-settings.json");
    fs::write(&path, serde_json::to_vec(settings).unwrap()).unwrap();
    let entry = super::config::claude_entry(
        json!({"mcpServers":{"proofline":{"type":"http","url":url}}})
            .to_string()
            .as_bytes(),
    )
    .unwrap();
    claude_mcp_policy(&path, Some(&entry))
}

#[test]
fn url_rules_decide_a_hosted_entry_and_command_rules_leave_it_to_its_name() {
    let url = "https://proofline.sh/mcp";
    let proofline = json!({"serverName": "proofline"});
    let command = json!({"serverCommand": ["proofline", "mcp"]});
    for (settings, expected) in [
        (
            json!({"allowedMcpServers": [{"serverUrl": url}]}),
            McpPolicy::Admits,
        ),
        (
            json!({"allowedMcpServers": [{"serverUrl": "https://*.sh/*"}]}),
            McpPolicy::Admits,
        ),
        (
            json!({"allowedMcpServers": [proofline, {"serverUrl": "https://other.example/*"}]}),
            McpPolicy::Blocks("allowedMcpServers"),
        ),
        (
            json!({"allowedMcpServers": [{"serverUrl": "https://proofline.sh"}]}),
            McpPolicy::Blocks("allowedMcpServers"),
        ),
        (
            json!({"allowedMcpServers": [proofline, command]}),
            McpPolicy::Admits,
        ),
        (
            json!({"allowedMcpServers": [command]}),
            McpPolicy::Blocks("allowedMcpServers"),
        ),
        (
            json!({"allowedMcpServers": [proofline], "deniedMcpServers": [{"serverUrl": "https://proofline.sh/*"}]}),
            McpPolicy::Blocks("deniedMcpServers"),
        ),
        (
            json!({"allowedMcpServers": [{"serverUrl": "${HOST}/mcp"}]}),
            McpPolicy::Unverified,
        ),
    ] {
        assert_eq!(hosted_policy(&settings, url), expected, "{settings}");
    }
    assert_eq!(
        hosted_policy(
            &json!({"allowedMcpServers": [{"serverUrl": url}]}),
            "${PROOFLINE_BASE_URL}/mcp"
        ),
        McpPolicy::Unverified
    );
}

#[test]
fn install_compares_the_proposed_url_with_the_policy_then_keeps_that_entry() {
    let dir = TempDir::new().unwrap();
    let settings = dir.path().join("managed-settings.json");
    let rule = json!({"serverUrl":"https://proofline.sh/*"});
    fs::write(&settings, json!({"deniedMcpServers":[rule]}).to_string()).unwrap();
    let result = confirmed(dir.path(), Client::ClaudeCode);
    assert!(matches!(result.result, Ok(Outcome::Installed)));
    assert!(result.diagnostics.contains("deniedMcpServers"));
    let replay = confirmed(dir.path(), Client::ClaudeCode);
    assert!(matches!(replay.result, Ok(Outcome::Existing)));
    assert!(replay.diagnostics.contains("deniedMcpServers"));
    let codex = confirmed(dir.path(), Client::Codex);
    assert!(matches!(codex.result, Ok(Outcome::Installed)));
    assert!(!codex.diagnostics.contains("deniedMcpServers"));
}

#[test]
fn install_checks_an_entry_added_during_confirmation() {
    let dir = TempDir::new().unwrap();
    let rule = json!({"serverCommand":["custom",PRIVATE]});
    fs::write(
        dir.path().join("managed-settings.json"),
        json!({"deniedMcpServers":[rule]}).to_string(),
    )
    .unwrap();
    let user = dir.path().join(".claude.json");
    let config = json!({"mcpServers":{"proofline":{"command":"custom","args":[PRIVATE]}}});
    let mut input = AtConfirmation::new(|| fs::write(&user, config.to_string()).unwrap());
    let result = invoke(
        dir.path(),
        Client::ClaudeCode,
        false,
        &mut input,
        &origin(),
        None,
    );
    assert!(matches!(result.result, Ok(Outcome::Existing)));
    assert!(result.diagnostics.contains("deniedMcpServers"));
    assert!(!result.diagnostics.contains(PRIVATE));
}
