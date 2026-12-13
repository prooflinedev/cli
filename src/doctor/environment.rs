//! Offline diagnostics for Claude Code's Proofline stdio server. `doctor
//! --env` refuses any problem; `init` runs the same checks before sign-in and
//! stops only on the trust and proxy problems that would break the CLI's own
//! sign-in, since PATH and Claude MCP registration matter only to Claude Code.

use std::ffi::OsStr;
use std::io::Write;
use std::path::Path;

use anyhow::Context as _;
use hyper_util::client::proxy::matcher::Matcher;
use serde::Serialize;

use crate::agent::ClaudeEntry;
use crate::origin::Origin;
use crate::{Verdict, agent, text::one_line, tls};

#[derive(Serialize)]
struct Check {
    name: &'static str,
    detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    fix: Option<String>,
    /// Whether the check concerns only Claude Code's stdio server, so a
    /// problem in it leaves CLI sign-in working.
    #[serde(skip)]
    claude_only: bool,
}

/// Who runs the checks, which decides the problems that block.
#[derive(Clone, Copy)]
pub(crate) enum Purpose<'a> {
    /// `doctor --env`: every problem blocks Claude Code's stdio checks.
    Claude { origin: Option<&'a Origin> },
    /// `init` before sign-in: only problems that break the CLI's own
    /// connection block.
    SignIn,
}

impl Check {
    fn new(name: &'static str, detail: impl Into<String>) -> Self {
        Self {
            name,
            detail: detail.into(),
            fix: None,
            claude_only: false,
        }
    }

    fn problem(name: &'static str, detail: impl Into<String>, fix: impl Into<String>) -> Self {
        Self {
            name,
            detail: detail.into(),
            fix: Some(fix.into()),
            claude_only: false,
        }
    }

    fn claude_only(self) -> Self {
        Self {
            claude_only: true,
            ..self
        }
    }

    fn blocks(&self, purpose: Purpose<'_>) -> bool {
        self.fix.is_some() && (matches!(purpose, Purpose::Claude { .. }) || !self.claude_only)
    }
}

fn executable(path: &Path) -> bool {
    #[cfg(unix)]
    if rustix::fs::access(path, rustix::fs::Access::EXEC_OK).is_err() {
        return false;
    }
    path.is_file()
}

fn path_check(binary: &Path) -> Check {
    let resolved = crate::init::resolve(std::env::var_os("PATH").as_deref());
    let fix = "Put the running executable's directory first on PATH in the shell that starts Claude Code.";
    match resolved {
        Some(path) if path == binary => Check::new("PATH", path.display().to_string()),
        Some(path) => Check::problem(
            "PATH",
            format!(
                "{} resolves before the running executable {}",
                path.display(),
                binary.display()
            ),
            fix,
        ),
        None => Check::problem(
            "PATH",
            format!(
                "proofline was not found. Running executable {}",
                binary.display()
            ),
            fix,
        ),
    }
}

fn registration(name: &'static str, path: &Path, install: Option<&str>) -> Check {
    let location = path.display();
    let registered = match agent::claude_registration(path) {
        Ok(Some(registered)) => registered,
        Ok(None) => {
            let detail = install.map_or_else(
                || format!("{location} is absent"),
                |cmd| format!("{location} is absent. To install in this scope, run {cmd}."),
            );
            return Check::new(name, detail);
        }
        Err(error) => {
            return Check::problem(
                name,
                format!("{location}: {error}"),
                "Check that the file is readable and contains a JSON object with an mcpServers object.",
            );
        }
    };
    let managed = install.is_none();
    let readonly = path
        .metadata()
        .is_ok_and(|meta| meta.permissions().readonly());
    let access = if managed {
        "administrator-managed (read-only to this CLI)"
    } else if readonly {
        "read-only"
    } else {
        "present"
    };
    let (registered, command) = match registered {
        ClaudeEntry::Missing => (false, None),
        ClaudeEntry::Present { command } => (true, command),
    };
    let entry = if registered {
        "contains a Proofline entry"
    } else {
        "has no Proofline entry"
    };
    let detail = format!("{location} is {access} and {entry}");
    if registered {
        // Claude Code launches an absolute command as is, and the installer
        // keeps an existing entry, so a moved binary needs this repair.
        let Some(command) = command.filter(|command| {
            let command = Path::new(command);
            command.is_absolute() && !executable(command)
        }) else {
            return Check::new(name, detail);
        };
        let state = if Path::new(&command).exists() {
            "is not an executable file"
        } else {
            "does not exist"
        };
        let fix = match install {
            None => "Ask your administrator to replace the proofline entry in the managed configuration with the one proofline agent install claude-code --print shows.".to_owned(),
            Some(_) if readonly => "Ask the file owner to replace the proofline entry with the one proofline agent install claude-code --print shows.".to_owned(),
            Some(cmd) => format!("Remove the proofline entry from {location}, then run {cmd}."),
        };
        Check::problem(
            name,
            format!("{detail}, whose command {command} {state}"),
            fix,
        )
    } else if let Some(cmd) = install {
        if readonly {
            Check::new(
                name,
                format!(
                    "{detail}. Run proofline agent install claude-code --print for the file owner."
                ),
            )
        } else {
            Check::new(
                name,
                format!("{detail}. To install in this scope, run {cmd}."),
            )
        }
    } else {
        Check::problem(
            name,
            detail,
            "Run proofline agent install claude-code --print and ask your administrator to add the entry to the managed configuration.",
        )
    }
}

fn mcp_policy(path: &Path) -> Check {
    const NAME: &str = "Claude Code managed MCP policy";
    let location = path.display();
    match agent::claude_mcp_policy(path) {
        agent::McpPolicy::Absent => Check::new(NAME, format!("{location} is absent")),
        agent::McpPolicy::Admits => {
            Check::new(NAME, format!("{location} admits the proofline server"))
        }
        agent::McpPolicy::Blocks(list) => Check::problem(
            NAME,
            format!("{location} excludes the proofline server through {list}"),
            if list == "deniedMcpServers" {
                "Ask your administrator to remove the rule naming proofline from deniedMcpServers in the managed settings."
            } else {
                "Ask your administrator to add {\"serverName\": \"proofline\"} to allowedMcpServers in the managed settings, or the registered proofline command when the list holds serverCommand rules."
            },
        ),
        agent::McpPolicy::Unreadable(reason) => Check::problem(
            NAME,
            format!("{location}: {reason}"),
            "Ask your administrator to make the managed settings readable JSON with allowedMcpServers and deniedMcpServers as lists of server rules.",
        ),
    }
}

fn proxy_setting(
    names: [&'static str; 2],
    read: &impl Fn(&str) -> Option<String>,
) -> Option<(&'static str, String)> {
    names
        .into_iter()
        .find_map(|name| read(name).map(|value| (name, value)))
}

fn proxy(names: [&'static str; 2], read: &impl Fn(&str) -> Option<String>) -> Check {
    let name = names[0];
    let Some((source, value)) = proxy_setting(names, read) else {
        return Check::new(name, "unset");
    };
    if value.is_empty() {
        return Check::new(name, format!("{source} is empty"));
    }
    if reqwest::Proxy::all(value.as_str()).is_err() {
        return Check::problem(
            name,
            "invalid proxy URL",
            format!("Set {source} to the proxy URL supplied by your administrator."),
        );
    }
    Check::new(
        name,
        format!("{source} is set. Start Claude Code from a shell that exports this proxy."),
    )
}

fn no_proxy(read: &impl Fn(&str) -> Option<String>, origins: [Option<&Origin>; 2]) -> Check {
    const NAME: &str = "NO_PROXY";
    let Some((source, value)) = proxy_setting([NAME, "no_proxy"], read) else {
        return Check::new(NAME, "unset");
    };
    if value.is_empty() {
        return Check::new(NAME, format!("{source} is empty"));
    }

    let mut bypasses = Vec::new();
    for origin in origins.into_iter().flatten() {
        let destination = origin.join([]);
        let Some((host, uri)) = destination
            .host_str()
            .zip(destination.as_str().parse().ok())
        else {
            continue;
        };
        for entry in value.split(',').map(str::trim) {
            // Use the same matcher as reqwest. The placeholder makes a bypass
            // observable without inspecting proxy credentials or making a request.
            let matcher = Matcher::builder()
                .all("http://proxy.invalid")
                .no(entry)
                .build();
            if matcher.intercept(&uri).is_none() {
                bypasses.push(format!(
                    "{entry:?} matches {host} and bypasses any configured proxy"
                ));
            }
        }
    }
    let detail = if bypasses.is_empty() {
        "Check that the bypass list includes only hosts that should connect directly.".to_owned()
    } else {
        format!("Warning: {}.", bypasses.join(". "))
    };
    Check::new(NAME, format!("{source} is set. {detail}"))
}

fn ca_bundle(name: &'static str, value: Option<&OsStr>) -> Check {
    let Some(file) = value.filter(|v| !v.is_empty()).map(Path::new) else {
        return Check::new(name, "unset");
    };
    if !file.is_file() || tls::read(file).is_err() {
        return Check::problem(
            name,
            format!("{} is unavailable or invalid", file.display()),
            "Select a readable PEM file containing the corporate CA certificates, or unset the unused setting.",
        );
    }
    Check::new(
        name,
        format!("{} contains PEM certificates", file.display()),
    )
}

pub(crate) fn inspect(
    json: bool,
    explicit_ca: Option<&Path>,
    purpose: Purpose<'_>,
    mut out: impl Write,
) -> anyhow::Result<Verdict> {
    let binary = std::env::current_exe()?.canonicalize()?;
    let home = std::env::home_dir().context("could not find the user home directory")?;
    let profile = agent::claude_config_dir();
    let user = agent::claude_user_path(&home, profile.as_deref())?;
    let project = std::env::current_dir()?.join(".mcp.json");
    let mut checks = vec![
        path_check(&binary).claude_only(),
        Check::new(
            "CLAUDE_CONFIG_DIR",
            profile.as_ref().map_or_else(
                || "unset (default profile)".into(),
                |dir| dir.display().to_string(),
            ),
        ),
        registration(
            "Claude Code project config",
            &project,
            Some("proofline agent install claude-code --scope project"),
        )
        .claude_only(),
        registration(
            "Claude Code user config",
            &user,
            Some("proofline agent install claude-code --scope user"),
        )
        .claude_only(),
        registration(
            "Claude Code managed config",
            agent::managed_mcp_path(),
            None,
        )
        .claude_only(),
        mcp_policy(agent::managed_settings_path()).claude_only(),
    ];
    let read = |name: &str| std::env::var(name).ok();
    checks.push(proxy(["HTTPS_PROXY", "https_proxy"], &read));
    if let Purpose::Claude { origin } = purpose {
        checks.push(proxy(["HTTP_PROXY", "http_proxy"], &read));
        checks.push(proxy(["ALL_PROXY", "all_proxy"], &read));
        let clerk = read(crate::clerk_sign_in::ISSUER_VARIABLE)
            .and_then(|value| Origin::parse(value.trim()).ok());
        checks.push(no_proxy(&read, [origin, clerk.as_ref()]));
    } else {
        checks.push(no_proxy(&read, [None, None]));
    }
    for name in tls::CA_BUNDLE_VARIABLES {
        checks.push(ca_bundle(name, std::env::var_os(name).as_deref()));
    }
    if let Some(path) = explicit_ca {
        checks.push(ca_bundle("--ca-cert", Some(path.as_os_str())));
    }
    report(&checks, json, purpose, &mut out)
}

fn report(
    checks: &[Check],
    json: bool,
    purpose: Purpose<'_>,
    mut out: impl Write,
) -> anyhow::Result<Verdict> {
    if json {
        writeln!(out, "{}", serde_json::json!({"checks": checks}))?;
    } else {
        for check in checks {
            writeln!(out, "{}: {}", check.name, one_line(&check.detail))?;
            if let Some(fix) = &check.fix {
                writeln!(out, "  {fix}")?;
            }
        }
    }
    if checks.iter().any(|check| check.blocks(purpose)) {
        return Ok(Verdict::Blocked);
    }
    if checks.iter().any(|check| check.fix.is_some()) {
        writeln!(
            out,
            "The problems above affect only Claude Code's Proofline MCP server. CLI setup continues without it."
        )?;
    }
    Ok(Verdict::Done)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLAUDE: Purpose<'static> = Purpose::Claude { origin: None };

    #[test]
    fn proxy_urls_are_checked_in_both_cases_without_disclosing_credentials() {
        for names in [
            ["HTTPS_PROXY", "https_proxy"],
            ["HTTP_PROXY", "http_proxy"],
            ["ALL_PROXY", "all_proxy"],
        ] {
            for source in names {
                let check = proxy(names, &|name| {
                    (name == source).then(|| "http://proxy-user:proxy-secret@proxy.invalid".into())
                });
                assert_eq!(check.name, names[0]);
                assert!(check.detail.starts_with(&format!("{source} is set.")));
                let checks = [check];
                for json in [false, true] {
                    let mut out = Vec::new();
                    assert_eq!(
                        report(&checks, json, CLAUDE, &mut out).unwrap(),
                        Verdict::Done
                    );
                    let output = String::from_utf8(out).unwrap();
                    for secret in ["proxy-user", "proxy-secret", "proxy.invalid"] {
                        assert!(!output.contains(secret), "{output}");
                    }
                }

                let check = proxy(names, &|name| {
                    (name == source).then(|| "http://proxy-user:proxy-secret@[broken".into())
                });
                assert_eq!(check.detail, "invalid proxy URL");
                assert_eq!(
                    check.fix.as_deref(),
                    Some(
                        format!("Set {source} to the proxy URL supplied by your administrator.")
                            .as_str()
                    )
                );
                assert!(check.blocks(CLAUDE));
            }
        }
    }

    #[test]
    fn no_proxy_reports_only_matching_entries_and_keeps_bypasses_advisory() {
        let console = Origin::parse("https://team.console.invalid").unwrap();
        let issuer = Origin::parse("https://[2001:db8::1]").unwrap();
        let origins = [Some(&console), Some(&issuer)];
        let diagnose =
            |value: &str| no_proxy(&|name| (name == "NO_PROXY").then(|| value.into()), origins);

        let check = diagnose("  .console.invalid , 2001:db8::/32, unrelated.invalid ");
        assert!(
            check
                .detail
                .contains("\".console.invalid\" matches team.console.invalid")
        );
        assert!(
            check
                .detail
                .contains("\"2001:db8::/32\" matches [2001:db8::1]")
        );
        assert!(!check.detail.contains("unrelated.invalid"));
        assert!(!check.blocks(CLAUDE));

        let wildcard = diagnose("*");
        assert!(
            wildcard
                .detail
                .contains("\"*\" matches team.console.invalid")
        );

        let unrelated =
            diagnose("amconsole.invalid, invalid.test, console.invalid.evil, console.invalid:444");
        assert_eq!(
            unrelated.detail,
            "NO_PROXY is set. Check that the bypass list includes only hosts that should connect directly."
        );

        let empty = no_proxy(
            &|name| Some(if name == "NO_PROXY" { "" } else { "*" }.into()),
            origins,
        );
        assert_eq!(empty.detail, "NO_PROXY is empty");
    }

    fn managed_without_entry(directory: &Path) -> Check {
        let managed = directory.join("managed-mcp.json");
        std::fs::write(&managed, br#"{"mcpServers":{"other":{"command":"other"}}}"#).unwrap();
        registration("Claude Code managed config", &managed, None).claude_only()
    }

    #[test]
    fn a_managed_policy_without_proofline_blocks_only_the_claude_checks() {
        let directory = tempfile::tempdir().unwrap();
        let checks = [managed_without_entry(directory.path())];
        assert!(checks[0].detail.contains("has no Proofline entry"));

        let mut out = Vec::new();
        assert_eq!(
            report(&checks, false, CLAUDE, &mut out).unwrap(),
            Verdict::Blocked
        );
        let claude = String::from_utf8(out).unwrap();
        assert!(claude.contains("ask your administrator"), "{claude}");
        assert!(!claude.contains("CLI setup continues"), "{claude}");

        let mut out = Vec::new();
        assert_eq!(
            report(&checks, false, Purpose::SignIn, &mut out).unwrap(),
            Verdict::Done
        );
        let sign_in = String::from_utf8(out).unwrap();
        assert!(sign_in.contains("ask your administrator"), "{sign_in}");
        assert!(sign_in.contains("CLI setup continues"), "{sign_in}");
    }

    #[test]
    fn a_managed_policy_that_excludes_proofline_blocks_only_the_claude_checks() {
        let directory = tempfile::tempdir().unwrap();
        let settings = directory.path().join("managed-settings.json");
        assert!(mcp_policy(&settings).detail.ends_with("is absent"));
        assert!(mcp_policy(&settings).fix.is_none());

        std::fs::write(
            &settings,
            br#"{"allowedMcpServers":[{"serverName":"github"}]}"#,
        )
        .unwrap();
        let checks = [mcp_policy(&settings).claude_only()];
        assert!(checks[0].detail.contains("through allowedMcpServers"));
        let mut out = Vec::new();
        assert_eq!(
            report(&checks, false, CLAUDE, &mut out).unwrap(),
            Verdict::Blocked
        );
        let mut out = Vec::new();
        assert_eq!(
            report(&checks, false, Purpose::SignIn, &mut out).unwrap(),
            Verdict::Done
        );
        let sign_in = String::from_utf8(out).unwrap();
        assert!(sign_in.contains("Ask your administrator"), "{sign_in}");
        assert!(sign_in.contains("CLI setup continues"), "{sign_in}");

        std::fs::write(&settings, b"[").unwrap();
        assert!(mcp_policy(&settings).fix.is_some());
        std::fs::write(
            &settings,
            br#"{"allowedMcpServers":[{"serverName":"proofline"}]}"#,
        )
        .unwrap();
        assert!(mcp_policy(&settings).fix.is_none());
    }

    #[test]
    fn a_trust_problem_still_blocks_sign_in_beside_a_claude_problem() {
        let directory = tempfile::tempdir().unwrap();
        let missing = directory.path().join("missing.pem");
        let checks = [
            managed_without_entry(directory.path()),
            ca_bundle("--ca-cert", Some(missing.as_os_str())),
        ];
        let mut out = Vec::new();
        assert_eq!(
            report(&checks, false, Purpose::SignIn, &mut out).unwrap(),
            Verdict::Blocked
        );
        assert!(
            !String::from_utf8(out)
                .unwrap()
                .contains("CLI setup continues")
        );
    }

    fn user_entry(directory: &Path, server: &serde_json::Value) -> Check {
        let user = directory.join(".claude.json");
        std::fs::write(
            &user,
            serde_json::json!({"mcpServers": {"proofline": server}}).to_string(),
        )
        .unwrap();
        registration(
            "Claude Code user config",
            &user,
            Some("proofline agent install claude-code --scope user"),
        )
        .claude_only()
    }

    #[test]
    fn a_stale_absolute_command_blocks_only_the_claude_checks() {
        let directory = tempfile::tempdir().unwrap();
        let moved = directory.path().join("old/proofline");
        let checks = [user_entry(
            directory.path(),
            &serde_json::json!({"type": "stdio", "command": moved}),
        )];
        let detail = &checks[0].detail;
        assert!(
            detail.contains(&format!("{} does not exist", moved.display())),
            "{detail}"
        );
        let fix = checks[0].fix.as_deref().unwrap();
        assert!(fix.starts_with("Remove the proofline entry from "), "{fix}");
        assert!(
            fix.ends_with("run proofline agent install claude-code --scope user."),
            "{fix}"
        );
        assert_eq!(
            report(&checks, false, CLAUDE, &mut Vec::new()).unwrap(),
            Verdict::Blocked
        );
        assert_eq!(
            report(&checks, false, Purpose::SignIn, &mut Vec::new()).unwrap(),
            Verdict::Done
        );

        std::fs::create_dir_all(moved.parent().unwrap()).unwrap();
        std::fs::write(&moved, b"").unwrap();
        let check = user_entry(directory.path(), &serde_json::json!({"command": moved}));
        assert!(
            check.detail.ends_with("is not an executable file"),
            "{}",
            check.detail
        );

        let managed = directory.path().join("managed-mcp.json");
        std::fs::write(
            &managed,
            serde_json::json!({"mcpServers": {"proofline": {"command": "/gone/proofline"}}})
                .to_string(),
        )
        .unwrap();
        let check = registration("Claude Code managed config", &managed, None);
        assert!(
            check.detail.contains("/gone/proofline does not exist"),
            "{}",
            check.detail
        );
        assert!(check.fix.unwrap().starts_with("Ask your administrator"));
    }

    #[test]
    fn working_path_based_and_remote_entries_pass() {
        let directory = tempfile::tempdir().unwrap();
        let running = std::env::current_exe().unwrap();
        for server in [
            serde_json::json!({"command": running}),
            serde_json::json!({"command": "proofline"}),
            serde_json::json!({"type": "http", "url": "https://mcp.example.invalid"}),
        ] {
            let check = user_entry(directory.path(), &server);
            assert!(check.fix.is_none(), "{server}: {}", check.detail);
            assert!(
                check.detail.ends_with("contains a Proofline entry"),
                "{}",
                check.detail
            );
        }
    }
}
