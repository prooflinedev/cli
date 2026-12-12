//! Offline diagnostics for Claude Code's Proofline stdio server. `doctor
//! --env` refuses any problem; `init` runs the same checks before sign-in and
//! stops only on the trust and proxy problems that would break the CLI's own
//! sign-in, since PATH and Claude MCP registration matter only to Claude Code.

use std::ffi::OsStr;
use std::io::Write;
use std::path::Path;

use anyhow::Context as _;
use serde::Serialize;

use crate::{Verdict, agent, text::one_line, tls};

#[derive(Serialize)]
struct Check {
    name: &'static str,
    detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    fix: Option<&'static str>,
    /// Whether the check concerns only Claude Code's stdio server, so a
    /// problem in it leaves CLI sign-in working.
    #[serde(skip)]
    claude_only: bool,
}

/// Who runs the checks, which decides the problems that block.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Purpose {
    /// `doctor --env`: every problem blocks Claude Code's stdio checks.
    Claude,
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

    fn problem(name: &'static str, detail: impl Into<String>, fix: &'static str) -> Self {
        Self {
            name,
            detail: detail.into(),
            fix: Some(fix),
            claude_only: false,
        }
    }

    fn claude_only(self) -> Self {
        Self {
            claude_only: true,
            ..self
        }
    }

    fn blocks(&self, purpose: Purpose) -> bool {
        self.fix.is_some() && (purpose == Purpose::Claude || !self.claude_only)
    }
}

fn path_check(binary: &Path) -> Check {
    let resolved = std::env::var_os("PATH").and_then(|path| {
        std::env::split_paths(&path).find_map(|dir| {
            let path = dir.join(if cfg!(windows) {
                "proofline.exe"
            } else {
                "proofline"
            });
            if !path.is_file() {
                return None;
            }
            #[cfg(unix)]
            if rustix::fs::access(&path, rustix::fs::Access::EXEC_OK).is_err() {
                return None;
            }
            path.canonicalize().ok()
        })
    });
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
    let entry = if registered {
        "contains a Proofline entry"
    } else {
        "has no Proofline entry"
    };
    let detail = format!("{location} is {access} and {entry}");
    if registered {
        Check::new(name, detail)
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

fn proxy(name: &'static str) -> Check {
    let lowercase = name.to_ascii_lowercase();
    let setting = std::env::var(name)
        .map(|value| (name, value))
        .or_else(|_| std::env::var(&lowercase).map(|value| (lowercase.as_str(), value)));
    let Ok((source, value)) = setting else {
        return Check::new(name, "unset");
    };
    if value.is_empty() {
        return Check::new(name, format!("{source} is empty"));
    }
    if name == "HTTPS_PROXY" && reqwest::Proxy::https(value.as_str()).is_err() {
        return Check::problem(
            name,
            "invalid proxy URL",
            "Set HTTPS_PROXY to the proxy URL supplied by your administrator.",
        );
    }
    let detail = if name == "NO_PROXY" {
        "Check that the bypass list includes only hosts that should connect directly."
    } else {
        "Start Claude Code from a shell that exports this proxy."
    };
    Check::new(name, format!("{source} is set. {detail}"))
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
    purpose: Purpose,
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
        proxy("HTTPS_PROXY"),
        proxy("NO_PROXY"),
    ];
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
    purpose: Purpose,
    mut out: impl Write,
) -> anyhow::Result<Verdict> {
    if json {
        writeln!(out, "{}", serde_json::json!({"checks": checks}))?;
    } else {
        for check in checks {
            writeln!(out, "{}: {}", check.name, one_line(&check.detail))?;
            if let Some(fix) = check.fix {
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
            report(&checks, false, Purpose::Claude, &mut out).unwrap(),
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
            report(&checks, false, Purpose::Claude, &mut out).unwrap(),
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
}
