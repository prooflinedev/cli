//! Diagnostics for Claude Code's Proofline stdio server. `doctor --env`
//! refuses any problem and, unless `--offline`, makes one TLS request each to
//! the Proofline origin and the Clerk issuer with the client sign-in uses;
//! `init` runs the local checks before sign-in and stops only on the trust and
//! proxy problems that would break the CLI's own sign-in, since PATH and
//! Claude MCP registration matter only to Claude Code.

use std::ffi::OsStr;
use std::io::Write;
use std::path::Path;
use std::time::Duration;

use anyhow::Context as _;
use hyper_util::client::proxy::matcher::Matcher;
use serde::Serialize;

use crate::agent::{ClaudeEntry, ManagedSettings, Registration};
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
pub(crate) enum Purpose {
    /// `doctor --env`: every problem blocks Claude Code's stdio checks.
    /// `probe` is false under `--offline`.
    Claude { probe: bool },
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

    fn blocks(&self, purpose: Purpose) -> bool {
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum EffectiveScope {
    Project,
    User,
    Managed,
}

struct LaunchTarget<'a> {
    binary: Option<&'a Path>,
    origin: Option<&'a Origin>,
    ca_cert: Option<&'a Path>,
    install: Option<&'a str>,
    /// The entry `install --print` shows, which the managed advice names.
    printed: Option<&'a ClaudeEntry>,
}

fn launch_mismatch(entry: &ClaudeEntry, target: &LaunchTarget<'_>) -> Option<String> {
    let origin = target.origin?;
    let (recorded_origin, recorded_ca) = entry.installer_launch(target.binary)?;
    let wrong_service = recorded_origin != *origin;
    let ca_issue = target.ca_cert.and_then(|expected| match recorded_ca {
        None => Some("omits the required --ca-cert argument"),
        Some(recorded) if Path::new(recorded) != expected => {
            Some("selects a different --ca-cert argument")
        }
        Some(_) => None,
    });
    match (wrong_service, ca_issue) {
        (true, Some(ca_issue)) => Some(format!(
            "which targets a different Proofline deployment than {origin} and {ca_issue}"
        )),
        (true, None) => Some(format!(
            "which targets a different Proofline deployment than {origin}"
        )),
        (false, Some(ca_issue)) => Some(format!("which {ca_issue}")),
        (false, None) => None,
    }
}

fn claude_checks(
    project: &Path,
    user: &Path,
    managed: &Path,
    settings: &ManagedSettings,
    target: &LaunchTarget<'_>,
) -> [Check; 4] {
    let project_entry = agent::claude_registration(project);
    let user_entry = agent::claude_registration(user);
    let managed_entry = agent::claude_registration(managed);
    // A managed file is exclusive. A project entry overrides the whole user
    // entry. Never look through an unreadable or malformed higher scope.
    let (effective, entry) = match &managed_entry {
        Ok(None) => match &project_entry {
            Ok(None | Some(ClaudeEntry::Missing)) => (
                matches!(user_entry, Ok(Some(ClaudeEntry::Present { .. })))
                    .then_some(EffectiveScope::User),
                user_entry.as_ref().ok().and_then(Option::as_ref),
            ),
            Ok(entry) => (Some(EffectiveScope::Project), entry.as_ref()),
            Err(_) => (None, None),
        },
        Ok(entry) => (
            matches!(entry, Some(ClaudeEntry::Present { .. })).then_some(EffectiveScope::Managed),
            entry.as_ref(),
        ),
        Err(_) => (None, None),
    };
    // A managed file decides which servers start whenever one exists, even
    // one that cannot be read, so the server is the organization's.
    let registered = if matches!(managed_entry, Ok(None)) {
        Registration::User
    } else {
        Registration::Managed
    };
    // The administrator adds the entry `install --print` shows to a managed
    // file without one, so the policy check judges that entry.
    let judged = match (&managed_entry, target.printed) {
        (Ok(Some(ClaudeEntry::Missing)), Some(printed)) => Some(printed),
        _ => entry,
    };
    [
        registration(
            "Claude Code project config",
            project,
            Some("project"),
            target,
            effective == Some(EffectiveScope::Project),
            &project_entry,
        ),
        registration(
            "Claude Code user config",
            user,
            Some("user"),
            target,
            effective == Some(EffectiveScope::User),
            &user_entry,
        ),
        registration(
            "Claude Code managed config",
            managed,
            None,
            target,
            effective == Some(EffectiveScope::Managed),
            &managed_entry,
        ),
        mcp_policy(settings, judged, registered),
    ]
    .map(Check::claude_only)
}

fn registration(
    name: &'static str,
    path: &Path,
    scope: Option<&str>,
    target: &LaunchTarget<'_>,
    effective: bool,
    entry: &anyhow::Result<Option<ClaudeEntry>>,
) -> Check {
    let location = path.display();
    let advice = |readonly: bool, stale: bool| {
        let Some(cmd) = target.install else {
            return "Correct --base-url and rerun the check before installing.".to_owned();
        };
        match scope {
            None if stale => format!(
                "Ask your administrator to replace the proofline entry in the managed configuration with the one {cmd} --print shows."
            ),
            None => format!(
                "Run {cmd} --print and ask your administrator to add the entry to the managed configuration."
            ),
            Some(_) if readonly && stale => format!(
                "Ask the file owner to replace the proofline entry with the one {cmd} --print shows."
            ),
            Some(_) if readonly => format!("Run {cmd} --print for the file owner."),
            Some(scope) if stale => format!(
                "Remove the proofline entry from {location}, then run {cmd} --scope {scope}."
            ),
            Some(scope) => format!("To install in this scope, run {cmd} --scope {scope}."),
        }
    };
    let registered_entry = match entry {
        Ok(Some(registered)) => registered,
        Ok(None) => {
            let detail = if scope.is_some() {
                format!("{location} is absent. {}", advice(false, false))
            } else {
                format!("{location} is absent")
            };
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
    let managed = scope.is_none();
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
    let (registered, command) = match registered_entry {
        ClaudeEntry::Missing => (false, None),
        ClaudeEntry::Present { command, .. } => (true, command.as_deref()),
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
        if let Some(command) = command.filter(|command| {
            let command = Path::new(command);
            command.is_absolute() && !executable(command)
        }) {
            let state = if Path::new(command).exists() {
                "is not an executable file"
            } else {
                "does not exist"
            };
            return Check::problem(
                name,
                format!("{detail}, whose command {command} {state}"),
                advice(readonly, true),
            );
        }
        if effective && let Some(reason) = launch_mismatch(registered_entry, target) {
            return Check::problem(name, format!("{detail}, {reason}"), advice(readonly, true));
        }
        Check::new(name, detail)
    } else if managed {
        Check::problem(name, detail, advice(readonly, false))
    } else {
        Check::new(name, format!("{detail}. {}", advice(readonly, false)))
    }
}

fn mcp_policy(
    settings: &ManagedSettings,
    entry: Option<&ClaudeEntry>,
    registration: Registration,
) -> Check {
    const NAME: &str = "Claude Code managed MCP policy";
    let (location, policy) = agent::claude_mcp_policy(settings, entry, registration);
    match policy {
        agent::McpPolicy::Absent => Check::new(NAME, format!("{location} is absent")),
        agent::McpPolicy::Admits => {
            Check::new(NAME, format!("{location} admits the proofline server"))
        }
        agent::McpPolicy::Blocks(list) => Check::problem(
            NAME,
            format!("{location} excludes the proofline server through {list}"),
            agent::policy_fix(list),
        ),
        agent::McpPolicy::UnknownCommand => Check::problem(
            NAME,
            format!("Could not verify the Claude Code proofline command against {location}"),
            "Check the proofline stdio entry and ask your administrator to compare its executable and ordered arguments with the serverCommand rules.",
        ),
        agent::McpPolicy::Unreadable(reason) => Check::problem(
            NAME,
            format!("{location}: {reason}"),
            "Ask your administrator to make the managed settings readable JSON with allowedMcpServers and deniedMcpServers as lists of server rules.",
        ),
        // Nothing on this device can clear it, so it is not a problem to fix.
        agent::McpPolicy::Unverified(reason) => {
            Check::new(NAME, agent::unverified_policy(&location, reason))
        }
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

pub(crate) async fn inspect(
    json: bool,
    explicit_ca: Option<&Path>,
    origin: Option<&Origin>,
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
    ];
    let expected_ca = explicit_ca
        .filter(|path| !path.as_os_str().is_empty())
        .map(|path| std::path::absolute(path).unwrap_or_else(|_| path.to_owned()));
    let install = origin.map(|origin| {
        let program = crate::init::program(Some(&binary), std::env::var_os("PATH").as_deref());
        let bundle = crate::setup::explicit_ca_cert(
            explicit_ca,
            std::env::var_os("PROOFLINE_CA_CERT").as_deref(),
        );
        let prefix = crate::setup::program_prefix(&program, Some(origin), None, bundle.as_deref());
        format!("{prefix}agent install claude-code")
    });
    let printed =
        origin.and_then(|origin| agent::printed_claude_entry(origin, expected_ca.as_deref()));
    let target = LaunchTarget {
        binary: Some(&binary),
        origin,
        ca_cert: expected_ca.as_deref(),
        install: install.as_deref(),
        printed: printed.as_ref(),
    };
    checks.extend(claude_checks(
        &project,
        &user,
        agent::managed_mcp_path(),
        &ManagedSettings::on_this_device(),
        &target,
    ));
    let read = |name: &str| std::env::var(name).ok();
    checks.push(proxy(["HTTPS_PROXY", "https_proxy"], &read));
    // NO_PROXY waits for the issuer the origin may publish; init's preflight
    // reads neither.
    let no_proxy_at = if let Purpose::Claude { .. } = purpose {
        checks.push(proxy(["HTTP_PROXY", "http_proxy"], &read));
        checks.push(proxy(["ALL_PROXY", "all_proxy"], &read));
        checks.len()
    } else {
        checks.push(no_proxy(&read, [None, None]));
        usize::MAX
    };
    let mut ca_settings = Vec::new();
    let mut ca_problem = false;
    for (name, value) in tls::CA_BUNDLE_VARIABLES
        .into_iter()
        .map(|name| (name, std::env::var_os(name)))
        .chain(explicit_ca.map(|path| ("--ca-cert", Some(path.as_os_str().to_owned()))))
    {
        let check = ca_bundle(name, value.as_deref());
        ca_problem |= check.fix.is_some();
        if value.is_some_and(|value| !value.is_empty()) {
            ca_settings.push(name);
        }
        checks.push(check);
    }
    if let Purpose::Claude { probe } = purpose {
        let clerk = clerk_choice(&read);
        let skipped = if !probe {
            Some("not probed (--offline)")
        } else if ca_problem {
            Some("not probed until the CA settings above are fixed")
        } else {
            None
        };
        let (probed, issuer) = match (skipped, origin) {
            (None, Some(origin)) => {
                // Every configured file parsed above, so this adds the same
                // roots sign-in trusts.
                tls::trust(explicit_ca)?;
                let client = probe_client()?;
                reachability(&client, origin, &clerk, &ca_settings).await
            }
            (reason, _) => {
                let reason = reason.unwrap_or("not probed: --base-url is not a valid origin");
                let issuer_check = match &clerk {
                    ClerkChoice::Invalid(problem) => clerk_problem(problem),
                    _ => Check::new(ISSUER_CHECK, reason),
                };
                let issuer = match clerk {
                    ClerkChoice::Explicit(issuer) => Some(issuer),
                    _ => None,
                };
                ([Check::new(ORIGIN_CHECK, reason), issuer_check], issuer)
            }
        };
        checks.insert(no_proxy_at, no_proxy(&read, [origin, issuer.as_ref()]));
        checks.extend(probed);
    }
    report(&checks, json, purpose, &mut out)
}

const ORIGIN_CHECK: &str = "Proofline origin";
const ISSUER_CHECK: &str = "Clerk issuer";
/// Bounds each probe, connection and TLS handshake included.
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// The client sign-in builds, with its roots and environment proxy settings,
/// but a short timeout.
fn probe_client() -> anyhow::Result<reqwest::Client> {
    crate::api::client_builder()
        .user_agent(crate::api::USER_AGENT)
        .timeout(PROBE_TIMEOUT)
        .connect_timeout(PROBE_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .build()
        .context("could not build the HTTPS client")
}

enum Reach {
    Answered(reqwest::Response),
    Untrusted(String),
    Unreachable(String),
}

async fn reach(client: &reqwest::Client, url: reqwest::Url) -> Reach {
    match client.get(url).send().await {
        Ok(response) => Reach::Answered(response),
        Err(error) => classify(&error),
    }
}

/// Separates a certificate the client's roots reject from every other
/// failure. Messages come from the innermost error, never the proxy URL.
fn classify(error: &reqwest::Error) -> Reach {
    if error.is_timeout() {
        return Reach::Unreachable(format!("no answer within {} s", PROBE_TIMEOUT.as_secs()));
    }
    let mut innermost: &dyn std::error::Error = error;
    let mut next: Option<&dyn std::error::Error> = Some(error);
    while let Some(current) = next {
        match current.downcast_ref::<rustls::Error>() {
            Some(tls @ rustls::Error::InvalidCertificate(_)) => {
                return Reach::Untrusted(tls.to_string());
            }
            Some(tls) => return Reach::Unreachable(tls.to_string()),
            None => {}
        }
        innermost = current;
        // An I/O error's `source` skips the error it wraps.
        next = current
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref)
            .map_or_else(|| current.source(), |inner| Some(inner));
    }
    Reach::Unreachable(innermost.to_string())
}

fn reach_check(name: &'static str, origin: &Origin, reach: &Reach, ca_settings: &[&str]) -> Check {
    match reach {
        Reach::Answered(response) => {
            // A localhost origin may use plain HTTP.
            let tls = if origin.join([]).scheme() == "https" {
                " over verified TLS"
            } else {
                ""
            };
            Check::new(
                name,
                format!(
                    "{origin} is reachable{tls} (HTTP {})",
                    response.status().as_u16()
                ),
            )
        }
        Reach::Untrusted(reason) => {
            let fix = if ca_settings.is_empty() {
                "A TLS-inspecting proxy may be re-signing the connection. Export SSL_CERT_FILE with the path of a PEM file holding your corporate root CA, or pass --ca-cert FILE, then rerun proofline doctor --env.".to_owned()
            } else {
                format!(
                    "Add the corporate root CA that signs this connection to the PEM file named by {}, then rerun proofline doctor --env.",
                    ca_settings.join(" or ")
                )
            };
            Check::problem(
                name,
                format!("TLS verification failed for {origin}: {reason}"),
                fix,
            )
        }
        Reach::Unreachable(reason) => Check::problem(
            name,
            format!("{origin} is unreachable: {reason}"),
            "Check that HTTPS_PROXY names a proxy this machine can reach, or that the network allows a direct connection, then rerun proofline doctor --env.",
        ),
    }
}

/// The Clerk issuer a sign-in selects, as far as its variables decide it.
enum ClerkChoice {
    /// `PROOFLINE_CLERK_ISSUER` with its client ID.
    Explicit(Origin),
    /// The issuer the origin publishes; `required` under
    /// `PROOFLINE_CLERK_DISCOVERY=1`, where sign-in refuses a deployment
    /// without one.
    Published { required: bool },
    /// Sign-in refuses the variables, for the reason given, which names
    /// variables and never their values.
    Invalid(String),
}

fn clerk_choice(read: &impl Fn(&str) -> Option<String>) -> ClerkChoice {
    use crate::clerk_sign_in::Config;
    match Config::from_variables(read) {
        Ok(Config::Explicit(settings)) => ClerkChoice::Explicit(settings.issuer().clone()),
        Ok(Config::Deployment) => ClerkChoice::Published { required: true },
        Ok(Config::Default) => ClerkChoice::Published { required: false },
        Err(error) => ClerkChoice::Invalid(error.to_string()),
    }
}

fn clerk_problem(reason: &str) -> Check {
    use crate::clerk_sign_in::{CLIENT_ID_VARIABLE, ISSUER_VARIABLE};
    Check::problem(
        ISSUER_CHECK,
        format!("not probed: {reason}"),
        format!(
            "Set {ISSUER_VARIABLE} to your Clerk instance's HTTPS origin and {CLIENT_ID_VARIABLE} to its client ID, or unset both, then rerun proofline doctor --env."
        ),
    )
}

/// Probes the origin through `/auth/clerk/cli-config`, whose answer names
/// the issuer a sign-in or renewal uses when `PROOFLINE_CLERK_ISSUER` does
/// not, then probes the issuer sign-in selects, which it also returns.
async fn reachability(
    client: &reqwest::Client,
    origin: &Origin,
    clerk: &ClerkChoice,
    ca_settings: &[&str],
) -> ([Check; 2], Option<Origin>) {
    let reached = reach(client, origin.join(["auth", "clerk", "cli-config"])).await;
    let origin_check = reach_check(ORIGIN_CHECK, origin, &reached, ca_settings);
    let issuer = match clerk {
        // Sign-in stops here; no other issuer stands in.
        ClerkChoice::Invalid(reason) => Err(clerk_problem(reason)),
        ClerkChoice::Explicit(issuer) => Ok(issuer.clone()),
        ClerkChoice::Published { required } => published(reached, *required).await,
    };
    match issuer {
        Ok(issuer) => {
            let reached = reach(client, issuer.join([])).await;
            let issuer_check = reach_check(ISSUER_CHECK, &issuer, &reached, ca_settings);
            ([origin_check, issuer_check], Some(issuer))
        }
        Err(issuer_check) => ([origin_check, issuer_check], None),
    }
}

/// The issuer the origin's answer publishes, read as sign-in reads it.
/// Only HTTP 404 is allowed without `PROOFLINE_CLERK_DISCOVERY=1`; any other
/// non-success status or an unreadable or invalid settings payload fails
/// sign-in and therefore fails this check.
async fn published(reached: Reach, required: bool) -> Result<Origin, Check> {
    use crate::clerk_sign_in::DISCOVERY_VARIABLE;
    let Reach::Answered(response) = reached else {
        // The origin check above already fails.
        return Err(Check::new(
            ISSUER_CHECK,
            "not probed until the Proofline origin is reachable",
        ));
    };
    let status = response.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        let reason = "the Proofline origin publishes no Clerk sign-in";
        return Err(if required {
            Check::problem(
                ISSUER_CHECK,
                format!("not probed: {reason}, which {DISCOVERY_VARIABLE}=1 requires"),
                format!(
                    "Check that --base-url names the deployment you sign in to, or unset {DISCOVERY_VARIABLE} to use its own sign-in, then rerun proofline doctor --env."
                ),
            )
        } else {
            Check::new(ISSUER_CHECK, format!("not probed: {reason}"))
        });
    }
    if !status.is_success() {
        return Err(Check::problem(
            ISSUER_CHECK,
            format!(
                "not probed: the Proofline origin returned HTTP {} for /auth/clerk/cli-config",
                status.as_u16()
            ),
            "Check that --base-url names a working Proofline deployment and that no proxy blocks or redirects /auth/clerk/cli-config, then rerun proofline doctor --env.",
        ));
    }
    let Ok(body) = response.bytes().await else {
        return Err(Check::problem(
            ISSUER_CHECK,
            "not probed: could not read Clerk settings from the Proofline origin",
            "Check that --base-url names a working Proofline deployment and that no proxy interrupts /auth/clerk/cli-config, then rerun proofline doctor --env.",
        ));
    };
    crate::clerk_sign_in::published_issuer(&body).map_err(|_| {
        Check::problem(
            ISSUER_CHECK,
            "not probed: the Proofline origin published no valid Clerk settings",
            "Check that --base-url names a working Proofline deployment publishing valid Clerk settings at /auth/clerk/cli-config and that no proxy rewrites the response, then rerun proofline doctor --env.",
        )
    })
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

    const INSTALL: &str = "/opt/proofline --base-url https://private.example --ca-cert 'team root.pem' agent install claude-code";
    const CLAUDE: Purpose = Purpose::Claude { probe: false };

    /// These tests describe a device whose only managed settings are files.
    fn mcp_policy(settings: &Path, entry: Option<&ClaudeEntry>) -> Check {
        super::mcp_policy(
            &ManagedSettings::in_files(settings),
            entry,
            Registration::User,
        )
    }

    fn claude_checks(
        project: &Path,
        user: &Path,
        managed: &Path,
        settings: &Path,
        target: &LaunchTarget<'_>,
    ) -> [Check; 4] {
        let settings = ManagedSettings::in_files(settings);
        super::claude_checks(project, user, managed, &settings, target)
    }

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

    fn install_target(install: Option<&str>) -> LaunchTarget<'_> {
        LaunchTarget {
            binary: None,
            origin: None,
            ca_cert: None,
            install,
            printed: None,
        }
    }

    fn managed_without_entry(directory: &Path) -> Check {
        let managed = directory.join("managed-mcp.json");
        std::fs::write(&managed, br#"{"mcpServers":{"other":{"command":"other"}}}"#).unwrap();
        registration(
            "Claude Code managed config",
            &managed,
            None,
            &install_target(Some(INSTALL)),
            false,
            &agent::claude_registration(&managed),
        )
        .claude_only()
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
        assert!(claude.contains(&format!("{INSTALL} --print")));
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
        assert!(mcp_policy(&settings, None).detail.ends_with("is absent"));
        assert!(mcp_policy(&settings, None).fix.is_none());

        std::fs::write(
            &settings,
            br#"{"allowedMcpServers":[{"serverName":"github"}]}"#,
        )
        .unwrap();
        let checks = [mcp_policy(&settings, None).claude_only()];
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
        assert!(mcp_policy(&settings, None).fix.is_some());
        // A helper program computes the settings, so the lists here decide
        // nothing, and nothing on this device can clear that.
        std::fs::write(
            &settings,
            br#"{"policyHelper":{"path":"/opt/policy"},"allowedMcpServers":[{"serverName":"github"}]}"#,
        )
        .unwrap();
        let unverified = mcp_policy(&settings, None);
        assert!(unverified.fix.is_none());
        assert!(
            unverified
                .detail
                .contains("Could not verify the proofline server against")
                && unverified.detail.contains("/status"),
            "{}",
            unverified.detail
        );
        std::fs::write(
            &settings,
            br#"{"allowedMcpServers":[{"serverName":"proofline"}]}"#,
        )
        .unwrap();
        assert!(mcp_policy(&settings, None).fix.is_none());
    }

    #[test]
    fn the_policy_check_follows_the_file_that_registers_proofline() {
        let directory = tempfile::tempdir().unwrap();
        let project = directory.path().join(".mcp.json");
        let user = directory.path().join(".claude.json");
        let managed = directory.path().join("managed-mcp.json");
        let settings = directory.path().join("managed-settings.json");
        let target = install_target(Some(INSTALL));
        let policy = || {
            let [_, _, _, policy] = claude_checks(&project, &user, &managed, &settings, &target);
            policy
        };
        std::fs::write(
            &settings,
            br#"{"allowedMcpServers":[{"serverName":"github"}],"strictPluginOnlyCustomization":["mcp"]}"#,
        )
        .unwrap();
        let server =
            serde_json::json!({"mcpServers":{"proofline":{"command":"proofline","args":["mcp"]}}})
                .to_string();
        std::fs::write(&user, &server).unwrap();
        let locked = policy();
        assert!(
            locked
                .detail
                .contains("through strictPluginOnlyCustomization"),
            "{}",
            locked.detail
        );
        assert!(
            locked
                .fix
                .is_some_and(|fix| fix.contains("plugins or the organization"))
        );
        // A managed file decides which servers start even when it cannot be
        // read or names no proofline server, so the lock does not apply.
        for content in [&b"{"[..], br#"{"mcpServers":{}}"#] {
            std::fs::write(&managed, content).unwrap();
            let check = policy();
            assert!(
                !check.detail.contains("strictPluginOnlyCustomization"),
                "{}",
                check.detail
            );
        }
        // The managed advice names the entry `install --print` shows. The
        // check judges that entry, which skips the allowlist, and compares its
        // command with the denylist.
        let origin = Origin::parse("https://proofline.sh").unwrap();
        let printed = agent::printed_claude_entry(&origin, None).unwrap();
        let ClaudeEntry::Present {
            command: Some(command),
            args: Some(args),
        } = &printed
        else {
            panic!("the printed entry is not a stdio launch: {printed:?}");
        };
        let advised = LaunchTarget {
            printed: Some(&printed),
            ..install_target(Some(INSTALL))
        };
        let judged = || {
            let [_, _, _, policy] = claude_checks(&project, &user, &managed, &settings, &advised);
            policy
        };
        let admitted = judged();
        assert!(
            admitted.detail.ends_with("admits the proofline server"),
            "{}",
            admitted.detail
        );
        let launch: Vec<&String> = std::iter::once(command).chain(args).collect();
        std::fs::write(
            &settings,
            serde_json::json!({"deniedMcpServers": [{"serverCommand": launch}]}).to_string(),
        )
        .unwrap();
        let denied = judged();
        assert!(
            denied.detail.contains("through deniedMcpServers"),
            "{}",
            denied.detail
        );
        // An unreadable managed file may hold another entry, so the check does
        // not judge the printed one in its place and cannot tell whether the
        // allowlist applies. A name in the denylist still decides.
        std::fs::write(&managed, b"{").unwrap();
        std::fs::write(
            &settings,
            br#"{"allowedMcpServers":[{"serverName":"github"}]}"#,
        )
        .unwrap();
        let unread = judged();
        assert!(
            unread
                .detail
                .starts_with("Could not verify the proofline server against"),
            "{}",
            unread.detail
        );
        assert!(unread.fix.is_none());
        std::fs::write(
            &settings,
            br#"{"deniedMcpServers":[{"serverName":"proofline"}]}"#,
        )
        .unwrap();
        let denied = judged();
        assert!(
            denied.detail.contains("through deniedMcpServers"),
            "{}",
            denied.detail
        );
        std::fs::write(
            &settings,
            br#"{"allowedMcpServers":[{"serverName":"github"}],"strictPluginOnlyCustomization":["mcp"]}"#,
        )
        .unwrap();
        // The organization's own server meets neither the lock nor the allowlist.
        std::fs::write(&managed, &server).unwrap();
        let admitted = policy();
        assert!(
            admitted.detail.ends_with("admits the proofline server"),
            "{}",
            admitted.detail
        );
        assert!(admitted.fix.is_none());
    }

    #[test]
    fn command_policy_uses_project_before_user_and_warns_only_for_claude() {
        let directory = tempfile::tempdir().unwrap();
        let project = directory.path().join(".mcp.json");
        let user = directory.path().join(".claude.json");
        let managed = directory.path().join("managed-mcp.json");
        let settings = directory.path().join("managed-settings.json");
        let target = install_target(Some(INSTALL));
        let checks = || claude_checks(&project, &user, &managed, &settings, &target);
        let write_server = |path: &Path, server: serde_json::Value| {
            let config = serde_json::json!({"mcpServers":{"proofline":server}});
            std::fs::write(path, config.to_string()).unwrap();
        };
        std::fs::write(
            &settings,
            br#"{"allowedMcpServers":[{"serverCommand":["proofline","private-user","mcp"]}]}"#,
        )
        .unwrap();
        write_server(
            &user,
            serde_json::json!({"command":"proofline","args":["private-user","mcp"]}),
        );
        assert!(checks()[3].detail.contains("admits"));
        write_server(
            &project,
            serde_json::json!({"command":"proofline","args":["private-project","mcp"]}),
        );
        let reports = checks();
        for (json, purpose, expected) in [
            (false, CLAUDE, Verdict::Blocked),
            (true, CLAUDE, Verdict::Blocked),
            (false, Purpose::SignIn, Verdict::Done),
        ] {
            let mut out = Vec::new();
            assert_eq!(report(&reports, json, purpose, &mut out).unwrap(), expected);
            let output = String::from_utf8(out).unwrap();
            assert!(!output.contains("private-"));
            assert!(output.contains("managed-settings.json"));
            assert!(output.contains("allowedMcpServers"));
            assert!(output.contains("Ask your administrator"));
            assert!(output.contains("ordered arguments"));
            if json {
                let body: serde_json::Value = serde_json::from_str(&output).unwrap();
                assert!(
                    body["checks"][3]["fix"]
                        .as_str()
                        .unwrap()
                        .contains("serverCommand")
                );
            }
            if matches!(purpose, Purpose::SignIn) {
                assert!(output.contains("CLI setup continues"));
            }
        }
        std::fs::write(&project, b"{").unwrap();
        assert!(checks()[3].detail.contains("Could not verify"));
        std::fs::write(&project, b"{}").unwrap();
        assert!(checks()[3].detail.contains("admits"));
        std::fs::write(&managed, b"{}").unwrap();
        assert!(checks()[3].detail.contains("Could not verify"));
    }

    #[test]
    fn unknown_command_never_passes_a_command_rule_or_overrides_a_name_deny() {
        let directory = tempfile::tempdir().unwrap();
        let settings = directory.path().join("managed-settings.json");
        let user = directory.path().join(".claude.json");
        std::fs::write(
            &settings,
            br#"{"deniedMcpServers":[{"serverCommand":["proofline"]}]}"#,
        )
        .unwrap();
        assert!(
            mcp_policy(&settings, None)
                .detail
                .contains("Could not verify")
        );
        for server in [
            serde_json::json!({"type":"http","url":"https://example.test"}),
            serde_json::json!({"command":"proofline","args":[1]}),
            serde_json::json!({"command":"proofline","args":"mcp"}),
            serde_json::json!({"command":"proofline","args":["${PRIVATE}"]}),
        ] {
            user_entry(directory.path(), &server);
            let entry = agent::claude_registration(&user).unwrap();
            let check = mcp_policy(&settings, entry.as_ref());
            assert!(check.detail.contains("Could not verify"));
            assert!(check.fix.unwrap().contains("administrator"));
        }
        user_entry(
            directory.path(),
            &serde_json::json!({"command":"proofline"}),
        );
        let entry = agent::claude_registration(&user).unwrap();
        assert!(
            mcp_policy(&settings, entry.as_ref())
                .detail
                .contains("through deniedMcpServers")
        );
        std::fs::write(
            &settings,
            br#"{"allowedMcpServers":[{"serverCommand":["${BIN}"]}]}"#,
        )
        .unwrap();
        assert!(
            mcp_policy(&settings, entry.as_ref())
                .detail
                .contains("Could not verify")
        );
        std::fs::write(
            &settings,
            br#"{"deniedMcpServers":[{"serverCommand":["proofline"]},{"serverName":"proofline"}]}"#,
        )
        .unwrap();
        assert!(
            mcp_policy(&settings, None)
                .detail
                .contains("through deniedMcpServers")
        );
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

    /// Ephemeral CA and 127.0.0.1 leaf certificate generated per test run so
    /// no private key material is stored in the repository or public archive.
    struct ProbeTls {
        ca_pem: String,
        chain: Vec<rustls::pki_types::CertificateDer<'static>>,
        key: rustls::pki_types::PrivateKeyDer<'static>,
    }

    fn probe_tls() -> ProbeTls {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params = rcgen::CertificateParams::default();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::new(ca_params, &ca_key);

        let server_key = rcgen::KeyPair::generate().unwrap();
        let mut server_params =
            rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
        server_params.is_ca = rcgen::IsCa::ExplicitNoCa;
        server_params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        server_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let server_cert = server_params.signed_by(&server_key, &issuer).unwrap();

        ProbeTls {
            ca_pem: ca_cert.pem(),
            chain: vec![server_cert.der().clone(), ca_cert.der().clone()],
            key: rustls::pki_types::PrivateKeyDer::Pkcs8(server_key.serialize_der().into()),
        }
    }

    /// Serves HTTPS on 127.0.0.1 with an ephemeral certificate from a fresh
    /// test CA and writes `response` verbatim on every connection before
    /// closing it. Returns the loopback origin and the test CA PEM.
    fn raw_tls_server(response: String) -> (Origin, String) {
        use std::io::Read as _;

        let material = probe_tls();
        let config = std::sync::Arc::new(
            #[expect(deprecated, reason = "the CLI's client uses the same ring provider")]
            rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(material.chain, material.key)
            .unwrap(),
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for tcp in listener.incoming().flatten() {
                let connection = rustls::ServerConnection::new(config.clone()).unwrap();
                let mut stream = rustls::StreamOwned::new(connection, tcp);
                let mut request = Vec::new();
                let mut buffer = [0; 1024];
                while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                    match stream.read(&mut buffer) {
                        Ok(0) | Err(_) => break,
                        Ok(read) => request.extend_from_slice(&buffer[..read]),
                    }
                }
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });
        (
            Origin::parse(&format!("https://127.0.0.1:{port}")).unwrap(),
            material.ca_pem,
        )
    }

    /// Serves HTTPS on 127.0.0.1 with an ephemeral certificate from a fresh
    /// test CA and answers every request with `status` and `body`. Returns the
    /// loopback origin and the test CA PEM.
    fn tls_server(status: &'static str, body: String) -> (Origin, String) {
        raw_tls_server(format!(
            "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        ))
    }

    /// An origin on a local port nothing listens on.
    fn closed_port() -> Origin {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        Origin::parse(&format!("https://127.0.0.1:{port}")).unwrap()
    }

    fn client(trust_ca_pem: Option<&str>) -> reqwest::Client {
        let builder = crate::api::client_builder()
            .no_proxy()
            .timeout(PROBE_TIMEOUT);
        let builder = if let Some(ca_pem) = trust_ca_pem {
            let directory = tempfile::tempdir().unwrap();
            let ca_path = directory.path().join("probe-ca.pem");
            std::fs::write(&ca_path, ca_pem).unwrap();
            builder.tls_certs_merge(tls::read(&ca_path).unwrap())
        } else {
            builder
        };
        builder.build().unwrap()
    }

    #[tokio::test]
    async fn the_probe_reaches_a_trusted_origin_and_the_issuer_it_publishes() {
        let issuer = closed_port();
        let (origin, ca_pem) = tls_server(
            "200 OK",
            serde_json::json!({"issuer": issuer.to_string(), "client_id": "test", "default": true})
                .to_string(),
        );
        let ([reached, unreachable], probed) = reachability(
            &client(Some(&ca_pem)),
            &origin,
            &ClerkChoice::Published { required: false },
            &[],
        )
        .await;
        assert_eq!(probed, Some(issuer.clone()));
        assert!(reached.fix.is_none(), "{}", reached.detail);
        assert!(
            reached
                .detail
                .ends_with("is reachable over verified TLS (HTTP 200)"),
            "{}",
            reached.detail
        );
        assert_eq!(unreachable.name, ISSUER_CHECK);
        assert!(
            unreachable
                .detail
                .starts_with(&format!("{issuer} is unreachable: ")),
            "{}",
            unreachable.detail
        );
        assert!(unreachable.blocks(CLAUDE));
    }

    #[tokio::test]
    async fn an_untrusted_certificate_names_the_ca_setting_to_add() {
        let (origin, ca_pem) = tls_server("404 Not Found", String::new());
        let ([untrusted, issuer], _) = reachability(
            &client(None),
            &origin,
            &ClerkChoice::Published { required: false },
            &[],
        )
        .await;
        assert!(
            untrusted
                .detail
                .starts_with(&format!("TLS verification failed for {origin}: ")),
            "{}",
            untrusted.detail
        );
        assert!(untrusted.fix.as_deref().unwrap().contains("SSL_CERT_FILE"));
        assert!(untrusted.blocks(CLAUDE));
        assert_eq!(
            issuer.detail,
            "not probed until the Proofline origin is reachable"
        );

        // An explicit issuer is probed even when the origin is not trusted,
        // and the fix names the CA settings already in use.
        let ([_, untrusted], _) = reachability(
            &client(None),
            &origin,
            &ClerkChoice::Explicit(origin.clone()),
            &["--ca-cert"],
        )
        .await;
        assert!(
            untrusted.detail.starts_with("TLS verification failed"),
            "{}",
            untrusted.detail
        );
        assert!(
            untrusted
                .fix
                .as_deref()
                .unwrap()
                .contains("the PEM file named by --ca-cert"),
            "{:?}",
            untrusted.fix
        );

        // A deployment without Clerk publishes nothing to probe, which
        // fails only a run that requires the deployment's Clerk settings.
        let ([reached, issuer], probed) = reachability(
            &client(Some(&ca_pem)),
            &origin,
            &ClerkChoice::Published { required: false },
            &[],
        )
        .await;
        assert!(reached.fix.is_none(), "{}", reached.detail);
        assert_eq!(
            issuer.detail,
            "not probed: the Proofline origin publishes no Clerk sign-in"
        );
        assert!(issuer.fix.is_none() && probed.is_none());
        let ([_, required], _) = reachability(
            &client(Some(&ca_pem)),
            &origin,
            &ClerkChoice::Published { required: true },
            &[],
        )
        .await;
        assert_eq!(
            required.detail,
            "not probed: the Proofline origin publishes no Clerk sign-in, which PROOFLINE_CLERK_DISCOVERY=1 requires"
        );
        assert!(required.blocks(CLAUDE));
        assert!(
            required
                .fix
                .as_deref()
                .unwrap()
                .contains("unset PROOFLINE_CLERK_DISCOVERY")
        );
    }

    /// Doctor selects the issuer as sign-in does: a refused pair fails the
    /// check without naming its values and selects no published issuer,
    /// while a published answer sign-in would refuse is reported as such.
    #[tokio::test]
    async fn the_issuer_follows_sign_in_s_selection_without_echoing_values() {
        let variables = |pairs: &'static [(&'static str, &'static str)]| {
            move |name: &str| {
                pairs
                    .iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| (*value).to_owned())
            }
        };
        let ClerkChoice::Explicit(issuer) = clerk_choice(&variables(&[
            ("PROOFLINE_CLERK_ISSUER", " https://id.clerk.example "),
            ("PROOFLINE_CLERK_CLIENT_ID", "cli"),
            ("PROOFLINE_CLERK_DISCOVERY", "1"),
        ])) else {
            panic!("expected the explicit issuer")
        };
        assert_eq!(issuer.to_string(), "https://id.clerk.example");
        assert!(matches!(
            clerk_choice(&variables(&[("PROOFLINE_CLERK_DISCOVERY", "1")])),
            ClerkChoice::Published { required: true }
        ));
        assert!(matches!(
            clerk_choice(&variables(&[("PROOFLINE_CLERK_DISCOVERY", "0")])),
            ClerkChoice::Published { required: false }
        ));
        for (pairs, starts) in [
            (
                &[("PROOFLINE_CLERK_ISSUER", "https://half-canary.example")][..],
                "not probed: PROOFLINE_CLERK_ISSUER is set but PROOFLINE_CLERK_CLIENT_ID is not",
            ),
            (
                &[("PROOFLINE_CLERK_CLIENT_ID", "client-canary")][..],
                "not probed: PROOFLINE_CLERK_CLIENT_ID is set but PROOFLINE_CLERK_ISSUER is not",
            ),
            (
                &[
                    (
                        "PROOFLINE_CLERK_ISSUER",
                        "http://issuer-canary.example/path",
                    ),
                    ("PROOFLINE_CLERK_CLIENT_ID", "client-canary"),
                ][..],
                "not probed: PROOFLINE_CLERK_ISSUER does not name a Clerk issuer",
            ),
        ] {
            let ClerkChoice::Invalid(reason) = clerk_choice(&variables(pairs)) else {
                panic!("expected a refusal for {pairs:?}")
            };
            // The origin is still probed; no published issuer replaces the
            // refused one.
            let (origin, ca_pem) = tls_server(
                "200 OK",
                serde_json::json!({"issuer": closed_port().to_string(), "client_id": "test"})
                    .to_string(),
            );
            let ([reached, check], probed) = reachability(
                &client(Some(&ca_pem)),
                &origin,
                &ClerkChoice::Invalid(reason),
                &[],
            )
            .await;
            assert!(reached.fix.is_none(), "{}", reached.detail);
            assert!(check.detail.starts_with(starts), "{}", check.detail);
            assert!(check.blocks(CLAUDE) && probed.is_none());
            let shown = format!("{} {:?}", check.detail, check.fix);
            assert!(!shown.contains("canary"), "{shown}");
        }

        // An empty client ID is refused by sign-in, so no issuer is probed and
        // the check blocks.
        let (origin, ca_pem) = tls_server(
            "200 OK",
            serde_json::json!({"issuer": "https://issuer-canary.example", "client_id": " "})
                .to_string(),
        );
        let ([_, check], probed) = reachability(
            &client(Some(&ca_pem)),
            &origin,
            &ClerkChoice::Published { required: false },
            &[],
        )
        .await;
        assert_eq!(
            check.detail,
            "not probed: the Proofline origin published no valid Clerk settings"
        );
        assert!(check.blocks(CLAUDE) && probed.is_none());
        let shown = format!("{} {:?}", check.detail, check.fix);
        assert!(!shown.contains("canary"), "{shown}");
    }

    /// Discovery matches `clerk_sign_in.rs`: only HTTP 404 is allowed without
    /// `PROOFLINE_CLERK_DISCOVERY=1`. Any server error, non-404 refusal,
    /// unreadable body or invalid payload fails the check without echoing the
    /// response or probing an issuer.
    #[tokio::test]
    async fn unusable_published_settings_fail_discovery_whether_required_or_optional() {
        let cases = [
            (
                "503 Service Unavailable",
                r#"{"error":"upstream-secret-canary"}"#.to_owned(),
                "not probed: the Proofline origin returned HTTP 503 for /auth/clerk/cli-config",
            ),
            (
                "403 Forbidden",
                "proxy-block-canary".to_owned(),
                "not probed: the Proofline origin returned HTTP 403 for /auth/clerk/cli-config",
            ),
            (
                "200 OK",
                "{malformed-secret-canary".to_owned(),
                "not probed: the Proofline origin published no valid Clerk settings",
            ),
            (
                "200 OK",
                serde_json::json!({
                    "issuer": "http://issuer-canary.invalid/oauth",
                    "client_id": "client-canary"
                })
                .to_string(),
                "not probed: the Proofline origin published no valid Clerk settings",
            ),
            (
                "200 OK",
                serde_json::json!({
                    "issuer": "https://issuer-canary.invalid",
                    "client_id": "   "
                })
                .to_string(),
                "not probed: the Proofline origin published no valid Clerk settings",
            ),
        ];

        for (status, body, expected_detail) in cases {
            let (origin, ca_pem) = tls_server(status, body);
            for required in [false, true] {
                let ([origin_check, issuer_check], probed) = reachability(
                    &client(Some(&ca_pem)),
                    &origin,
                    &ClerkChoice::Published { required },
                    &[],
                )
                .await;
                assert!(origin_check.fix.is_none(), "{}", origin_check.detail);
                assert_eq!(issuer_check.name, ISSUER_CHECK);
                assert_eq!(issuer_check.detail, expected_detail);
                assert!(issuer_check.blocks(CLAUDE), "{status} required={required}");
                assert!(probed.is_none());
                let fix = issuer_check.fix.as_deref().unwrap();
                assert!(!fix.contains("PROOFLINE_CLERK_DISCOVERY"), "{fix}");
                for json in [false, true] {
                    let mut out = Vec::new();
                    assert_eq!(
                        report(std::slice::from_ref(&issuer_check), json, CLAUDE, &mut out)
                            .unwrap(),
                        Verdict::Blocked
                    );
                    let rendered = String::from_utf8(out).unwrap();
                    assert!(!rendered.contains("canary"), "{rendered}");
                    assert!(rendered.contains(expected_detail), "{rendered}");
                }
            }
        }

        // An unreadable 200 body fails discovery without disclosing what arrived.
        let (truncated, ca_pem) = raw_tls_server(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 128\r\nconnection: close\r\n\r\n{\"issuer\":\"truncated-canary"
                .to_owned(),
        );
        for required in [false, true] {
            let ([origin_check, issuer_check], probed) = reachability(
                &client(Some(&ca_pem)),
                &truncated,
                &ClerkChoice::Published { required },
                &[],
            )
            .await;
            assert!(origin_check.fix.is_none(), "{}", origin_check.detail);
            assert_eq!(
                issuer_check.detail,
                "not probed: could not read Clerk settings from the Proofline origin"
            );
            assert!(issuer_check.blocks(CLAUDE) && probed.is_none());
            for json in [false, true] {
                let mut out = Vec::new();
                assert_eq!(
                    report(std::slice::from_ref(&issuer_check), json, CLAUDE, &mut out).unwrap(),
                    Verdict::Blocked
                );
                let rendered = String::from_utf8(out).unwrap();
                assert!(!rendered.contains("canary"), "{rendered}");
            }
        }
    }

    #[tokio::test]
    async fn offline_skips_both_probes() {
        let origin = closed_port();
        let mut out = Vec::new();
        let verdict = inspect(
            true,
            None,
            Some(&origin),
            Purpose::Claude { probe: false },
            &mut out,
        )
        .await
        .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&out).unwrap();
        for name in [ORIGIN_CHECK, ISSUER_CHECK] {
            let check = body["checks"]
                .as_array()
                .unwrap()
                .iter()
                .find(|check| check["name"] == name)
                .unwrap();
            assert_eq!(check["detail"], "not probed (--offline)");
        }
        let _ = verdict;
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
            Some("user"),
            &install_target(Some("proofline agent install claude-code")),
            true,
            &agent::claude_registration(&user),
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
        let check = registration(
            "Claude Code managed config",
            &managed,
            None,
            &install_target(Some(INSTALL)),
            true,
            &agent::claude_registration(&managed),
        );
        assert!(
            check.detail.contains("/gone/proofline does not exist"),
            "{}",
            check.detail
        );
        let fix = check.fix.unwrap();
        assert!(fix.starts_with("Ask your administrator"));
        assert!(fix.contains(&format!("{INSTALL} --print")));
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

    fn write_claude_server(path: &Path, server: &serde_json::Value) {
        std::fs::write(
            path,
            serde_json::json!({"mcpServers": {"proofline": server}}).to_string(),
        )
        .unwrap();
    }

    #[test]
    fn claude_launch_mismatch_diagnoses_service_and_ca_without_printing_raw_arguments() {
        let directory = tempfile::tempdir().unwrap();
        let project = directory.path().join(".mcp.json");
        let user = directory.path().join(".claude.json");
        let managed = directory.path().join("managed-mcp.json");
        let settings = directory.path().join("managed-settings.json");
        let running = std::env::current_exe().unwrap();
        let target_origin = Origin::parse("https://private.example").unwrap();
        let expected_ca = directory.path().join("corp root.pem");
        let normalized_ca = directory.path().join("./corp root.pem");
        let foreign_ca = directory.path().join("secret-ca-canary.pem");

        let check_user = |args: serde_json::Value, ca_cert: Option<&Path>| {
            write_claude_server(
                &user,
                &serde_json::json!({"type": "stdio", "command": running, "args": args}),
            );
            let target = LaunchTarget {
                binary: Some(&running),
                origin: Some(&target_origin),
                ca_cert,
                install: Some(INSTALL),
                printed: None,
            };
            claude_checks(&project, &user, &managed, &settings, &target)
        };

        // Normalized matching service and CA pass, and an extra CA is allowed
        // when the caller did not select one.
        for (args, ca_cert) in [
            (
                serde_json::json!(["--base-url", "HTTPS://PRIVATE.EXAMPLE:443/", "mcp"]),
                None,
            ),
            (
                serde_json::json!([
                    "--base-url",
                    "https://private.example/",
                    "--ca-cert",
                    foreign_ca,
                    "mcp"
                ]),
                None,
            ),
            (
                serde_json::json!([
                    "--base-url",
                    "https://private.example",
                    "--ca-cert",
                    normalized_ca,
                    "mcp"
                ]),
                Some(expected_ca.as_path()),
            ),
        ] {
            let checks = check_user(args, ca_cert);
            assert!(checks[1].fix.is_none(), "{}", checks[1].detail);
            assert!(
                checks[1].detail.ends_with("contains a Proofline entry"),
                "{}",
                checks[1].detail
            );
        }

        // Changed service, missing CA, different CA (including relative) and
        // combined mismatches block only Claude checks without printing raw args.
        let mismatch_cases = [
            (
                serde_json::json!(["--base-url", "https://old-canary.invalid:8443", "mcp"]),
                None,
                "targets a different Proofline deployment than https://private.example",
            ),
            (
                serde_json::json!(["--base-url", "https://private.example", "mcp"]),
                Some(expected_ca.as_path()),
                "omits the required --ca-cert argument",
            ),
            (
                serde_json::json!([
                    "--base-url",
                    "https://private.example",
                    "--ca-cert",
                    foreign_ca,
                    "mcp"
                ]),
                Some(expected_ca.as_path()),
                "selects a different --ca-cert argument",
            ),
            (
                serde_json::json!([
                    "--base-url",
                    "https://private.example",
                    "--ca-cert",
                    "corp root.pem",
                    "mcp"
                ]),
                Some(expected_ca.as_path()),
                "selects a different --ca-cert argument",
            ),
            (
                serde_json::json!(["--base-url", "https://old-canary.invalid", "mcp"]),
                Some(expected_ca.as_path()),
                "targets a different Proofline deployment than https://private.example and omits the required --ca-cert argument",
            ),
            (
                serde_json::json!([
                    "--base-url",
                    "https://old-canary.invalid",
                    "--ca-cert",
                    foreign_ca,
                    "mcp"
                ]),
                Some(expected_ca.as_path()),
                "targets a different Proofline deployment than https://private.example and selects a different --ca-cert argument",
            ),
        ];
        for (args, ca_cert, expected_detail) in mismatch_cases {
            let checks = check_user(args, ca_cert);
            assert!(
                checks[1].detail.contains(expected_detail),
                "{}",
                checks[1].detail
            );
            let fix = checks[1].fix.as_deref().unwrap();
            assert!(fix.starts_with("Remove the proofline entry from "), "{fix}");
            assert!(
                fix.ends_with(&format!("run {INSTALL} --scope user.")),
                "{fix}"
            );
            for json in [false, true] {
                let mut out = Vec::new();
                assert_eq!(
                    report(&checks, json, CLAUDE, &mut out).unwrap(),
                    Verdict::Blocked
                );
                let rendered = String::from_utf8(out).unwrap();
                assert!(!rendered.contains("canary"), "{rendered}");
                assert!(rendered.contains(expected_detail), "{rendered}");
            }
            let mut sign_in_out = Vec::new();
            assert_eq!(
                report(&checks, false, Purpose::SignIn, &mut sign_in_out).unwrap(),
                Verdict::Done
            );
            let sign_in = String::from_utf8(sign_in_out).unwrap();
            assert!(sign_in.contains("CLI setup continues"), "{sign_in}");
            assert!(!sign_in.contains("canary"), "{sign_in}");
        }
    }

    #[test]
    fn claude_launch_mismatch_respects_managed_exclusivity_and_project_precedence() {
        let directory = tempfile::tempdir().unwrap();
        let project = directory.path().join(".mcp.json");
        let user = directory.path().join(".claude.json");
        let managed = directory.path().join("managed-mcp.json");
        let settings = directory.path().join("managed-settings.json");
        let running = std::env::current_exe().unwrap();
        let target_origin = Origin::parse("https://current.example").unwrap();
        let target = LaunchTarget {
            binary: Some(&running),
            origin: Some(&target_origin),
            ca_cert: None,
            install: Some(INSTALL),
            printed: None,
        };
        let matching = serde_json::json!({
            "type": "stdio",
            "command": running,
            "args": ["--base-url", "https://current.example", "mcp"]
        });
        let stale = serde_json::json!({
            "type": "stdio",
            "command": running,
            "args": ["--base-url", "https://stale-canary.invalid", "mcp"]
        });

        // A matching project entry shadows a stale user entry.
        write_claude_server(&user, &stale);
        write_claude_server(&project, &matching);
        let checks = claude_checks(&project, &user, &managed, &settings, &target);
        assert!(checks.iter().all(|check| check.fix.is_none()));

        // A stale project entry overrides a matching user entry and names the
        // project repair.
        write_claude_server(&user, &matching);
        write_claude_server(&project, &stale);
        let checks = claude_checks(&project, &user, &managed, &settings, &target);
        assert!(
            checks[0]
                .detail
                .contains("targets a different Proofline deployment than https://current.example"),
            "{}",
            checks[0].detail
        );
        assert!(
            checks[0]
                .fix
                .as_deref()
                .unwrap()
                .ends_with(&format!("run {INSTALL} --scope project."))
        );
        assert!(checks[1].fix.is_none());

        // An unreadable project file shadows a stale user entry.
        write_claude_server(&user, &stale);
        std::fs::write(&project, b"{").unwrap();
        let checks = claude_checks(&project, &user, &managed, &settings, &target);
        assert!(checks[0].fix.is_some());
        assert!(checks[1].fix.is_none());

        // A matching managed file is exclusive over stale project and user entries.
        write_claude_server(&project, &stale);
        write_claude_server(&user, &stale);
        write_claude_server(&managed, &matching);
        let checks = claude_checks(&project, &user, &managed, &settings, &target);
        assert!(checks.iter().all(|check| check.fix.is_none()));

        // A managed file without proofline still shadows stale project and user entries.
        std::fs::write(&managed, br#"{"mcpServers":{}}"#).unwrap();
        let checks = claude_checks(&project, &user, &managed, &settings, &target);
        assert!(checks[0].fix.is_none());
        assert!(checks[1].fix.is_none());
        assert!(checks[2].detail.contains("has no Proofline entry"));
        assert!(checks[2].fix.is_some());

        // A stale managed entry produces the administrator handoff and blocks
        // only Claude checks.
        write_claude_server(&managed, &stale);
        let checks = claude_checks(&project, &user, &managed, &settings, &target);
        assert!(checks[0].fix.is_none());
        assert!(checks[1].fix.is_none());
        assert!(
            checks[2]
                .detail
                .contains("targets a different Proofline deployment than https://current.example"),
            "{}",
            checks[2].detail
        );
        let fix = checks[2].fix.as_deref().unwrap();
        assert!(
            fix.starts_with(
                "Ask your administrator to replace the proofline entry in the managed configuration"
            ),
            "{fix}"
        );
        assert!(fix.contains(&format!("{INSTALL} --print")), "{fix}");
        assert_eq!(
            report(&checks, false, CLAUDE, &mut Vec::new()).unwrap(),
            Verdict::Blocked
        );
        assert_eq!(
            report(&checks, false, Purpose::SignIn, &mut Vec::new()).unwrap(),
            Verdict::Done
        );
    }

    #[test]
    fn claude_launch_leaves_remote_indirect_and_malformed_entries_unclassified() {
        let directory = tempfile::tempdir().unwrap();
        let project = directory.path().join(".mcp.json");
        let user = directory.path().join(".claude.json");
        let managed = directory.path().join("managed-mcp.json");
        let settings = directory.path().join("managed-settings.json");
        let running = std::env::current_exe().unwrap();
        let target_origin = Origin::parse("https://current.example").unwrap();
        let expected_ca = directory.path().join("corp.pem");
        let target = LaunchTarget {
            binary: Some(&running),
            origin: Some(&target_origin),
            ca_cert: Some(&expected_ca),
            install: Some(INSTALL),
            printed: None,
        };
        let cases = [
            serde_json::json!({
                "type": "http",
                "url": "https://old-canary.invalid",
                "command": "proofline",
                "args": ["--base-url", "https://old-canary.invalid", "mcp"]
            }),
            serde_json::json!({
                "command": "/bin/sh",
                "args": ["-c", "proofline --base-url https://old-canary.invalid mcp"]
            }),
            serde_json::json!({
                "command": "env",
                "args": ["proofline", "--base-url", "https://old-canary.invalid", "mcp"]
            }),
            serde_json::json!({
                "command": "wrapper",
                "args": ["--base-url", "https://old-canary.invalid", "mcp"]
            }),
            serde_json::json!({
                "command": "${PROOFLINE_BIN}",
                "args": ["--base-url", "https://old-canary.invalid", "mcp"]
            }),
            serde_json::json!({"command": running, "args": "mcp"}),
            serde_json::json!({"command": running, "args": [1]}),
            serde_json::json!({"command": running, "args": ["mcp"]}),
            serde_json::json!({"command": running, "args": ["--base-url", "not-a-url", "mcp"]}),
            serde_json::json!({
                "command": running,
                "args": ["--base-url", "${PROOFLINE_BASE_URL}", "mcp"]
            }),
            serde_json::json!({
                "command": running,
                "args": ["--base-url", "https://old-canary.invalid", "--ca-cert", "${CA}", "mcp"]
            }),
            serde_json::json!({
                "command": running,
                "args": ["--base-url", "https://old-canary.invalid", "--org", "1", "mcp"]
            }),
        ];
        for server in cases {
            write_claude_server(&user, &server);
            let checks = claude_checks(&project, &user, &managed, &settings, &target);
            assert!(checks[1].fix.is_none(), "{server}: {}", checks[1].detail);
            assert!(
                checks[1].detail.ends_with("contains a Proofline entry"),
                "{server}: {}",
                checks[1].detail
            );
        }

        // An invalid target origin never classifies a valid launch as a mismatch.
        write_claude_server(
            &user,
            &serde_json::json!({
                "command": running,
                "args": ["--base-url", "https://old-canary.invalid", "mcp"]
            }),
        );
        let invalid_target = LaunchTarget {
            binary: Some(&running),
            origin: None,
            ca_cert: Some(&expected_ca),
            install: None,
            printed: None,
        };
        let checks = claude_checks(&project, &user, &managed, &settings, &invalid_target);
        assert!(checks[1].fix.is_none(), "{}", checks[1].detail);
    }
}
