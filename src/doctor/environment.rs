//! Diagnostics for Claude Code's Proofline stdio server. `doctor --env`
//! refuses any problem and, unless `--offline`, probes the Proofline origin
//! and any Clerk issuer a new sign-in would use, once each.
//! `init` runs the local checks before sign-in and stops on trust, proxy or
//! Clerk configuration problems. PATH and MCP registration affect only Claude Code.

use std::ffi::OsStr;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context as _;
use hyper_util::client::proxy::matcher::Matcher;
use serde::Serialize;

use crate::agent::{ClaudeEntry, ManagedSettings, Registration};
use crate::origin::Origin;
use crate::{Verdict, agent, text::one_line, tls};

mod claude;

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
    /// `init` before sign-in: only problems that prevent CLI sign-in block.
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
    Local,
    Project,
    User,
    Plugin,
    Managed,
}

impl EffectiveScope {
    /// An enabled plugin runs its own HTTP server beside a manual entry.
    const fn allows_parallel_plugin(self) -> bool {
        matches!(self, Self::Local | Self::Project | Self::User)
    }

    const fn check(self) -> &'static str {
        match self {
            Self::Local => "Claude Code local config",
            Self::Project => "Claude Code project config",
            Self::User => "Claude Code user config",
            Self::Plugin => "Claude Code plugin",
            Self::Managed => "Claude Code managed config",
        }
    }
}

struct LaunchTarget<'a> {
    binary: Option<&'a Path>,
    origin: Option<&'a Origin>,
    install: Option<&'a str>,
    /// The entry `install --print` shows, which the managed advice names.
    printed: Option<&'a ClaudeEntry>,
}

/// The files Claude Code reads its MCP servers from when it starts in `cwd`.
struct ClaudeFiles {
    cwd: PathBuf,
    /// The user `.claude.json`, which also holds the local scope.
    user: PathBuf,
    /// The user `settings.json`.
    user_settings: PathBuf,
    managed: PathBuf,
    managed_settings: PathBuf,
    /// Reads the managed settings sources that the policy check ranks, each
    /// time the check runs.
    policy: fn(&Path) -> ManagedSettings,
    /// The plugin's server URL after Claude Code expands its variable.
    plugin_url: String,
}

/// Which registration Claude Code uses, and what the other checks need to
/// know about it.
struct Resolution<'a> {
    effective: Option<EffectiveScope>,
    /// The settings file that declines the project's server.
    declined: Option<&'a Path>,
    /// Whether the Proofline plugin is enabled, which makes another install
    /// a duplicate.
    plugin: bool,
    /// Whether a managed MCP file exists, readable or not. Claude Code then
    /// starts only its servers, and the installer declines every scope.
    exclusive: bool,
    cwd: &'a Path,
}

fn launch_mismatch(entry: &ClaudeEntry, target: &LaunchTarget<'_>) -> Option<String> {
    let origin = target.origin?;
    let recorded = entry.hosted_origin()?;
    (recorded != *origin)
        .then(|| format!("which targets a different Proofline deployment than {origin}"))
}

/// A managed file is exclusive. Otherwise the local scope overrides the
/// project, which overrides the user scope. The plugin is the default
/// when there is no manual entry. Never look through an unreadable or
/// malformed higher scope.
fn effective_scope(
    managed: &anyhow::Result<Option<ClaudeEntry>>,
    scopes: [(EffectiveScope, &anyhow::Result<Option<ClaudeEntry>>); 3],
    declined: bool,
    plugin: bool,
) -> Option<EffectiveScope> {
    match managed {
        Ok(None) => {}
        Ok(Some(ClaudeEntry::Present { .. })) => return Some(EffectiveScope::Managed),
        Ok(Some(ClaudeEntry::Missing)) | Err(_) => return None,
    }
    for (scope, entry) in scopes {
        match entry {
            Err(_) => return None,
            Ok(Some(ClaudeEntry::Present { .. }))
                if !(declined && scope == EffectiveScope::Project) =>
            {
                return Some(scope);
            }
            Ok(_) => {}
        }
    }
    plugin.then_some(EffectiveScope::Plugin)
}

fn claude_checks(files: &ClaudeFiles, target: &LaunchTarget<'_>) -> ([Check; 6], bool) {
    let project = files.cwd.join(".mcp.json");
    let project_entry = agent::claude_registration(&project);
    let user_entry = agent::claude_registration(&files.user);
    let managed_entry = agent::claude_registration(&files.managed);
    let (local_entry, recorded_decline) = match agent::claude_project(&files.user, &files.cwd) {
        Ok(Some(record)) => (Ok(Some(record.entry)), record.declined),
        Ok(None) => (Ok(None), false),
        Err(error) => (Err(error), false),
    };
    let project_settings = files.cwd.join(".claude");
    let settings = claude::settings(&[
        files.user_settings.clone(),
        project_settings.join("settings.json"),
        project_settings.join("settings.local.json"),
    ]);
    let declined = if recorded_decline {
        Some(files.user.as_path())
    } else {
        settings
            .as_ref()
            .ok()
            .and_then(|settings| settings.declined.as_deref())
    };
    let plugin_enabled = settings
        .as_ref()
        .is_ok_and(|settings| matches!(settings.plugin, Some((_, true))));
    let plugin_entry = ClaudeEntry::Present {
        command: None,
        args: Some(Vec::new()),
        url: Some(files.plugin_url.clone()),
        expands: false,
    };
    let effective = effective_scope(
        &managed_entry,
        [
            (EffectiveScope::Local, &local_entry),
            (EffectiveScope::Project, &project_entry),
            (EffectiveScope::User, &user_entry),
        ],
        declined.is_some(),
        plugin_enabled,
    );
    let entry = match effective {
        None => None,
        Some(EffectiveScope::Plugin) => Some(&plugin_entry),
        Some(scope) => match scope {
            EffectiveScope::Local => &local_entry,
            EffectiveScope::Project => &project_entry,
            EffectiveScope::User => &user_entry,
            _ => &managed_entry,
        }
        .as_ref()
        .ok()
        .and_then(Option::as_ref),
    };
    // A managed file decides which servers start whenever one exists, even
    // one that cannot be read, so the server is the organization's. The
    // administrator adds the entry `install --print` shows to a managed file
    // without one, so the policy check judges that entry.
    let (registered, judged) = match (&managed_entry, effective) {
        (Ok(None), Some(EffectiveScope::Plugin)) => (Registration::Plugin, entry),
        (Ok(None), _) => (Registration::User, entry),
        (Ok(Some(missing @ ClaudeEntry::Missing)), _) => {
            (Registration::Managed, target.printed.or(Some(missing)))
        }
        (Ok(Some(_)) | Err(_), _) => (Registration::Managed, entry),
    };
    let policy = (files.policy)(&files.managed_settings);
    let resolution = Resolution {
        effective,
        declined,
        plugin: plugin_enabled,
        exclusive: !matches!(managed_entry, Ok(None)),
        cwd: &files.cwd,
    };
    // Either server can require Node's CA, even when the selected entry uses stdio.
    let remote = matches!(entry, Some(ClaudeEntry::Present { url: Some(_), .. }))
        || (plugin_enabled && effective.is_some_and(EffectiveScope::allows_parallel_plugin));
    let checks = [
        registration(
            EffectiveScope::Project,
            &project,
            target,
            &resolution,
            &project_entry,
        ),
        registration(
            EffectiveScope::User,
            &files.user,
            target,
            &resolution,
            &user_entry,
        ),
        registration(
            EffectiveScope::Managed,
            &files.managed,
            target,
            &resolution,
            &managed_entry,
        ),
        mcp_policy(&policy, judged, registered),
        registration(
            EffectiveScope::Local,
            &files.user,
            target,
            &resolution,
            &local_entry,
        ),
        plugin(
            &settings,
            &files.managed_settings,
            &policy,
            &plugin_entry,
            target,
            effective,
        ),
    ]
    .map(Check::claude_only);
    (checks, remote)
}

fn registration(
    scope: EffectiveScope,
    path: &Path,
    target: &LaunchTarget<'_>,
    resolution: &Resolution<'_>,
    entry: &anyhow::Result<Option<ClaudeEntry>>,
) -> Check {
    let name = scope.check();
    let effective = resolution.effective == Some(scope);
    let install_scope = match scope {
        EffectiveScope::Project => Some("project"),
        EffectiveScope::User => Some("user"),
        _ => None,
    };
    let managed = scope == EffectiveScope::Managed;
    let shadowed = resolution.exclusive && !managed;
    let offer = !resolution.plugin && !shadowed && install_scope.is_some();
    let location = if scope == EffectiveScope::Local {
        format!("{} for {}", path.display(), resolution.cwd.display())
    } else {
        path.display().to_string()
    };
    let advice = |readonly: bool, stale: bool| {
        let Some(cmd) = target.install else {
            return "Correct --base-url and rerun the check before installing.".to_owned();
        };
        match install_scope {
            None if managed && stale => format!(
                "Ask your administrator to replace the proofline entry in the managed configuration with the one {cmd} --print shows."
            ),
            None if managed => format!(
                "Run {cmd} --print and ask your administrator to add the entry to the managed configuration."
            ),
            None => "Run claude mcp remove proofline --scope local in this directory, then rerun this check.".to_owned(),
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
            let detail = if offer {
                format!("{location} is absent. {}", advice(false, false))
            } else {
                format!("{location} is absent")
            };
            return Check::new(name, detail);
        }
        Err(error) if managed => {
            let fix = target.install.map_or_else(
                || "Ask your administrator to make the managed configuration readable JSON with an mcpServers object.".to_owned(),
                |cmd| format!(
                    "Ask your administrator to make the managed configuration readable JSON with an mcpServers object that holds the proofline entry {cmd} --print shows."
                ),
            );
            return Check::problem(name, format!("{location}: {error}"), fix);
        }
        Err(error) => {
            return Check::problem(
                name,
                format!("{location}: {error}"),
                "Check that the file is readable and contains a JSON object with an mcpServers object.",
            );
        }
    };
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
    let entry = if effective && scope == EffectiveScope::Local {
        "contains the effective local Proofline entry"
    } else if registered {
        "contains a Proofline entry"
    } else {
        "has no Proofline entry"
    };
    let detail = format!("{location} is {access} and {entry}");
    // Claude Code ignores this entry, and the installer declines to replace it.
    if registered && shadowed {
        return Check::new(
            name,
            format!("{detail}, which the managed configuration overrides"),
        );
    }
    if registered {
        if scope == EffectiveScope::Project
            && let Some(file) = resolution.declined
        {
            let file = file.display();
            return Check::problem(
                name,
                format!("{detail}, which disabledMcpjsonServers in {file} declines"),
                format!(
                    "Remove proofline from disabledMcpjsonServers in {file}, then restart Claude Code."
                ),
            );
        }
        if registered_entry.launches_retired_bridge(target.binary) {
            // The installer replaces only an entry it wrote. A hand-written
            // bare `mcp` launch names no deployment, so it is removed first.
            let installer_written = registered_entry.legacy_origin(target.binary).is_some();
            let fix = match (install_scope, target.install) {
                (Some(scope), Some(cmd)) if installer_written && !readonly => {
                    format!("Run {cmd} --scope {scope} to replace it with the hosted MCP server.")
                }
                _ => advice(readonly, true),
            };
            return Check::problem(
                name,
                format!("{detail}, which starts the retired proofline mcp bridge"),
                fix,
            );
        }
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
    } else if offer {
        Check::new(name, format!("{detail}. {}", advice(readonly, false)))
    } else {
        Check::new(name, detail)
    }
}

/// The Proofline plugin's registration. Its server, `plugin:proofline:proofline`,
/// starts beside any `proofline` entry of another scope.
fn plugin(
    settings: &Result<claude::Settings, (PathBuf, String)>,
    managed_settings: &Path,
    policy_sources: &ManagedSettings,
    entry: &ClaudeEntry,
    target: &LaunchTarget<'_>,
    effective: Option<EffectiveScope>,
) -> Check {
    let name = EffectiveScope::Plugin.check();
    let plugin = claude::PLUGIN;
    let settings = match settings {
        Ok(settings) => settings,
        Err((path, reason)) => {
            return Check::problem(
                name,
                format!("{}: {reason}", path.display()),
                "Check that the Claude Code settings file is readable JSON.",
            );
        }
    };
    let file = match &settings.plugin {
        Some((file, true)) => file.display(),
        Some((file, false)) => {
            return Check::new(name, format!("{plugin} is disabled in {}", file.display()));
        }
        None => return Check::new(name, format!("{plugin} is not enabled")),
    };
    let Some(origin) = entry.hosted_origin() else {
        return Check::problem(
            name,
            format!("{plugin} is enabled in {file}, but PROOFLINE_BASE_URL is invalid"),
            "Set PROOFLINE_BASE_URL to the Proofline origin in the shell that starts Claude Code.",
        );
    };
    let detail = format!("{plugin} is enabled in {file} and its server URL is {origin}/mcp");
    let policy = managed_settings.display();
    let marketplace = claude::MARKETPLACE;
    match claude::marketplaces(managed_settings) {
        claude::Marketplaces::Unrestricted | claude::Marketplaces::Admits => {}
        claude::Marketplaces::Excludes => {
            return Check::problem(
                name,
                format!(
                    "{detail}, but strictKnownMarketplaces in {policy} excludes its marketplace {marketplace}"
                ),
                format!(
                    r#"Ask your administrator to add {{"source": "github", "repo": "{marketplace}"}} to strictKnownMarketplaces."#
                ),
            );
        }
        claude::Marketplaces::Unverified => {
            return Check::problem(
                name,
                format!(
                    "{detail}. Could not verify its marketplace {marketplace} against the hostPattern rules of strictKnownMarketplaces in {policy}"
                ),
                format!(
                    "Ask your administrator whether strictKnownMarketplaces admits the GitHub repository {marketplace}."
                ),
            );
        }
        claude::Marketplaces::Unreadable(reason) => {
            return Check::problem(
                name,
                format!("{policy}: {reason}"),
                "Ask your administrator to make the managed settings readable JSON with strictKnownMarketplaces as a list of marketplace sources.",
            );
        }
    }
    // The policy row checks the selected manual entry. The plugin also
    // starts its own server unless managed-mcp.json is exclusive.
    let beside_manual = effective.is_some_and(EffectiveScope::allows_parallel_plugin);
    if beside_manual
        && let (location, agent::McpPolicy::Blocks(list)) =
            agent::claude_mcp_policy(policy_sources, Some(entry), Registration::Plugin)
    {
        return Check::problem(
            name,
            format!("{detail}, but {list} in {location} blocks the plugin server"),
            agent::policy_fix(list, Some(entry)),
        );
    }
    if (beside_manual || effective == Some(EffectiveScope::Plugin))
        && let Some(reason) = launch_mismatch(entry, target)
        && let Some(origin) = target.origin
    {
        return Check::problem(
            name,
            format!("{detail}, {reason}"),
            format!("Set PROOFLINE_BASE_URL to {origin} in the shell that starts Claude Code."),
        );
    }
    Check::new(name, detail)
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
            agent::policy_fix(list, entry),
        ),
        agent::McpPolicy::Unverified => Check::problem(
            NAME,
            format!("Could not verify the Claude Code proofline entry against {location}"),
            "Ask your administrator to compare the proofline entry's URL or command with the serverUrl and serverCommand rules.",
        ),
        agent::McpPolicy::Unreadable(reason) => Check::problem(
            NAME,
            format!("{location}: {reason}"),
            "Ask your administrator to make the managed settings readable JSON with allowedMcpServers and deniedMcpServers as lists of server rules.",
        ),
        // Nothing on this device can clear it, so it is not a problem to fix.
        agent::McpPolicy::Unsettled(reason) => {
            Check::new(NAME, agent::unsettled_policy(&location, reason))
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
    let cwd = std::env::current_dir()?;
    let user_settings = std::path::absolute(
        profile
            .clone()
            .unwrap_or_else(|| home.join(".claude"))
            .join("settings.json"),
    )?;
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
    let install = origin.map(|origin| {
        let program = crate::init::program(Some(&binary), std::env::var_os("PATH").as_deref());
        let prefix = crate::setup::program_prefix(&program, Some(origin), None, None);
        format!("{prefix}agent install claude-code")
    });
    let printed = origin.and_then(agent::printed_claude_entry);
    let target = LaunchTarget {
        binary: Some(&binary),
        origin,
        install: install.as_deref(),
        printed: printed.as_ref(),
    };
    let files = ClaudeFiles {
        cwd,
        user,
        user_settings,
        managed: agent::managed_mcp_path().to_owned(),
        managed_settings: agent::managed_settings_path().to_owned(),
        policy: |_| ManagedSettings::on_this_device(),
        plugin_url: claude::plugin_url(std::env::var("PROOFLINE_BASE_URL").ok().as_deref()),
    };
    let (claude, remote) = claude_checks(&files, &target);
    checks.extend(claude);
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
    if remote && let Some(check) = node_trust(&ca_settings) {
        checks.push(check);
    }
    let trust = Trust {
        settings: &ca_settings,
        remote,
    };
    let clerk = clerk_choice(&read);
    if let Purpose::Claude { probe } = purpose {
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
                reachability(&client, origin, &clerk, &trust).await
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
    } else if let ClerkChoice::Invalid(problem) = clerk {
        checks.push(clerk_problem(&problem));
    }
    report(&checks, json, purpose, &mut out)
}

const NODE_CA: &str = "NODE_EXTRA_CA_CERTS";

/// The CA settings in use and whether Claude Code connects to a hosted
/// server through Node, which trusts extra CAs only from `NODE_EXTRA_CA_CERTS`.
struct Trust<'a> {
    settings: &'a [&'a str],
    remote: bool,
}

/// A remote entry's corporate CA set only where Claude Code's Node runtime
/// never reads it.
fn node_trust(ca_settings: &[&str]) -> Option<Check> {
    if ca_settings.is_empty() || ca_settings.contains(&NODE_CA) {
        return None;
    }
    let check = Check::problem(
        "Claude Code CA trust",
        format!(
            "Claude Code connects to the remote proofline entry itself and trusts extra CAs only from {NODE_CA}, not {}",
            ca_settings.join(" or ")
        ),
        format!(
            "Export {NODE_CA} with the path of the PEM file holding your corporate root CA in the shell that starts Claude Code, then rerun proofline doctor --env."
        ),
    );
    Some(check.claude_only())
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

fn reach_check(name: &'static str, origin: &Origin, reach: &Reach, trust: &Trust<'_>) -> Check {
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
            // The probe also trusts NODE_EXTRA_CA_CERTS, so a remote entry's
            // advice repairs both Claude Code and this check.
            let fix = match (trust.remote, trust.settings) {
                (true, settings) if settings.contains(&NODE_CA) => format!(
                    "Add the corporate root CA that signs this connection to the PEM file named by {NODE_CA}, then rerun proofline doctor --env."
                ),
                (true, _) => format!(
                    "A TLS-inspecting proxy may be re-signing the connection. Export {NODE_CA} with the path of a PEM file holding your corporate root CA in the shell that starts Claude Code, then rerun proofline doctor --env."
                ),
                (false, []) => "A TLS-inspecting proxy may be re-signing the connection. Export SSL_CERT_FILE with the path of a PEM file holding your corporate root CA, or pass --ca-cert FILE, then rerun proofline doctor --env.".to_owned(),
                (false, settings) => format!(
                    "Add the corporate root CA that signs this connection to the PEM file named by {}, then rerun proofline doctor --env.",
                    settings.join(" or ")
                ),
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

/// Probes the origin through `/auth/clerk/cli-config`, then probes and
/// returns the issuer a new sign-in selects, if any.
async fn reachability(
    client: &reqwest::Client,
    origin: &Origin,
    clerk: &ClerkChoice,
    trust: &Trust<'_>,
) -> ([Check; 2], Option<Origin>) {
    let reached = reach(client, origin.join(["auth", "clerk", "cli-config"])).await;
    let origin_check = reach_check(ORIGIN_CHECK, origin, &reached, trust);
    let issuer = match clerk {
        // Sign-in stops here; no other issuer stands in.
        ClerkChoice::Invalid(reason) => Err(clerk_problem(reason)),
        ClerkChoice::Explicit(issuer) => Ok(issuer.clone()),
        ClerkChoice::Published { required } => published(reached, *required).await,
    };
    match issuer {
        Ok(issuer) => {
            let reached = reach(client, issuer.join([])).await;
            let issuer_check = reach_check(ISSUER_CHECK, &issuer, &reached, trust);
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
    let issuer = crate::clerk_sign_in::published_issuer(&body, required).map_err(|_| {
        Check::problem(
            ISSUER_CHECK,
            "not probed: the Proofline origin published no valid Clerk settings",
            "Check that --base-url names a working Proofline deployment publishing valid Clerk settings at /auth/clerk/cli-config and that no proxy rewrites the response, then rerun proofline doctor --env.",
        )
    })?;
    issuer.ok_or_else(|| {
        Check::new(
            ISSUER_CHECK,
            "not probed: the deployment uses Proofline device sign-in by default",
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
    const STDIO: Trust<'static> = Trust {
        settings: &[],
        remote: false,
    };

    /// These tests describe a device whose only managed settings are files.
    fn mcp_policy(settings: &Path, entry: Option<&ClaudeEntry>) -> Check {
        super::mcp_policy(
            &ManagedSettings::in_files(settings),
            entry,
            Registration::User,
        )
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
            install,
            printed: None,
        }
    }

    /// Claude Code's files laid out in one directory, which is also the
    /// directory it starts in.
    fn files(directory: &Path) -> ClaudeFiles {
        ClaudeFiles {
            cwd: directory.to_owned(),
            user: directory.join(".claude.json"),
            user_settings: directory.join("settings.json"),
            managed: directory.join("managed-mcp.json"),
            managed_settings: directory.join("managed-settings.json"),
            policy: ManagedSettings::in_files,
            plugin_url: claude::plugin_url(None),
        }
    }

    fn resolution(effective: Option<EffectiveScope>, cwd: &Path) -> Resolution<'_> {
        Resolution {
            effective,
            declined: None,
            plugin: false,
            exclusive: false,
            cwd,
        }
    }

    fn managed_without_entry(directory: &Path) -> Check {
        let managed = directory.join("managed-mcp.json");
        std::fs::write(&managed, br#"{"mcpServers":{"other":{"command":"other"}}}"#).unwrap();
        registration(
            EffectiveScope::Managed,
            &managed,
            &install_target(Some(INSTALL)),
            &resolution(None, directory),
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
        let user = directory.path().join(".claude.json");
        let managed = directory.path().join("managed-mcp.json");
        let settings = directory.path().join("managed-settings.json");
        let target = install_target(Some(INSTALL));
        let policy = || {
            let [_, _, _, policy, _, _] = claude_checks(&files(directory.path()), &target).0;
            policy
        };
        std::fs::write(
            &settings,
            br#"{"allowedMcpServers":[{"serverName":"github"}],"strictPluginOnlyCustomization":["mcp"]}"#,
        )
        .unwrap();
        let server = serde_json::json!({"mcpServers":{"proofline":{"type":"http","url":"https://proofline.sh/mcp"}}})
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
                .is_some_and(|fix| fix.contains("proofline@proofline plugin"))
        );
        // The lock leaves the plugin's server running, and the allowlist
        // still applies to it.
        std::fs::remove_file(&user).unwrap();
        std::fs::write(
            directory.path().join("settings.json"),
            br#"{"enabledPlugins":{"proofline@proofline":true}}"#,
        )
        .unwrap();
        let plugin = policy();
        assert!(
            plugin.detail.contains("through allowedMcpServers"),
            "{}",
            plugin.detail
        );
        std::fs::write(
            &settings,
            br#"{"allowedMcpServers":[{"serverUrl":"https://proofline.sh/*"}],"strictPluginOnlyCustomization":["mcp"]}"#,
        )
        .unwrap();
        let plugin = policy();
        assert!(
            plugin.detail.ends_with("admits the proofline server"),
            "{}",
            plugin.detail
        );
        // Beside a user entry, the lock stops that entry but not the plugin's
        // server.
        std::fs::write(&user, &server).unwrap();
        let [_, _, _, entry, _, plugin] = claude_checks(&files(directory.path()), &target).0;
        assert!(
            entry
                .detail
                .contains("through strictPluginOnlyCustomization"),
            "{}",
            entry.detail
        );
        assert!(plugin.fix.is_none(), "{}", plugin.detail);
        std::fs::write(
            directory.path().join("settings.json"),
            br#"{"enabledPlugins":{"proofline@proofline":false}}"#,
        )
        .unwrap();
        std::fs::write(
            &settings,
            br#"{"allowedMcpServers":[{"serverName":"github"}],"strictPluginOnlyCustomization":["mcp"]}"#,
        )
        .unwrap();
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
        // URL with the denylist.
        let origin = Origin::parse("https://proofline.sh").unwrap();
        let printed = agent::printed_claude_entry(&origin).unwrap();
        let ClaudeEntry::Present { url: Some(url), .. } = &printed else {
            panic!("the printed entry is not a hosted server: {printed:?}");
        };
        let advised = LaunchTarget {
            printed: Some(&printed),
            ..install_target(Some(INSTALL))
        };
        let judged = || {
            let [_, _, _, policy, _, _] = claude_checks(&files(directory.path()), &advised).0;
            policy
        };
        let admitted = judged();
        assert!(
            admitted.detail.ends_with("admits the proofline server"),
            "{}",
            admitted.detail
        );
        std::fs::write(
            &settings,
            serde_json::json!({"deniedMcpServers": [{"serverUrl": url}]}).to_string(),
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
        // The organization's own server meets neither the lock nor the
        // allowlist, unless a value outside `env` uses a variable.
        std::fs::write(&managed, &server).unwrap();
        let admitted = policy();
        assert!(
            admitted.detail.ends_with("admits the proofline server"),
            "{}",
            admitted.detail
        );
        assert!(admitted.fix.is_none());
        std::fs::write(
            &managed,
            serde_json::json!({"mcpServers":{"proofline":{
                "type":"http",
                "url":"https://proofline.sh/mcp",
                "headers":{"Authorization":"Bearer ${PROOFLINE_TOKEN}"}
            }}})
            .to_string(),
        )
        .unwrap();
        let expanded = policy();
        assert!(
            expanded.detail.contains("through allowedMcpServers"),
            "{}",
            expanded.detail
        );
    }

    #[test]
    fn command_policy_uses_project_before_user_and_warns_only_for_claude() {
        let directory = tempfile::tempdir().unwrap();
        let project = directory.path().join(".mcp.json");
        let user = directory.path().join(".claude.json");
        let managed = directory.path().join("managed-mcp.json");
        let settings = directory.path().join("managed-settings.json");
        let target = install_target(Some(INSTALL));
        let checks = || claude_checks(&files(directory.path()), &target).0;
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
        // Command rules never constrain a remote server.
        user_entry(
            directory.path(),
            &serde_json::json!({"type":"http","url":"https://example.test/mcp"}),
        );
        let entry = agent::claude_registration(&user).unwrap();
        assert!(
            mcp_policy(&settings, entry.as_ref())
                .detail
                .contains("admits")
        );
        for server in [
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
            &STDIO,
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
            &STDIO,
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
            &Trust {
                settings: &["--ca-cert"],
                remote: false,
            },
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
            &STDIO,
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
            &STDIO,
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

    /// Claude Code connects to a remote entry through Node, which ignores
    /// every CA setting but `NODE_EXTRA_CA_CERTS`; a stdio entry runs this CLI.
    #[test]
    fn a_remote_entry_needs_its_corporate_ca_in_node_extra_ca_certs() {
        for settings in [
            &["SSL_CERT_FILE"][..],
            &["REQUESTS_CA_BUNDLE"],
            &["--ca-cert"],
        ] {
            let check = node_trust(settings).unwrap();
            assert!(check.detail.contains(settings[0]), "{}", check.detail);
            assert!(check.fix.as_deref().unwrap().contains(NODE_CA));
            assert!(check.blocks(CLAUDE) && !check.blocks(Purpose::SignIn));
        }
        assert!(node_trust(&[]).is_none());
        assert!(node_trust(&["SSL_CERT_FILE", NODE_CA]).is_none());

        let origin = Origin::parse("https://private.example").unwrap();
        let untrusted = Reach::Untrusted("invalid peer certificate".into());
        let fix = |settings: &[&str], remote| {
            reach_check(
                ORIGIN_CHECK,
                &origin,
                &untrusted,
                &Trust { settings, remote },
            )
            .fix
            .unwrap()
        };
        for settings in [&[][..], &["SSL_CERT_FILE"], &["--ca-cert"]] {
            let remote = fix(settings, true);
            assert!(remote.contains("Export NODE_EXTRA_CA_CERTS"), "{remote}");
            assert!(!remote.contains("SSL_CERT_FILE") && !remote.contains("--ca-cert"));
        }
        let remote = fix(&["SSL_CERT_FILE", NODE_CA], true);
        assert!(
            remote.contains("the PEM file named by NODE_EXTRA_CA_CERTS,"),
            "{remote}"
        );
        // The legacy stdio entry keeps the CLI's own advice.
        assert!(fix(&[], false).contains("Export SSL_CERT_FILE"));
        assert!(fix(&["SSL_CERT_FILE"], false).contains("the PEM file named by SSL_CERT_FILE,"));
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
                &STDIO,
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
            &STDIO,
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
                    &STDIO,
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
                &STDIO,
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
            EffectiveScope::User,
            &user,
            &install_target(Some("proofline agent install claude-code")),
            &resolution(Some(EffectiveScope::User), directory),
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
            EffectiveScope::Managed,
            &managed,
            &install_target(Some(INSTALL)),
            &resolution(Some(EffectiveScope::Managed), directory.path()),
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
    fn claude_hosted_mismatch_and_legacy_bridge_are_diagnosed_without_printing_raw_entries() {
        let directory = tempfile::tempdir().unwrap();
        let user = directory.path().join(".claude.json");
        let managed = directory.path().join("managed-mcp.json");
        let running = std::env::current_exe().unwrap();
        let target_origin = Origin::parse("https://private.example").unwrap();
        let target = LaunchTarget {
            binary: Some(&running),
            origin: Some(&target_origin),
            install: Some(INSTALL),
            printed: None,
        };
        let check_user = |server: serde_json::Value| {
            write_claude_server(&user, &server);
            claude_checks(&files(directory.path()), &target).0
        };

        // A normalized matching hosted URL passes.
        for url in [
            "https://private.example/mcp",
            "HTTPS://PRIVATE.EXAMPLE:443/mcp",
        ] {
            let checks = check_user(serde_json::json!({"type": "http", "url": url}));
            assert!(checks[1].fix.is_none(), "{}", checks[1].detail);
            assert!(
                checks[1].detail.ends_with("contains a Proofline entry"),
                "{}",
                checks[1].detail
            );
        }

        let stale =
            serde_json::json!({"type": "http", "url": "https://old-canary.invalid:8443/mcp"});
        let legacy = |args: serde_json::Value| serde_json::json!({"type": "stdio", "command": running, "args": args});
        let cases = [
            (
                stale,
                "targets a different Proofline deployment than https://private.example",
                "Remove the proofline entry from ",
                format!("run {INSTALL} --scope user."),
            ),
            (
                legacy(serde_json::json!([
                    "--base-url",
                    "https://private.example",
                    "mcp"
                ])),
                "starts the retired proofline mcp bridge",
                "Run ",
                format!("{INSTALL} --scope user to replace it with the hosted MCP server."),
            ),
            (
                legacy(serde_json::json!([
                    "--base-url",
                    "https://old-canary.invalid",
                    "--ca-cert",
                    "/etc/secret-ca-canary.pem",
                    "mcp"
                ])),
                "starts the retired proofline mcp bridge",
                "Run ",
                format!("{INSTALL} --scope user to replace it with the hosted MCP server."),
            ),
        ];
        for (server, expected_detail, fix_start, fix_end) in cases {
            let checks = check_user(server);
            assert!(
                checks[1].detail.contains(expected_detail),
                "{}",
                checks[1].detail
            );
            let fix = checks[1].fix.as_deref().unwrap();
            assert!(fix.starts_with(fix_start), "{fix}");
            assert!(fix.ends_with(&fix_end), "{fix}");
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

        // A legacy managed entry is the administrator's to replace.
        write_claude_server(
            &managed,
            &legacy(serde_json::json!([
                "--base-url",
                "https://private.example",
                "mcp"
            ])),
        );
        let checks = claude_checks(&files(directory.path()), &target).0;
        assert!(
            checks[2]
                .detail
                .contains("starts the retired proofline mcp bridge")
        );
        let fix = checks[2].fix.as_deref().unwrap();
        assert!(
            fix.starts_with("Ask your administrator to replace"),
            "{fix}"
        );
        assert!(fix.contains(&format!("{INSTALL} --print")), "{fix}");
    }

    /// A bare `mcp` launch once started the bridge against the default
    /// service, so this file treated it as a working entry. The CLI now
    /// refuses `proofline mcp` (`mcp_retired` in `lib.rs`), so the entry is a
    /// problem in every scope. The installer keeps it because it names no
    /// deployment, so each fix removes it first.
    #[test]
    fn a_bare_mcp_launch_is_the_retired_bridge_in_every_scope() {
        let directory = tempfile::tempdir().unwrap();
        let files = files(directory.path());
        let project = directory.path().join(".mcp.json");
        let running = std::env::current_exe().unwrap();
        let origin = Origin::parse("https://private.example").unwrap();
        let target = LaunchTarget {
            binary: Some(&running),
            origin: Some(&origin),
            install: Some(INSTALL),
            printed: None,
        };
        let bare = |command: &str| serde_json::json!({"command": command, "args": ["mcp"], "env": {"PROOFLINE_TOKEN": "secret-canary"}});
        let detail = "which starts the retired proofline mcp bridge";
        let assert_blocked = |checks: &[Check; 6], index: usize, fix: &str| {
            assert!(
                checks[index].detail.contains(detail),
                "{}",
                checks[index].detail
            );
            assert_eq!(checks[index].fix.as_deref(), Some(fix));
            for json in [false, true] {
                let mut out = Vec::new();
                assert_eq!(
                    report(checks, json, CLAUDE, &mut out).unwrap(),
                    Verdict::Blocked
                );
                let rendered = String::from_utf8(out).unwrap();
                assert!(!rendered.contains("canary"), "{rendered}");
                assert!(!rendered.contains("\"mcp\""), "{rendered}");
            }
            let mut sign_in = Vec::new();
            assert_eq!(
                report(checks, false, Purpose::SignIn, &mut sign_in).unwrap(),
                Verdict::Done
            );
        };

        // User scope, by name and by the running binary's path.
        for command in ["proofline", running.to_str().unwrap()] {
            write_claude_server(&files.user, &bare(command));
            let checks = claude_checks(&files, &target).0;
            assert_blocked(
                &checks,
                1,
                &format!(
                    "Remove the proofline entry from {}, then run {INSTALL} --scope user.",
                    files.user.display()
                ),
            );
        }

        // Project scope overrides the user entry, and a read-only file goes
        // to its owner.
        write_claude_server(&project, &bare("/opt/bin/proofline"));
        let checks = claude_checks(&files, &target).0;
        assert_blocked(
            &checks,
            0,
            &format!(
                "Remove the proofline entry from {}, then run {INSTALL} --scope project.",
                project.display()
            ),
        );
        let mut permissions = project.metadata().unwrap().permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(&project, permissions).unwrap();
        let checks = claude_checks(&files, &target).0;
        assert_blocked(
            &checks,
            0,
            &format!(
                "Ask the file owner to replace the proofline entry with the one {INSTALL} --print shows."
            ),
        );
        std::fs::remove_file(&project).unwrap();

        // Local scope.
        let cwd = directory.path().to_str().unwrap();
        write_json(
            &files.user,
            &serde_json::json!({"projects": {cwd: {"mcpServers": {"proofline": bare("proofline")}}}}),
        );
        let checks = claude_checks(&files, &target).0;
        assert_blocked(
            &checks,
            4,
            "Run claude mcp remove proofline --scope local in this directory, then rerun this check.",
        );

        // A managed entry is the administrator's to replace.
        write_claude_server(&files.managed, &bare("proofline"));
        let checks = claude_checks(&files, &target).0;
        assert_blocked(
            &checks,
            2,
            &format!(
                "Ask your administrator to replace the proofline entry in the managed configuration with the one {INSTALL} --print shows."
            ),
        );
    }

    #[test]
    fn an_exclusive_managed_file_offers_only_the_administrator_handoff() {
        let directory = tempfile::tempdir().unwrap();
        let files = files(directory.path());
        let running = std::env::current_exe().unwrap();
        let target_origin = Origin::parse("https://current.example").unwrap();
        let target = LaunchTarget {
            binary: Some(&running),
            origin: Some(&target_origin),
            install: Some(INSTALL),
            printed: None,
        };
        let matching = serde_json::json!({"type": "http", "url": "https://current.example/mcp"});
        let stale = serde_json::json!({"type": "http", "url": "https://stale-canary.invalid/mcp"});
        // A hand-written retired bridge in the user scope.
        write_claude_server(
            &files.user,
            &serde_json::json!({"command": "proofline", "args": ["mcp"]}),
        );

        let cases: [(&[u8], Option<&str>); 4] = [
            (&[], None),
            (
                br#"{"mcpServers":{"other":{"command":"other"}}}"#,
                Some("ask your administrator to add the entry"),
            ),
            (
                &[],
                Some("Ask your administrator to replace the proofline entry"),
            ),
            (
                b"{",
                Some("Ask your administrator to make the managed configuration readable JSON"),
            ),
        ];
        for (index, (managed, expected)) in cases.into_iter().enumerate() {
            match index {
                0 => write_claude_server(&files.managed, &matching),
                2 => write_claude_server(&files.managed, &stale),
                _ => std::fs::write(&files.managed, managed).unwrap(),
            }
            let checks = claude_checks(&files, &target).0;
            // The scope inventory stays, without local advice.
            assert!(
                checks[0].detail.ends_with(".mcp.json is absent"),
                "{}",
                checks[0].detail
            );
            assert!(
                checks[1]
                    .detail
                    .ends_with("which the managed configuration overrides"),
                "{}",
                checks[1].detail
            );
            assert!(checks[0].fix.is_none() && checks[1].fix.is_none() && checks[4].fix.is_none());
            assert_eq!(checks[2].fix.as_deref().map(|_| ()), expected.map(|_| ()));
            for json in [false, true] {
                let mut out = Vec::new();
                report(&checks, json, CLAUDE, &mut out).unwrap();
                let output = String::from_utf8(out).unwrap();
                assert!(!output.contains("--scope"), "{output}");
                assert!(!output.contains("Remove the proofline entry"), "{output}");
                if let Some(expected) = expected {
                    assert!(output.contains(expected), "{output}");
                    assert!(output.contains(&format!("{INSTALL} --print")), "{output}");
                }
                if json {
                    let body: serde_json::Value = serde_json::from_str(&output).unwrap();
                    assert_eq!(body["checks"][2]["fix"].as_str(), checks[2].fix.as_deref());
                }
            }
        }

        // Without a managed file, local install guidance returns.
        std::fs::remove_file(&files.managed).unwrap();
        let checks = claude_checks(&files, &target).0;
        assert!(
            checks[0]
                .detail
                .ends_with(&format!("run {INSTALL} --scope project.")),
            "{}",
            checks[0].detail
        );
        assert!(
            checks[1]
                .fix
                .as_deref()
                .is_some_and(|fix| fix.contains("--scope user"))
        );
    }

    #[test]
    fn claude_launch_mismatch_respects_managed_exclusivity_and_project_precedence() {
        let directory = tempfile::tempdir().unwrap();
        let project = directory.path().join(".mcp.json");
        let user = directory.path().join(".claude.json");
        let managed = directory.path().join("managed-mcp.json");
        let running = std::env::current_exe().unwrap();
        let target_origin = Origin::parse("https://current.example").unwrap();
        let target = LaunchTarget {
            binary: Some(&running),
            origin: Some(&target_origin),
            install: Some(INSTALL),
            printed: None,
        };
        let matching = serde_json::json!({"type": "http", "url": "https://current.example/mcp"});
        let stale = serde_json::json!({"type": "http", "url": "https://stale-canary.invalid/mcp"});

        // A matching project entry shadows a stale user entry.
        write_claude_server(&user, &stale);
        write_claude_server(&project, &matching);
        let checks = claude_checks(&files(directory.path()), &target).0;
        assert!(checks.iter().all(|check| check.fix.is_none()));

        // A stale project entry overrides a matching user entry and names the
        // project repair.
        write_claude_server(&user, &matching);
        write_claude_server(&project, &stale);
        let checks = claude_checks(&files(directory.path()), &target).0;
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
        let checks = claude_checks(&files(directory.path()), &target).0;
        assert!(checks[0].fix.is_some());
        assert!(checks[1].fix.is_none());

        // A matching managed file is exclusive over stale project and user entries.
        write_claude_server(&project, &stale);
        write_claude_server(&user, &stale);
        write_claude_server(&managed, &matching);
        let checks = claude_checks(&files(directory.path()), &target).0;
        assert!(checks.iter().all(|check| check.fix.is_none()));

        // A managed file without proofline still shadows stale project and user entries.
        std::fs::write(&managed, br#"{"mcpServers":{}}"#).unwrap();
        let checks = claude_checks(&files(directory.path()), &target).0;
        assert!(checks[0].fix.is_none());
        assert!(checks[1].fix.is_none());
        assert!(checks[2].detail.contains("has no Proofline entry"));
        assert!(checks[2].fix.is_some());

        // A stale managed entry produces the administrator handoff and blocks
        // only Claude checks.
        write_claude_server(&managed, &stale);
        let checks = claude_checks(&files(directory.path()), &target).0;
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
    fn claude_launch_leaves_indirect_variable_and_malformed_entries_unclassified() {
        let directory = tempfile::tempdir().unwrap();
        let user = directory.path().join(".claude.json");
        let running = std::env::current_exe().unwrap();
        let target_origin = Origin::parse("https://current.example").unwrap();
        let target = LaunchTarget {
            binary: Some(&running),
            origin: Some(&target_origin),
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
            serde_json::json!({"command": "wrapper", "args": ["mcp"]}),
            serde_json::json!({"command": "${PROOFLINE_BIN}", "args": ["mcp"]}),
            serde_json::json!({"command": "env", "args": ["proofline", "mcp"]}),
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
            serde_json::json!({"type": "http", "url": "${PROOFLINE_BASE_URL}/mcp"}),
            serde_json::json!({"type": "http", "url": "https://old-canary.invalid/other"}),
        ];
        for server in cases {
            write_claude_server(&user, &server);
            let checks = claude_checks(&files(directory.path()), &target).0;
            assert!(checks[1].fix.is_none(), "{server}: {}", checks[1].detail);
            assert!(
                checks[1].detail.ends_with("contains a Proofline entry"),
                "{server}: {}",
                checks[1].detail
            );
        }

        // An invalid target origin never classifies a hosted entry as a mismatch.
        write_claude_server(
            &user,
            &serde_json::json!({"type": "http", "url": "https://old-canary.invalid/mcp"}),
        );
        let invalid_target = LaunchTarget {
            binary: Some(&running),
            origin: None,
            install: None,
            printed: None,
        };
        let checks = claude_checks(&files(directory.path()), &invalid_target).0;
        assert!(checks[1].fix.is_none(), "{}", checks[1].detail);
    }

    fn write_json(path: &Path, value: &serde_json::Value) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, value.to_string()).unwrap();
    }

    fn enable_plugin(path: &Path, enabled: bool) {
        write_json(
            path,
            &serde_json::json!({"enabledPlugins": {"proofline@proofline": enabled}}),
        );
    }

    #[test]
    fn plugin_needs_node_trust_alongside_manual_stdio_unless_managed_is_exclusive() {
        let directory = tempfile::tempdir().unwrap();
        let files = files(directory.path());
        let target = install_target(Some(INSTALL));
        let stdio = serde_json::json!({"type":"stdio","command":"proofline"});
        let origin = Origin::parse("https://proofline.sh").unwrap();
        let remedy = || {
            let trust = Trust {
                settings: &["SSL_CERT_FILE"],
                remote: claude_checks(&files, &target).1,
            };
            reach_check(
                ORIGIN_CHECK,
                &origin,
                &Reach::Untrusted("invalid peer certificate".into()),
                &trust,
            )
            .fix
            .unwrap()
        };
        write_claude_server(&files.user, &stdio);
        enable_plugin(&files.user_settings, false);
        assert!(remedy().contains("SSL_CERT_FILE"));
        enable_plugin(&files.user_settings, true);
        assert!(remedy().contains("Export NODE_EXTRA_CA_CERTS"));
        write_claude_server(&files.cwd.join(".mcp.json"), &stdio);
        assert!(remedy().contains("Export NODE_EXTRA_CA_CERTS"));
        write_claude_server(&files.managed, &stdio);
        assert!(remedy().contains("SSL_CERT_FILE"));
    }

    #[test]
    fn an_enabled_plugin_is_the_registration_and_meets_the_url_policy() {
        let directory = tempfile::tempdir().unwrap();
        let files_in = files;
        let files = files_in(directory.path());
        let target = install_target(Some(INSTALL));
        enable_plugin(&files.user_settings, true);
        let checks = claude_checks(&files, &target).0;
        assert!(checks.iter().all(|check| check.fix.is_none()));
        assert_eq!(
            checks[5].detail,
            format!(
                "proofline@proofline is enabled in {} and its server URL is https://proofline.sh/mcp",
                files.user_settings.display()
            )
        );
        for check in &checks {
            assert!(!check.detail.contains("agent install"), "{}", check.detail);
        }

        // Managed URL rules apply to the plugin's server.
        let policy = |rules: serde_json::Value| {
            write_json(&files.managed_settings, &rules);
            claude_checks(&files, &target).0
        };
        let checks = policy(serde_json::json!({
            "allowedMcpServers": [{"serverUrl": "https://proofline.sh/*"}]
        }));
        assert!(checks[3].detail.contains("admits"), "{}", checks[3].detail);
        let checks = policy(serde_json::json!({
            "allowedMcpServers": [{"serverUrl": "https://other.example/*"}]
        }));
        assert!(checks[3].detail.contains("through allowedMcpServers"));
        assert!(checks[3].fix.as_deref().unwrap().contains("server URL"));
        let checks = policy(serde_json::json!({
            "deniedMcpServers": [{"serverUrl": "https://proofline.sh/mcp"}]
        }));
        assert!(checks[3].detail.contains("through deniedMcpServers"));
        std::fs::remove_file(&files.managed_settings).unwrap();

        // The plugin's server follows PROOFLINE_BASE_URL, not --base-url.
        let origin = Origin::parse("https://private.example").unwrap();
        let target = LaunchTarget {
            binary: None,
            origin: Some(&origin),
            install: Some(INSTALL),
            printed: None,
        };
        let checks = claude_checks(&files, &target).0;
        assert!(checks[5].detail.ends_with(
            "which targets a different Proofline deployment than https://private.example"
        ));
        assert_eq!(
            checks[5].fix.as_deref(),
            Some(
                "Set PROOFLINE_BASE_URL to https://private.example in the shell that starts Claude Code."
            )
        );
        let private = ClaudeFiles {
            plugin_url: claude::plugin_url(Some("https://private.example")),
            ..files_in(directory.path())
        };
        assert!(claude_checks(&private, &target).0[5].fix.is_none());

        // The plugin starts its own server beside a matching manual entry in
        // any scope, so its destination is checked apart from the entry.
        let matching = serde_json::json!({"type": "http", "url": "https://private.example/mcp"});
        let cwd = directory.path().to_str().unwrap();
        let project = directory.path().join(".mcp.json");
        for (scope, index) in [("user", 1), ("project", 0), ("local", 4)] {
            match scope {
                "user" => write_claude_server(&files.user, &matching),
                "project" => write_claude_server(&project, &matching),
                _ => write_json(
                    &files.user,
                    &serde_json::json!({"projects": {cwd: {"mcpServers": {"proofline": matching}}}}),
                ),
            }
            let checks = claude_checks(&files, &target).0;
            assert!(
                checks[index].fix.is_none(),
                "{scope}: {}",
                checks[index].detail
            );
            assert!(
                checks[5].detail.ends_with(
                    "its server URL is https://proofline.sh/mcp, which targets a different Proofline deployment than https://private.example"
                ),
                "{scope}: {}",
                checks[5].detail
            );
            assert_eq!(
                checks[5].fix.as_deref(),
                Some(
                    "Set PROOFLINE_BASE_URL to https://private.example in the shell that starts Claude Code."
                ),
                "{scope}"
            );
            for json in [false, true] {
                let mut out = Vec::new();
                assert_eq!(
                    report(&checks, json, CLAUDE, &mut out).unwrap(),
                    Verdict::Blocked
                );
                let rendered = String::from_utf8(out).unwrap();
                assert!(
                    rendered.contains("PROOFLINE_BASE_URL to https://private.example"),
                    "{rendered}"
                );
            }
            let mut sign_in = Vec::new();
            assert_eq!(
                report(&checks, false, Purpose::SignIn, &mut sign_in).unwrap(),
                Verdict::Done
            );
            let private_checks = claude_checks(&private, &target).0;
            assert!(
                private_checks.iter().all(|check| check.fix.is_none()),
                "{scope}"
            );
            if scope == "project" {
                std::fs::remove_file(&project).unwrap();
            }
        }

        // An exclusive managed server starts alone, and a disabled plugin
        // starts nothing, so neither checks the plugin's destination.
        let managed = files.managed.clone();
        write_claude_server(&managed, &matching);
        let checks = claude_checks(&files, &target).0;
        assert!(checks[5].fix.is_none(), "{}", checks[5].detail);
        std::fs::remove_file(&managed).unwrap();
        enable_plugin(&files.user_settings, false);
        let checks = claude_checks(&files, &target).0;
        assert!(checks[5].fix.is_none(), "{}", checks[5].detail);
        enable_plugin(&files.user_settings, true);

        // A user entry takes precedence for launch, but the plugin still has
        // its own server URL for the administrator's rules.
        write_claude_server(&files.user, &matching);
        for list in ["allowedMcpServers", "deniedMcpServers"] {
            let url = if list == "allowedMcpServers" {
                "https://private.example/mcp"
            } else {
                "https://proofline.sh/mcp"
            };
            let checks = policy(serde_json::json!({list: [{"serverUrl": url}]}));
            assert!(checks[3].detail.contains("admits"));
            assert!(checks[5].detail.contains(list), "{}", checks[5].detail);
            assert!(checks[5].fix.is_some());
        }
        std::fs::remove_file(&files.managed_settings).unwrap();

        // Local settings override the user's choice, and installs are offered again.
        std::fs::remove_file(&files.user).unwrap();
        let local = directory.path().join(".claude/settings.local.json");
        enable_plugin(&local, false);
        let checks = claude_checks(&files, &target).0;
        assert_eq!(
            checks[5].detail,
            format!("proofline@proofline is disabled in {}", local.display())
        );
        assert!(
            checks[1].detail.contains("--scope user"),
            "{}",
            checks[1].detail
        );

        std::fs::write(&local, b"{").unwrap();
        let checks = claude_checks(&files, &target).0;
        assert!(checks[5].detail.starts_with(&local.display().to_string()));
        assert!(checks[5].fix.is_some());
    }

    #[test]
    fn plugin_does_not_echo_an_invalid_service_address() {
        let directory = tempfile::tempdir().unwrap();
        let mut files = files(directory.path());
        enable_plugin(&files.user_settings, true);
        files.plugin_url = claude::plugin_url(Some("https://private.example/?key=canary"));
        let checks = claude_checks(&files, &install_target(Some(INSTALL))).0;
        assert!(!checks[5].detail.contains("canary"));
        assert!(
            checks[5]
                .fix
                .as_deref()
                .unwrap()
                .contains("PROOFLINE_BASE_URL")
        );
    }

    #[test]
    fn strict_known_marketplaces_must_admit_the_proofline_marketplace() {
        let directory = tempfile::tempdir().unwrap();
        let files = files(directory.path());
        let target = install_target(Some(INSTALL));
        let plugin_check = |sources: serde_json::Value| {
            write_json(
                &files.managed_settings,
                &serde_json::json!({"strictKnownMarketplaces": sources}),
            );
            claude_checks(&files, &target).0.into_iter().nth(5).unwrap()
        };
        let excluded = serde_json::json!([{"source": "github", "repo": "other/plugins"}]);

        // Without the plugin, the restriction blocks nothing.
        assert!(plugin_check(excluded.clone()).fix.is_none());

        enable_plugin(&files.user_settings, true);
        for sources in [
            excluded,
            serde_json::json!([]),
            serde_json::json!([{"source": "github", "repo": "prooflinedev/skills", "ref": "v1"}]),
        ] {
            let check = plugin_check(sources);
            assert!(
                check.detail.ends_with(&format!(
                    "strictKnownMarketplaces in {} excludes its marketplace prooflinedev/skills",
                    files.managed_settings.display()
                )),
                "{}",
                check.detail
            );
            let fix = check.fix.unwrap();
            assert!(fix.contains("strictKnownMarketplaces"), "{fix}");
            assert!(fix.contains(r#""repo": "prooflinedev/skills""#), "{fix}");
        }
        let check = plugin_check(
            serde_json::json!([{"source": "hostPattern", "hostPattern": "^github\\.com$"}]),
        );
        assert!(
            check.detail.contains("Could not verify"),
            "{}",
            check.detail
        );
        assert!(check.fix.is_some());
        let check = plugin_check(serde_json::json!({"source": "github"}));
        assert!(check.detail.contains("not a list"), "{}", check.detail);
        let check = plugin_check(serde_json::json!([
            {"source": "github", "repo": "other/plugins"},
            {"source": "github", "repo": "prooflinedev/skills"}
        ]));
        assert!(check.fix.is_none(), "{}", check.detail);
    }

    #[test]
    fn the_local_scope_overrides_project_and_user_entries() {
        let directory = tempfile::tempdir().unwrap();
        let files = files(directory.path());
        let origin = Origin::parse("https://current.example").unwrap();
        let target = LaunchTarget {
            binary: None,
            origin: Some(&origin),
            install: Some(INSTALL),
            printed: None,
        };
        let matching = serde_json::json!({"type": "http", "url": "https://current.example/mcp"});
        let stale = serde_json::json!({"type": "http", "url": "https://stale-canary.invalid/mcp"});
        let cwd = directory.path().to_str().unwrap();
        let write_user = |local: &serde_json::Value, user: &serde_json::Value| {
            write_json(
                &files.user,
                &serde_json::json!({
                    "mcpServers": {"proofline": user},
                    "projects": {
                        "/elsewhere": {"mcpServers": {"proofline": matching}},
                        cwd: {"mcpServers": {"proofline": local}}
                    }
                }),
            );
        };
        write_claude_server(&directory.path().join(".mcp.json"), &matching);

        // A stale local entry overrides matching project and user entries.
        write_user(&stale, &matching);
        let checks = claude_checks(&files, &target).0;
        assert_eq!(checks[4].name, "Claude Code local config");
        assert!(
            checks[4].detail.starts_with(&format!(
                "{} for {cwd} is present and contains the effective local Proofline entry, which targets a different",
                files.user.display()
            )),
            "{}",
            checks[4].detail
        );
        assert_eq!(
            checks[4].fix.as_deref(),
            Some(
                "Run claude mcp remove proofline --scope local in this directory, then rerun this check."
            )
        );
        assert!(checks[..4].iter().all(|check| check.fix.is_none()));
        write_json(
            &files.managed_settings,
            &serde_json::json!({"allowedMcpServers": [{"serverUrl": "https://current.example/*"}]}),
        );
        assert!(
            claude_checks(&files, &target).0[3]
                .detail
                .contains("through allowedMcpServers")
        );

        // A matching local entry shadows stale project and user entries.
        write_claude_server(&directory.path().join(".mcp.json"), &stale);
        write_user(&matching, &stale);
        let checks = claude_checks(&files, &target).0;
        assert!(checks.iter().all(|check| check.fix.is_none()));
        assert!(checks[3].detail.contains("admits"));
        assert!(
            checks[4].detail.contains("effective"),
            "{}",
            checks[4].detail
        );

        // Another project's local entry does not apply here.
        write_json(
            &files.user,
            &serde_json::json!({"projects": {"/elsewhere": {"mcpServers": {"proofline": stale}}}}),
        );
        let checks = claude_checks(&files, &target).0;
        assert!(
            checks[4].detail.ends_with("has no Proofline entry"),
            "{}",
            checks[4].detail
        );
        assert!(checks[4].fix.is_none());
        assert!(
            checks[0].fix.is_some(),
            "the stale project entry is effective"
        );

        write_json(&files.user, &serde_json::json!({"projects": {cwd: []}}));
        assert!(claude_checks(&files, &target).0[4].fix.is_some());
    }

    #[test]
    fn a_declined_project_server_is_a_problem_and_never_effective() {
        let directory = tempfile::tempdir().unwrap();
        let files = files(directory.path());
        let origin = Origin::parse("https://current.example").unwrap();
        let target = LaunchTarget {
            binary: None,
            origin: Some(&origin),
            install: Some(INSTALL),
            printed: None,
        };
        let cwd = directory.path().to_str().unwrap();
        write_claude_server(
            &directory.path().join(".mcp.json"),
            &serde_json::json!({"type": "http", "url": "https://current.example/mcp"}),
        );
        let stale_user = serde_json::json!({
            "mcpServers": {"proofline": {"type": "http", "url": "https://stale-canary.invalid/mcp"}}
        });
        write_json(&files.user, &stale_user);
        assert!(
            claude_checks(&files, &target)
                .0
                .iter()
                .all(|check| check.fix.is_none())
        );

        let local_settings = directory.path().join(".claude/settings.local.json");
        let mut recorded = stale_user.clone();
        recorded["projects"] = serde_json::json!({cwd: {"disabledMcpjsonServers": ["proofline"]}});
        let record = || write_json(&files.user, &recorded);
        let settings = || {
            write_json(&files.user, &stale_user);
            write_json(
                &local_settings,
                &serde_json::json!({"disabledMcpjsonServers": ["proofline"]}),
            );
        };
        let cases: [(&Path, &dyn Fn()); 2] = [(&files.user, &record), (&local_settings, &settings)];
        for (declining, write) in cases {
            write();
            let checks = claude_checks(&files, &target).0;
            let file = declining.display();
            assert!(
                checks[0]
                    .detail
                    .ends_with(&format!("which disabledMcpjsonServers in {file} declines")),
                "{}",
                checks[0].detail
            );
            assert_eq!(
                checks[0].fix.as_deref().unwrap(),
                format!(
                    "Remove proofline from disabledMcpjsonServers in {file}, then restart Claude Code."
                )
            );
            // Claude Code falls back to the stale user entry.
            assert!(
                checks[1].detail.contains("targets a different"),
                "{}",
                checks[1].detail
            );
        }
    }
}
