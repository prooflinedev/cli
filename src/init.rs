//! `proofline init`: the one command the console's setup prompt runs. It
//! signs in, waits for the organization's GitHub App installation, and prints
//! the setup brief for a coding agent or a short summary for a person at a
//! terminal. It reads installation only through `get_setup_status`. An
//! organization whose code lives on another provider gets no GitHub blocker,
//! so init reports an installation only from the status's positive receipt,
//! the installation settings address.

use std::io::{IsTerminal as _, Write as _};
use std::time::Duration;

use clap::Args;
use secrecy::SecretString;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::api::{ApiError, Http, McpHttpError};
use crate::clerk_pkce::AuthorizationRefused;
use crate::credentials::{self, Credential, CredentialError};
use crate::device::{self, DeviceError};
use crate::mcp::{self, McpError};
use crate::origin::Origin;
use crate::{
    LoginArgs, StorageRefused, Verdict, config, login, merged_scopes, progress, say, setup,
};

/// The blocker for an organization with no GitHub App installation.
const NOT_INSTALLED: &str = "GITHUB_NOT_INSTALLED";
/// The blocker for an installation request a GitHub organization owner has
/// not approved yet. The next step is the owner's, not another install.
const APPROVAL_PENDING: &str = "GITHUB_APPROVAL_PENDING";
const DEFAULT_POLL: Duration = Duration::from_secs(5);
const MAX_POLL: Duration = Duration::from_secs(30);
/// Gap lines the terminal summary shows before it points to `setup status`.
const SUMMARY_GAPS: usize = 6;

#[derive(Debug, Args)]
pub(crate) struct InitArgs {
    /// Minutes to wait for the GitHub App installation. 0 checks once.
    #[arg(long, default_value_t = 15, value_name = "MINUTES")]
    timeout: u64,
    /// Print the sign-in and install addresses instead of opening a browser.
    #[arg(long)]
    no_browser: bool,
    /// The organization to sign in to, as github/LOGIN, when a browser
    /// sign-in is needed.
    #[arg(long, value_name = "github/LOGIN")]
    organization: Option<String>,
    /// Print the full setup brief for a coding agent, even in a terminal.
    #[arg(long)]
    brief: bool,
}

/// Why `init` stopped short. Each maps to its own exit code.
#[derive(Debug)]
enum Stop {
    /// The person or Proofline refused the sign-in, or refused the token.
    Refused(String),
    /// Proofline could not be reached, failed or sent an unreadable answer.
    Unavailable(String),
}

/// What one setup status read says about the GitHub App.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Installation {
    /// A connected or suspended installation, shown by the settings address
    /// setup status names only for one.
    Recorded,
    /// No GitHub blocker and no installation receipt. The server raises no
    /// GitHub blocker for an organization on another provider, and an older
    /// server may send no receipt, so the read proves neither an installation
    /// nor a need for one. Waiting would not change it.
    Unconfirmed,
    /// No installation yet, with the address that installs the App.
    Missing { install_url: Option<String> },
    /// A requested installation waits for a GitHub organization owner, with
    /// the server's sentence and the address of its recorded action, which
    /// shows the request to the owner.
    Pending {
        detail: Option<String>,
        request_url: Option<String>,
    },
}

pub(crate) async fn run(
    http: Http,
    token: Option<SecretString>,
    org: Option<Uuid>,
    args: &InitArgs,
) -> anyhow::Result<Verdict> {
    let wait = Duration::from_secs(args.timeout.saturating_mul(60));
    if tokio::time::Instant::now().checked_add(wait).is_none() {
        anyhow::bail!("--timeout is too large");
    }
    let outcome = match sign_in(&http, token, org, args).await? {
        Ok((credential, reused)) => {
            match wait_for_installation(&http, &credential, args, wait).await {
                // A stored sign-in's setup grant ends with the browser session
                // that approved it; a fresh sign-in renews it.
                Err(Stop::Refused(reason)) if reused => {
                    say(&format!(
                        "The stored sign-in was refused for setup ({reason}). Signing in again."
                    ));
                    let scopes = setup_scopes(credential.scope.as_deref());
                    match device_sign_in(&http, Some(credential.organization_id), scopes, args)
                        .await?
                    {
                        Ok(credential) => wait_for_installation(&http, &credential, args, wait)
                            .await
                            .map(|(state, status)| (state, status, credential.organization_id)),
                        Err(stop) => Err(stop),
                    }
                }
                outcome => {
                    outcome.map(|(state, status)| (state, status, credential.organization_id))
                }
            }
        }
        Err(stop) => Err(stop),
    };
    Ok(match outcome {
        Ok((
            state @ (Installation::Recorded | Installation::Unconfirmed),
            status,
            organization,
        )) => {
            let installed = state == Installation::Recorded;
            let mut stdout = std::io::stdout().lock();
            // A coding agent or script captures standard output and reads the
            // brief; a person at a terminal gets the summary.
            if args.brief || !stdout.is_terminal() {
                say(&format!("{} The setup brief follows.", app_line(installed)));
                write!(stdout, "{}", setup::GUIDE)?;
            } else {
                for line in summary(&status, installed, http.origin(), organization) {
                    writeln!(stdout, "{line}")?;
                }
            }
            Verdict::Done
        }
        Ok((Installation::Missing { install_url }, ..)) => {
            say(&format!(
                "The GitHub App installation was not recorded within {} minutes. {} then rerun the same init command.",
                args.timeout,
                if install_url.is_some() {
                    "Install it at the address above,"
                } else {
                    "Run `proofline setup` to install it,"
                }
            ));
            Verdict::NotComplete
        }
        Ok((Installation::Pending { request_url, .. }, ..)) => {
            say(&format!(
                "No GitHub organization owner approved the GitHub App request within {} minutes. {} then rerun the same init command.",
                args.timeout,
                if request_url.is_some() {
                    "Ask an organization owner to approve it at the address above,"
                } else {
                    "Ask an organization owner to approve it on GitHub,"
                }
            ));
            Verdict::NotComplete
        }
        Err(Stop::Refused(reason)) => {
            say(&format!("proofline: {reason}"));
            say("`proofline setup guide` prints the setup brief without a sign-in.");
            Verdict::Refused
        }
        Err(Stop::Unavailable(reason)) => {
            say(&format!("proofline: {reason}"));
            Verdict::Unavailable
        }
    })
}

/// The credential to set up with, and whether it is a reused stored sign-in.
/// The outer error is a local failure, such as a keychain write.
async fn sign_in(
    http: &Http,
    token: Option<SecretString>,
    org: Option<Uuid>,
    args: &InitArgs,
) -> anyhow::Result<Result<(Credential, bool), Stop>> {
    if token.is_some() {
        return Ok(credentials::load(http.origin(), token, org)
            .await
            .map(|credential| (credential, false))
            .map_err(|error| match error {
                CredentialError::OrganizationUnavailable(_) => Stop::Unavailable(error.to_string()),
                _ => Stop::Refused(error.to_string()),
            }));
    }
    let stored = credentials::load(http.origin(), None, org).await.ok();
    let scopes = match stored {
        Some(stored) if reusable(&stored, device::now()) => {
            say(&format!(
                "Using the stored sign-in for organization {}.",
                stored.organization_id
            ));
            return Ok(Ok((stored, true)));
        }
        stored => setup_scopes(stored.and_then(|stored| stored.scope).as_deref()),
    };
    Ok(device_sign_in(http, org, scopes, args)
        .await?
        .map(|credential| (credential, false)))
}

/// A stored sign-in serves setup while it holds every setup scope and has not
/// expired. One that lacks a setup scope, such as `org:configure`, signs in
/// again, so `proofline init` adds the configuration access the configure
/// skill sends people to it for.
fn reusable(stored: &Credential, now: u64) -> bool {
    stored.scope.as_deref().is_some_and(|scope| {
        let held: Vec<&str> = scope.split_whitespace().collect();
        config::SETUP_SCOPES
            .iter()
            .all(|scope| held.contains(scope))
    }) && stored.expires_at.is_none_or(|expires_at| expires_at > now)
}

/// The stored sign-in's scopes plus the setup scopes, so a new sign-in keeps
/// scopes such as `scans:request` that the stored one held.
fn setup_scopes(stored: Option<&str>) -> Vec<String> {
    let setup = config::SETUP_SCOPES.map(str::to_owned);
    match stored {
        Some(scope) if !scope.trim().is_empty() => merged_scopes(Some(scope), &setup),
        _ => setup.to_vec(),
    }
}

async fn device_sign_in(
    http: &Http,
    org: Option<Uuid>,
    scopes: Vec<String>,
    args: &InitArgs,
) -> anyhow::Result<Result<Credential, Stop>> {
    let login_args = LoginArgs {
        mcp: false,
        scopes,
        add_scopes: Vec::new(),
        scoped: true,
        no_browser: args.no_browser,
        organization: args.organization.clone(),
    };
    match login(http, &login_args, org, false).await {
        Ok(credential) => Ok(Ok(credential)),
        Err(error) => sign_in_stop(error).map(Err),
    }
}

/// Sorts a failed sign-in into a refusal, an unavailable Proofline, or a
/// local failure that stays an error.
fn sign_in_stop(error: anyhow::Error) -> anyhow::Result<Stop> {
    if let Some(refused) = error.downcast_ref::<AuthorizationRefused>() {
        return Ok(Stop::Refused(refused.to_string()));
    }
    if let Some(StorageRefused(message)) = error.downcast_ref::<StorageRefused>() {
        return Ok(Stop::Refused(message.clone()));
    }
    // A sign-in configuration read, such as Clerk discovery, fails with a
    // bare API error before any device request.
    if let Some(api) = error.downcast_ref::<ApiError>()
        && unavailable(api)
    {
        return Ok(Stop::Unavailable(format!("{error:#}")));
    }
    let Some(device) = error.downcast_ref::<DeviceError>() else {
        return Err(error);
    };
    Ok(match device {
        DeviceError::Api(api) if unavailable(api) => Stop::Unavailable(device.to_string()),
        _ => Stop::Refused(device.to_string()),
    })
}

fn unavailable(error: &ApiError) -> bool {
    error
        .status()
        .is_none_or(|status| status >= 500 || status == 429)
}

/// Reads setup status until it records an installation or `wait` passes.
/// The wait starts after sign-in, so a slow approval does not shorten it.
/// Returns `Installation::Recorded` or `Installation::Unconfirmed` at once,
/// or the state the last read saw when the
/// wait passed first, with that read's status.
async fn wait_for_installation(
    http: &Http,
    credential: &Credential,
    args: &InitArgs,
    wait: Duration,
) -> Result<(Installation, Value), Stop> {
    let deadline = tokio::time::Instant::now() + wait;
    let mut announced = None;
    let mut progress: Option<progress::Wait> = None;
    loop {
        let status = match &progress {
            Some(progress) => progress.during(setup_status(http, credential)).await,
            None => setup_status(http, credential).await,
        }?;
        let current = installation(&status);
        if matches!(current, Installation::Recorded | Installation::Unconfirmed) {
            return Ok((current, status));
        }
        // A changed state is announced again even when its address is the
        // same, as when a member's request turns a missing App into a wait
        // for an owner.
        if announced.as_ref() != Some(&current) {
            match &current {
                Installation::Missing { install_url } => {
                    announce_install(install_url.as_deref(), args.no_browser);
                }
                Installation::Pending {
                    detail,
                    request_url,
                } => announce_pending(detail.as_deref(), request_url.as_deref()),
                Installation::Recorded | Installation::Unconfirmed => {}
            }
            announced = Some(current.clone());
        }
        let progress = progress::show(
            &mut progress,
            match current {
                Installation::Pending { .. } => {
                    "Waiting for an owner to approve the GitHub App installation"
                }
                _ => "Waiting for the GitHub App installation",
            }
            .to_owned(),
        );
        let pause = poll_interval(&status);
        if tokio::time::Instant::now() + pause > deadline {
            return Ok((current, status));
        }
        progress.during(tokio::time::sleep(pause)).await;
    }
}

/// The terminal summary of an organization init stopped waiting for: the
/// sign-in, what the status says of the App, the status read's setup gaps, and
/// the next commands. Setup status carries no organization name, so the
/// summary names the organization by its ID. Each command that reads the
/// organization names it and a non-default origin, so a copy run from the same
/// shell keeps a target given only on init's command line.
fn summary(status: &Value, installed: bool, origin: &Origin, organization: Uuid) -> Vec<String> {
    let prefix = setup::command_prefix(Some(origin), Some(organization));
    let mut lines = vec![
        format!("Signed in to Proofline organization {organization}."),
        app_line(installed).to_owned(),
    ];
    match setup::status_lines(status, &prefix, setup::Layout::Lines) {
        Ok(Some(gaps)) if gaps.len() == 1 && gaps[0] == "Setup has no gaps." => {
            lines.extend(gaps);
        }
        Ok(Some(gaps)) => {
            lines.push("Setup gaps:".to_owned());
            let more = gaps.len().saturating_sub(SUMMARY_GAPS);
            lines.extend(
                gaps.into_iter()
                    .take(SUMMARY_GAPS)
                    .map(|gap| format!("  {gap}")),
            );
            if more > 0 {
                lines.push(format!("  and {more} more."));
            }
        }
        // An older server sends no gap list; `setup status` below reads it.
        Ok(None) => {}
        Err(error) => lines.push(format!("Setup gaps could not be read: {error:#}.")),
    }
    // The guide is offline and needs no target.
    let steps = [
        (
            format!("{prefix}review"),
            "review this checkout's changes; add --repo OWNER/REPO --pr N for a pull request",
        ),
        (
            format!("{prefix}setup status"),
            "list setup gaps and the commands that close them",
        ),
        (
            "proofline setup guide".to_owned(),
            "print the full setup brief for a coding agent",
        ),
    ];
    let width = steps
        .iter()
        .map(|(command, _)| command.len())
        .max()
        .unwrap_or(0);
    lines.extend([String::new(), "Next steps:".to_owned()]);
    lines.extend(
        steps
            .iter()
            .map(|(command, purpose)| format!("  {command:width$}   {purpose}")),
    );
    lines
}

/// What the status read says of the GitHub App once init stops waiting.
fn app_line(installed: bool) -> &'static str {
    if installed {
        "The GitHub App is installed."
    } else {
        "Setup status neither records a GitHub App installation nor asks for one, as for an organization whose code is on another provider. `proofline setup status` lists what setup needs."
    }
}

/// Names the owner's approval as the next step. It opens no browser: the
/// requester already asked, and a new install window invites a second request.
fn announce_pending(detail: Option<&str>, request_url: Option<&str>) {
    say(
        "The GitHub App installation waits for a GitHub organization owner to approve the request. Installing it again does not replace that approval.",
    );
    if let Some(detail) = detail {
        say(detail);
    }
    if let Some(address) = request_url {
        say("An organization owner approves the request at this address:");
        say(address);
    }
    say("Waiting for the approval...");
}

fn announce_install(install_url: Option<&str>, no_browser: bool) {
    let Some(address) = install_url else {
        say(
            "The organization has no GitHub App installation, and setup status names no install address. Run `proofline setup` to open installation. Waiting for the installation...",
        );
        return;
    };
    let opened = !no_browser
        && address
            .parse::<url::Url>()
            .is_ok_and(|address| webbrowser::open(address.as_str()).is_ok());
    say(if opened {
        "The organization has no GitHub App installation. Install it in the browser window that opened. If none did, open this address:"
    } else {
        "The organization has no GitHub App installation. Open this address in a browser to install it:"
    });
    say(address);
    say("Waiting for the installation...");
}

async fn setup_status(http: &Http, credential: &Credential) -> Result<Value, Stop> {
    let value = match mcp::call(http, credential, "get_setup_status", json!({})).await {
        Ok(value) => value,
        Err(McpError::Http(McpHttpError::Http(status @ (401 | 403)))) => {
            return Err(Stop::Refused(format!(
                "Proofline refused the token with HTTP {status}"
            )));
        }
        Err(error) => return Err(Stop::Unavailable(format!("setup status: {error}"))),
    };
    if value.get("isError").and_then(Value::as_bool) != Some(true) {
        return value
            .pointer("/structuredContent/data")
            .cloned()
            .ok_or_else(|| Stop::Unavailable("setup status returned no data".to_owned()));
    }
    let error = value.pointer("/structuredContent/error");
    let message = error
        .and_then(|error| error.get("message"))
        .and_then(Value::as_str)
        .map_or_else(
            || "setup status was refused".to_owned(),
            crate::text::one_line,
        );
    Err(
        match error
            .and_then(|error| error.get("code"))
            .and_then(Value::as_str)
        {
            Some("NOT_AUTHENTICATED") => Stop::Refused(message),
            Some("NOT_AUTHORIZED") => Stop::Refused(format!(
                "{message}. Setup needs a browser-approved sign-in with setup:write; a personal token cannot carry it"
            )),
            _ => Stop::Unavailable(format!("setup status: {message}")),
        },
    )
}

/// Whether setup status records a GitHub App installation, read from its
/// blockers and installation settings address. A pending approval wins over a
/// missing App when both appear.
fn installation(status: &Value) -> Installation {
    let blockers = status
        .get("blockers")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let find = |code: &str| {
        blockers
            .iter()
            .find(|blocker| blocker.get("code").and_then(Value::as_str) == Some(code))
    };
    if let Some(blocker) = find(APPROVAL_PENDING) {
        return Installation::Pending {
            detail: blocker
                .get("detail")
                .and_then(Value::as_str)
                .map(crate::text::one_line)
                .filter(|detail| !detail.is_empty()),
            request_url: https(blocker.pointer("/action/external_url")),
        };
    }
    let Some(blocker) = find(NOT_INSTALLED) else {
        return if https(status.get("github_installation_settings_url")).is_some() {
            Installation::Recorded
        } else {
            Installation::Unconfirmed
        };
    };
    Installation::Missing {
        install_url: https(
            blocker
                .pointer("/action/external_url")
                .or_else(|| status.get("github_repository_access_url")),
        ),
    }
}

/// An address safe to print and open: HTTPS only.
fn https(value: Option<&Value>) -> Option<String> {
    value
        .and_then(Value::as_str)
        .filter(|address| address.starts_with("https://"))
        .map(str::to_owned)
}

/// The pause the server asks for between reads, within bounds.
fn poll_interval(status: &Value) -> Duration {
    status
        .get("refresh_after_ms")
        .and_then(Value::as_u64)
        .map_or(DEFAULT_POLL, |ms| {
            Duration::from_millis(ms).clamp(Duration::from_secs(1), MAX_POLL)
        })
}

#[cfg(test)]
mod tests {
    use secrecy::SecretString;
    use serde_json::json;
    use uuid::Uuid;

    use super::{
        DEFAULT_POLL, Installation, MAX_POLL, Stop, app_line, installation, poll_interval,
        reusable, setup_scopes, sign_in_stop, summary,
    };
    use crate::StorageRefused;
    use crate::api::ApiError;
    use crate::credentials::{Credential, Source};
    use crate::device::DeviceError;
    use crate::origin::{DEFAULT_ORIGIN, Origin};

    const INSTALL: &str = "https://github.com/apps/proofline/installations/new";

    #[test]
    fn a_missing_installation_waits_with_its_install_address() {
        let status = json!({"blockers": [
            {"code": "MODEL_MISSING"},
            {"code": "GITHUB_NOT_INSTALLED", "action": {"label": "Install the GitHub App", "external_url": INSTALL}},
        ]});
        assert_eq!(
            installation(&status),
            Installation::Missing {
                install_url: Some(INSTALL.to_owned())
            }
        );
    }

    #[test]
    fn a_pending_request_waits_for_the_owner_with_its_recorded_action() {
        let status = json!({"blockers": [
            {"code": "GITHUB_NOT_INSTALLED", "action": {"external_url": INSTALL}},
            {"code": "GITHUB_APPROVAL_PENDING", "detail": "An approval request is out.\nAn owner approves it.",
             "action": {"label": "Install the GitHub App", "external_url": INSTALL}},
        ]});
        assert_eq!(
            installation(&status),
            Installation::Pending {
                detail: Some("An approval request is out. An owner approves it.".to_owned()),
                request_url: Some(INSTALL.to_owned())
            }
        );
        // Without a recorded action, no other address stands in for it.
        let bare = json!({
            "blockers": [{"code": "GITHUB_APPROVAL_PENDING", "action": {"external_url": "http://github.com"}}],
            "github_repository_access_url": INSTALL,
        });
        assert_eq!(
            installation(&bare),
            Installation::Pending {
                detail: None,
                request_url: None
            }
        );
    }

    #[test]
    fn the_repository_access_address_stands_in_for_a_missing_action() {
        let status = json!({
            "blockers": [{"code": "GITHUB_NOT_INSTALLED"}],
            "github_repository_access_url": INSTALL,
        });
        assert_eq!(
            installation(&status),
            Installation::Missing {
                install_url: Some(INSTALL.to_owned())
            }
        );
        let unsafe_address = json!({"blockers": [
            {"code": "GITHUB_NOT_INSTALLED", "action": {"external_url": "javascript:alert(1)"}},
        ]});
        assert_eq!(
            installation(&unsafe_address),
            Installation::Missing { install_url: None }
        );
    }

    const SETTINGS: &str = "https://github.com/organizations/acme/settings/installations/7";

    #[test]
    fn other_blockers_do_not_hold_an_installed_organization() {
        for status in [
            json!({"blockers": [], "github_installation_settings_url": SETTINGS}),
            json!({"blockers": [{"code": "GITHUB_INSTALLATION_SUSPENDED"}, {"code": "MODEL_MISSING"}],
                "github_installation_settings_url": SETTINGS}),
            // GitHub Enterprise Server names its own host.
            json!({"blockers": [],
                "github_installation_settings_url": "https://git.acme.example/organizations/acme/settings/installations/7"}),
        ] {
            assert_eq!(installation(&status), Installation::Recorded, "{status}");
        }
        let enterprise = json!({"blockers": [{"code": "GITHUB_NOT_INSTALLED",
            "action": {"external_url": "https://git.acme.example/github-apps/proofline/installations/new"}}]});
        assert_eq!(
            installation(&enterprise),
            Installation::Missing {
                install_url: Some(
                    "https://git.acme.example/github-apps/proofline/installations/new".to_owned()
                )
            }
        );
    }

    /// The server raises no GitHub blocker for a GitLab organization, and an
    /// older server sends no settings address: neither proves an installation.
    #[test]
    fn no_blocker_without_a_receipt_claims_no_installation() {
        for status in [
            // GitLab: a model gap, and a repository access address that is
            // not an installation receipt.
            json!({"blockers": [{"code": "MODEL_MISSING"}],
                "github_repository_access_url": "https://gitlab.com/acme"}),
            json!({"blockers": []}),
            json!({}),
            json!({"blockers": [], "github_installation_settings_url": "http://github.com/x"}),
        ] {
            assert_eq!(installation(&status), Installation::Unconfirmed, "{status}");
        }
    }

    #[test]
    fn the_unconfirmed_summary_neither_claims_nor_asks_for_an_installation() {
        let organization = Uuid::from_u128(42);
        let lines = summary(
            &json!({"gaps": [], "blockers": []}),
            false,
            &default(),
            organization,
        );
        assert_eq!(lines[1], app_line(false));
        for line in &lines {
            assert!(!line.contains("is installed"), "{lines:#?}");
            assert!(!line.contains("Install"), "{lines:#?}");
            assert!(!line.contains("github.com"), "{lines:#?}");
        }
        assert!(app_line(false).contains("`proofline setup status`"));
        assert_eq!(lines[2], "Setup has no gaps.");
        assert_eq!(lines[4], "Next steps:");
    }

    #[test]
    fn polling_follows_the_server_within_bounds() {
        assert_eq!(poll_interval(&json!({})), DEFAULT_POLL);
        assert_eq!(poll_interval(&json!({"refresh_after_ms": 10})).as_secs(), 1);
        assert_eq!(
            poll_interval(&json!({"refresh_after_ms": 3000})).as_secs(),
            3
        );
        assert_eq!(
            poll_interval(&json!({"refresh_after_ms": 600_000})),
            MAX_POLL
        );
    }

    fn gap(full_name: &str) -> serde_json::Value {
        json!({"scope": {"kind": "repository", "full_name": full_name},
            "sentence": "Code reviews are off.\nTurn them on.",
            "command": "proofline config get --repo OWNER/REPO"})
    }

    #[test]
    fn the_terminal_summary_names_the_organization_gaps_and_next_steps() {
        let organization = Uuid::from_u128(42);
        let ready = summary(
            &json!({"gaps": [], "blockers": []}),
            true,
            &default(),
            organization,
        );
        assert_eq!(
            ready[..3],
            [
                format!("Signed in to Proofline organization {organization}."),
                "The GitHub App is installed.".to_owned(),
                "Setup has no gaps.".to_owned(),
            ]
        );
        assert_eq!(ready[4], "Next steps:");
        let steps: Vec<_> = ready[5..].iter().map(|line| line.trim_start()).collect();
        for (step, command) in steps.iter().zip([
            format!("proofline --org {organization} review "),
            format!("proofline --org {organization} setup status "),
            "proofline setup guide ".to_owned(),
        ]) {
            assert!(step.starts_with(&command), "{steps:#?}");
        }

        let open = summary(
            &json!({"gaps": [gap("acme/api")]}),
            true,
            &default(),
            organization,
        );
        assert_eq!(
            open[2..4],
            [
                "Setup gaps:".to_owned(),
                format!(
                    "  acme/api  Code reviews are off. Turn them on.  proofline --org {organization} config get --repo acme/api"
                ),
            ]
        );
    }

    #[test]
    fn the_terminal_summary_keeps_a_custom_origin_in_its_commands() {
        let organization = Uuid::from_u128(42);
        let origin = Origin::parse("https://proofline.example:8443").unwrap();
        let lines = summary(
            &json!({"gaps": [gap("acme/api")]}),
            true,
            &origin,
            organization,
        );
        let prefix =
            format!("proofline --base-url https://proofline.example:8443 --org {organization} ");
        assert_eq!(
            lines[3],
            format!(
                "  acme/api  Code reviews are off. Turn them on.  {prefix}config get --repo acme/api"
            )
        );
        let steps: Vec<_> = lines[6..].iter().map(|line| line.trim_start()).collect();
        assert!(
            steps[0].starts_with(&format!("{prefix}review   ")),
            "{steps:#?}"
        );
        assert!(
            steps[1].starts_with(&format!("{prefix}setup status   ")),
            "{steps:#?}"
        );
        assert!(steps[2].starts_with("proofline setup guide "), "{steps:#?}");
        // The purposes line up after the longest command.
        let column = |line: &str| {
            line.find("  review this")
                .or_else(|| line.find("  list setup"))
                .or_else(|| line.find("  print the"))
        };
        assert_eq!(
            column(&lines[6]),
            Some(lines[7].find("  list setup").unwrap())
        );
        assert_eq!(column(&lines[6]), lines[8].find("  print the"));

        let loopback = Origin::parse("http://[::1]:8080").unwrap();
        let lines = summary(&json!({"gaps": []}), true, &loopback, organization);
        assert!(
            lines[5].trim_start().starts_with(&format!(
                "proofline --base-url 'http://[::1]:8080' --org {organization} review "
            )),
            "{lines:#?}"
        );
    }

    fn default() -> Origin {
        Origin::parse(DEFAULT_ORIGIN).unwrap()
    }

    #[test]
    fn the_terminal_summary_stays_short_with_many_gaps() {
        let gaps: Vec<_> = (0..20).map(|n| gap(&format!("acme/repo{n}"))).collect();
        let lines = summary(&json!({"gaps": gaps}), true, &default(), Uuid::nil());
        assert!(lines.len() <= 15, "{lines:#?}");
        assert!(lines.contains(&"  and 14 more.".to_owned()), "{lines:#?}");
        assert!(lines.iter().all(|line| !line.contains("acme/repo6 ")));
    }

    #[test]
    fn the_terminal_summary_reports_an_import_and_an_older_or_unreadable_status() {
        let importing = summary(
            &json!({"gaps": [], "blockers": [{"code": "GITHUB_IMPORT_RUNNING"}]}),
            true,
            &default(),
            Uuid::nil(),
        );
        assert_eq!(importing[2], "Setup gaps:");
        assert_eq!(importing[3], "  GitHub repository import is running");
        // An older server sends no gap list: no gap line, the next steps remain.
        let older = summary(&json!({"blockers": []}), true, &default(), Uuid::nil());
        assert_eq!(older[2], "");
        let unreadable = summary(
            &json!({"gaps": [{"scope": "?"}]}),
            true,
            &default(),
            Uuid::nil(),
        );
        assert!(unreadable[2].starts_with("Setup gaps could not be read"));
    }

    fn stored(scope: &str, expires_at: Option<u64>) -> Credential {
        Credential {
            token: SecretString::from("pld_init_fixture"),
            organization_id: Uuid::nil(),
            scope: Some(scope.to_owned()),
            expires_at,
            source: Source::Keychain,
        }
    }

    #[test]
    fn only_an_unexpired_sign_in_with_every_setup_scope_is_reused() {
        let setup = crate::config::SETUP_SCOPES.join(" ");
        assert!(reusable(&stored(&setup, Some(200)), 100));
        assert!(reusable(
            &stored(&format!("{setup} scans:request"), None),
            100
        ));
        assert!(!reusable(&stored(&setup, Some(100)), 100));
        assert!(!reusable(&stored("reviews:read findings:read", None), 100));
        // A setup sign-in without configuration access signs in again.
        assert!(!reusable(&stored("reviews:read setup:write", None), 100));
    }

    #[test]
    fn a_new_setup_sign_in_keeps_the_stored_scopes() {
        let mut expected = vec!["reviews:read", "setup:write", "scans:request"];
        expected.extend(
            crate::config::SETUP_SCOPES
                .iter()
                .filter(|scope| !["reviews:read", "setup:write"].contains(scope)),
        );
        assert_eq!(
            setup_scopes(Some("reviews:read setup:write scans:request")),
            expected
        );
    }

    fn problem(status: u16) -> ApiError {
        ApiError::Problem {
            origin: "https://proofline.example".to_owned(),
            status,
            detail: "detail".to_owned(),
            code: None,
            problem_type: None,
            configuration: None,
        }
    }

    #[test]
    fn sign_in_failures_sort_into_refused_and_unavailable() {
        let refused = [
            anyhow::Error::new(StorageRefused("no keychain".to_owned())),
            anyhow::Error::new(DeviceError::Expired),
            anyhow::Error::new(DeviceError::Refused("denied".to_owned())),
            anyhow::Error::new(DeviceError::Api(problem(400))),
        ];
        for error in refused {
            assert!(matches!(sign_in_stop(error), Ok(Stop::Refused(_))));
        }
        let unavailable = [
            DeviceError::Api(problem(503)),
            DeviceError::Api(problem(429)),
            DeviceError::Api(ApiError::Transport {
                origin: "https://proofline.example".to_owned(),
                reason: "refused".to_owned(),
            }),
        ];
        for error in unavailable {
            assert!(matches!(
                sign_in_stop(anyhow::Error::new(error)),
                Ok(Stop::Unavailable(_))
            ));
        }
        assert!(sign_in_stop(anyhow::anyhow!("keychain write failed")).is_err());
    }
}
