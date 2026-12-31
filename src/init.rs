//! `proofline init`: the one command the console's setup prompt runs. It
//! climbs the setup ladder as far as it can without the person: Rung 0 signs
//! in from this binary, and Rung 1 checks the source connection and reports
//! the first pull or merge request review. It then prints
//! the ladder, with the optional Rungs 2 to 4 (`.proofline.yaml`, Slack and
//! cloud evidence) as commands the person runs only when they want them. It
//! reads installation and review state only through `get_setup_status`. An
//! organization whose code lives on another provider gets no GitHub blocker,
//! so init reports an installation only from the status's positive receipt,
//! the installation settings address.

use std::ffi::OsStr;
use std::io::{IsTerminal as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::Args;
use secrecy::SecretString;
use serde_json::{Value, json};
use tokio::time::{Instant, sleep_until, timeout_at};
use uuid::Uuid;

use crate::api::{Api, ApiError, Http, McpHttpError};
use crate::clerk_pkce::{AuthorizationRefused, try_open_browser};
use crate::connections::{self, Slack};
use crate::credentials::{self, Credential, CredentialError};
use crate::device::{self, DeviceError};
use crate::mcp::{self, McpError};
use crate::organization_name::OrganizationName;
use crate::origin::Origin;
use crate::text::one_line;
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
/// Gap lines the ladder shows before it points to `setup status`.
const SUMMARY_GAPS: usize = 6;

#[derive(Debug, Args)]
pub(crate) struct InitArgs {
    #[arg(from_global)]
    ca_cert: Option<PathBuf>,
    /// Minutes to wait for the GitHub App installation. 0 checks once.
    #[arg(long, default_value_t = 15, value_name = "MINUTES")]
    timeout: u64,
    /// Print the sign-in and install addresses instead of opening a browser.
    #[arg(long)]
    no_browser: bool,
    #[arg(
        long,
        value_name = "github/LOGIN|gitlab/GROUP_PATH",
        help = "The organization to sign in to, as github/LOGIN or gitlab/GROUP_PATH, when a browser sign-in is needed"
    )]
    organization: Option<String>,
    /// Print the setup ladder and the coding-agent pointer, even in a terminal.
    #[arg(long)]
    brief: bool,
    /// Print the organization, linked checkout repository and setup ladder as JSON.
    #[arg(long, conflicts_with = "brief")]
    json: bool,
}

/// Why `init` stopped short. Each maps to its own exit code.
#[derive(Debug)]
enum Stop {
    /// The environment doctor reported a problem before authorization.
    Preflight,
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
    if Instant::now().checked_add(wait).is_none() {
        anyhow::bail!("--timeout is too large");
    }
    // Every command init prints runs this CLI against the signed-in
    // organization on the same service and trust, as the ladder does.
    let program = current_program();
    let ca_cert = setup::explicit_ca_cert(
        args.ca_cert.as_deref(),
        std::env::var_os("PROOFLINE_CA_CERT").as_deref(),
    );
    let prefix = |organization: Uuid| {
        setup::program_prefix(
            &program,
            Some(http.origin()),
            Some(organization),
            ca_cert.as_deref(),
        )
    };
    let outcome = match sign_in(&http, token, org, args, &program).await? {
        Ok((credential, reused)) => {
            let setup = prefix(credential.organization_id);
            match wait_for_installation(&http, &credential, args, &setup, wait).await {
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
                        Ok(credential) => {
                            let setup = prefix(credential.organization_id);
                            wait_for_installation(&http, &credential, args, &setup, wait)
                                .await
                                .map(|(state, status)| (state, status, credential))
                        }
                        Err(stop) => Err(stop),
                    }
                }
                outcome => outcome.map(|(state, status)| (state, status, credential)),
            }
        }
        Err(stop) => Err(stop),
    };
    Ok(match outcome {
        Ok((state @ (Installation::Recorded | Installation::Unconfirmed), status, credential)) => {
            let installed = state == Installation::Recorded;
            let (slack, checkout) = tokio::join!(
                slack_state(&http, &credential, &status),
                linked_checkout(&http, &credential, &status),
            );
            let prefix = prefix(credential.organization_id);
            let lines = ladder(
                &status,
                installed,
                LadderCommands {
                    program: &program,
                    prefix: &prefix,
                    no_browser: args.no_browser,
                },
                &credential,
                slack,
                checkout.as_deref(),
            );
            let mut stdout = std::io::stdout().lock();
            if args.json {
                let report = json!({
                    "organization_id": credential.organization_id,
                    "repository": checkout,
                    "ladder": lines,
                });
                writeln!(stdout, "{report}")?;
                return Ok(Verdict::Done);
            }
            for line in lines {
                writeln!(stdout, "{line}")?;
            }
            // A coding agent or script captures standard output and reads the
            // pointer after the ladder; a person at a terminal needs neither.
            if args.brief || !stdout.is_terminal() {
                say(&organization_receipt(credential.organization_id));
                say(&format!(
                    "{} The setup brief follows.",
                    setup::gitlab_connection(&status)
                        .map_or_else(|| app_line(installed, &prefix), ToOwned::to_owned)
                ));
                write!(stdout, "\n{}", brief(&status, checkout.as_deref()))?;
            }
            Verdict::Done
        }
        Ok((Installation::Missing { install_url }, _, credential)) => {
            say(&missing_after_wait(
                args.timeout,
                install_url.is_some(),
                &prefix(credential.organization_id),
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
        Err(Stop::Preflight) => {
            preflight_hint(&program, Some(http.origin()), ca_cert.as_deref());
            Verdict::Blocked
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

pub(crate) fn preflight_hint(program: &str, origin: Option<&Origin>, ca_cert: Option<&Path>) {
    let prefix = setup::program_prefix(program, origin, None, ca_cert);
    if origin.is_some() {
        say(&format!(
            "Run `{prefix}doctor --env` in the same shell, apply the reported fixes, then rerun the original init command."
        ));
    } else {
        // Omitting a rejected service address would probe the default service.
        say(&format!(
            "Run `{prefix}doctor --env --offline` in the same shell. Fix the CA settings and --base-url, then rerun init."
        ));
    }
}

/// The credential to set up with, and whether it is a reused stored sign-in.
/// The outer error is a local failure, such as a keychain write.
async fn sign_in(
    http: &Http,
    token: Option<SecretString>,
    org: Option<Uuid>,
    args: &InitArgs,
    program: &str,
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
    // Only `--organization` selects the target here, and a stored sign-in
    // records an ID, so the server says which organization that ID is before
    // any setup request carries the stored grant.
    // A name in neither accepted form confirms nothing; the sign-in sends it
    // unchanged and the server refuses it.
    let named = match (&stored, org, args.organization.as_deref()) {
        (Some(stored), None, Some(named)) if reusable(stored, device::now()) => {
            let matches = match OrganizationName::parse(named) {
                Some(parsed) => mcp::listed_organization(http, stored)
                    .await
                    .is_ok_and(|listed| listed.is_some_and(|listed| parsed.names(&listed))),
                None => false,
            };
            if !matches {
                say(&format!(
                    "The stored sign-in for organization {} is not confirmed as {named}. Signing in to {named}.",
                    stored.organization_id
                ));
            }
            matches
        }
        _ => true,
    };
    let scopes = match stored {
        Some(stored) if named && reusable(&stored, device::now()) => {
            say(&format!(
                "Using the stored sign-in for organization {}.",
                stored.organization_id
            ));
            return Ok(Ok((stored, true)));
        }
        Some(stored) => {
            let missing = missing_org_scopes(&stored);
            if stored.scope.is_some() && !missing.is_empty() {
                say(&format!(
                    "The stored sign-in lacks {}. Approve the upgrade in the browser now or rerun `{program} init` with the same options later.",
                    missing.join(" and ")
                ));
            }
            setup_scopes(stored.scope.as_deref())
        }
        None => setup_scopes(None),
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
    stored.expires_at.is_none_or(|expires_at| expires_at > now)
        && config::SETUP_SCOPES
            .iter()
            .all(|scope| has_scope(stored, scope))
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
    if crate::doctor::environment(
        false,
        args.ca_cert.as_deref(),
        Some(http.origin()),
        crate::doctor::Purpose::SignIn,
        std::io::stderr().lock(),
    )
    .await?
        == Verdict::Blocked
    {
        return Ok(Err(Stop::Preflight));
    }
    let login_args = LoginArgs {
        mcp: false,
        port: None,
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
/// or the last status received before the deadline. Without an answer,
/// the installation state is unknown.
async fn wait_for_installation(
    http: &Http,
    credential: &Credential,
    args: &InitArgs,
    prefix: &str,
    wait: Duration,
) -> Result<(Installation, Value), Stop> {
    poll_installation(
        wait,
        prefix,
        || setup_status(http, credential),
        |url| try_open_browser(url, args.no_browser),
    )
    .await
}

async fn poll_installation<F: Future<Output = Result<Value, Stop>>>(
    wait: Duration,
    prefix: &str,
    mut read: impl FnMut() -> F,
    mut open: impl FnMut(&str) -> bool,
) -> Result<(Installation, Value), Stop> {
    let deadline = Instant::now() + wait;
    let mut last = None;
    let mut attempted = std::collections::HashSet::new();
    let mut progress: Option<progress::Wait> = None;
    while wait.is_zero() || Instant::now() < deadline {
        let status = if wait.is_zero() {
            // Zero requests one check with the normal HTTP timeout.
            read().await?
        } else {
            let reading = timeout_at(deadline, read());
            let response = match &progress {
                Some(progress) => progress.during(reading).await,
                None => reading.await,
            };
            // A ready response can win the race with an expired timer.
            match response {
                Ok(result) if Instant::now() < deadline => result?,
                _ => break,
            }
        };
        let current = installation(&status);
        if matches!(current, Installation::Recorded | Installation::Unconfirmed) {
            return Ok((current, status));
        }
        // A changed state is announced again even when its address is the
        // same, as when a member's request turns a missing App into a wait
        // for an owner.
        if last.as_ref().map(|(state, _)| state) != Some(&current) {
            match &current {
                Installation::Missing { install_url } => {
                    let address = install_url.as_deref();
                    let opened =
                        address.is_some_and(|url| attempted.insert(url.to_owned()) && open(url));
                    announce_install(address, opened, prefix);
                }
                Installation::Pending {
                    detail,
                    request_url,
                } => announce_pending(detail.as_deref(), request_url.as_deref()),
                Installation::Recorded | Installation::Unconfirmed => {}
            }
        }
        if wait.is_zero() {
            return Ok((current, status));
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
        let next = Instant::now() + poll_interval(&status);
        last = Some((current, status));
        progress.during(sleep_until(next.min(deadline))).await;
    }
    last.ok_or_else(|| {
        Stop::Unavailable(
            "Timed out waiting for setup status. Rerun the same init command.".to_owned(),
        )
    })
}

pub(crate) fn current_program() -> String {
    program(
        std::env::current_exe().ok().as_deref(),
        std::env::var_os("PATH").as_deref(),
    )
}

/// The shell word that runs this CLI in the commands setup and the MCP bridge
/// print: plain `proofline` when the first `proofline` on `PATH` is this
/// executable, and otherwise this executable's quoted full path, so a copied
/// command runs the binary that signed in rather than an older one or none.
pub(crate) fn program(exe: Option<&Path>, path: Option<&OsStr>) -> String {
    let Some(exe) = exe else {
        return "proofline".to_owned();
    };
    let same =
        resolve(path).is_some_and(|first| std::fs::canonicalize(exe).is_ok_and(|exe| first == exe));
    if same {
        return "proofline".to_owned();
    }
    let exe = setup::path_word(exe);
    if cfg!(windows) {
        format!("& {exe}")
    } else {
        exe
    }
}

/// The executable a shell runs for `proofline` with `path` as `PATH`: the
/// first regular file of that name that this user may execute, with symbolic
/// links resolved. `doctor --env` and the commands init prints share it, so
/// they agree on whether `proofline` names the running binary.
pub(crate) fn resolve(path: Option<&OsStr>) -> Option<PathBuf> {
    let name = format!("proofline{}", std::env::consts::EXE_SUFFIX);
    path.into_iter()
        .flat_map(std::env::split_paths)
        .find_map(|directory| {
            let candidate = directory.join(&name);
            if !candidate.is_file() {
                return None;
            }
            #[cfg(unix)]
            if rustix::fs::access(&candidate, rustix::fs::Access::EXEC_OK).is_err() {
                return None;
            }
            candidate.canonicalize().ok()
        })
}

/// Use the checkout only when this sign-in can resolve its full source
/// address in the selected organization.
async fn linked_checkout(http: &Http, credential: &Credential, status: &Value) -> Option<String> {
    let remote = crate::git::remote_repository("origin").await.ok()?;
    // The path goes into copyable commands and Markdown as one literal word.
    if !remote.full_name.contains('/')
        || remote.full_name.starts_with('-')
        || !remote
            .full_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
    {
        return None;
    }
    let provider = crate::SourceProvider::for_host(
        setup::gitlab_connection(status).map(|_| crate::SourceProvider::Gitlab),
        &remote.host,
    );
    let api = Api::new(
        http.clone(),
        credential.token.clone(),
        credential.organization_id,
    );
    let (name, _, _) =
        crate::remote_source(&api, provider, &remote, crate::RepositoryRead::Connected)
            .await
            .ok()?;
    Some(name)
}

struct LadderCommands<'a> {
    program: &'a str,
    prefix: &'a str,
    no_browser: bool,
}

/// The paragraph of the setup brief that owns Rung 2.
const RUNG_TWO: &str = "- **Rung 2,";

/// The setup brief with its repository examples filled in. Rung 2 names the
/// repository whose file needs attention, and every other step the linked
/// checkout.
fn brief(status: &Value, checkout: Option<&str>) -> String {
    let rungs = setup::OptionalRungs::read(status);
    let attention = rungs
        .as_ref()
        .and_then(setup::OptionalRungs::settings_attention);
    let mut text = String::with_capacity(setup::GUIDE.len());
    for line in setup::GUIDE.split_inclusive('\n') {
        let rung_two = line.starts_with(RUNG_TWO);
        let repository = attention.filter(|_| rung_two).or(checkout);
        let filled = repository.map_or_else(
            || line.to_owned(),
            |repository| line.replace("OWNER/REPO", repository),
        );
        match (attention, checkout) {
            (Some(affected), Some(checkout))
                if rung_two && !same_repository(affected, checkout) =>
            {
                text.push_str(filled.trim_end_matches('\n'));
                text.push_str(&other_checkout(affected, checkout));
                text.push('\n');
            }
            _ => text.push_str(&filled),
        }
    }
    text
}

fn same_repository(left: &str, right: &str) -> bool {
    left.eq_ignore_ascii_case(right)
}

/// Says where `doctor --repo` runs when the affected repository is not the
/// linked checkout. Init neither changes directory nor starts the validation.
fn other_checkout(affected: &str, checkout: &str) -> String {
    format!(
        " This checkout is {checkout}: run `doctor --repo {affected}` in a checkout of {affected}, not here."
    )
}

/// The setup ladder of an organization init stopped waiting for. Rung 0 is
/// the sign-in, with the binary later commands must run. Rung 1 is the first
/// pull request review: done when setup status records one, and otherwise
/// the recorded attempt or the setup gaps and the commands that find a pull
/// request and request its review, or the console's First review step when
/// only a closed pull request qualifies. Rungs 2 to 4 are optional and name the
/// commands that read their state; Rung 4 also says whether cloud evidence is
/// ready, pending or not started when setup status reports it ([`CloudEvidence`]).
/// Setup status carries no organization name,
/// so the ladder names the organization by its ID. Each command that reads the
/// organization names it, a non-default origin and an explicit `ca_cert`, so a
/// copy run from the same shell keeps a target and trust given only on init's
/// command line.
fn ladder(
    status: &Value,
    installed: bool,
    cli: LadderCommands<'_>,
    credential: &Credential,
    slack: Option<Slack>,
    checkout: Option<&str>,
) -> Vec<String> {
    let LadderCommands {
        program,
        prefix,
        no_browser,
    } = cli;
    let organization = credential.organization_id;
    let repository = checkout.unwrap_or("OWNER/REPO");
    let mut lines = vec![
        organization_receipt(organization),
        setup::gitlab_connection(status)
            .map_or_else(|| app_line(installed, prefix), ToOwned::to_owned),
        String::new(),
    ];
    lines.push(if program == "proofline" {
        "Rung 0  Sign-in: done.".to_owned()
    } else {
        format!(
            "Rung 0  Sign-in: done. `proofline` on PATH is not this CLI; run later commands as {program}."
        )
    });
    if status["first_pull_request_review_complete"] == true {
        lines.push("Rung 1  First review: done. Setup can stop here.".to_owned());
    } else {
        let recorded = setup::first_review_lines(status, prefix, setup::Layout::Lines);
        lines.push("Rung 1  First review: not done.".to_owned());
        if recorded.is_empty() {
            lines.extend(gap_summary(status, prefix));
            let step = setup::first_review_step(status, organization);
            let mut steps = Vec::new();
            if let setup::FirstReviewStep::Browser(page) = &step {
                lines.push(format!("  {}:", setup::CLOSED_FIRST_REVIEW));
                lines.push(format!("    {page}"));
            } else if step == setup::FirstReviewStep::Candidates {
                if let Some(name) = checkout {
                    steps.push((
                        format!("{prefix}reviews candidates --search {name}"),
                        "search open pull requests by repository name",
                    ));
                }
                steps.extend([
                    (
                        format!("{prefix}reviews candidates"),
                        if checkout.is_some() {
                            "list eligible open pull requests across the organization"
                        } else {
                            "list open pull requests eligible for a first review"
                        },
                    ),
                    (
                        format!("{prefix}review --repo {repository} --pr N"),
                        if checkout.is_some() {
                            "request a review using a pull request number from this repository"
                        } else {
                            "use the repository and pull request number from the list to request a review"
                        },
                    ),
                ]);
            }
            steps.push((
                format!("{prefix}setup status"),
                "read the first review and setup gaps again",
            ));
            lines.extend(commands(&steps));
        } else {
            lines.extend(recorded.into_iter().map(|line| format!("  {line}")));
        }
    }
    lines.push("Optional, when the person asks for one:".to_owned());
    let mut optional_steps = Vec::new();
    let indented = format!("        {prefix}");
    // A server can grant fewer scopes than requested. Show one repair before
    // the optional rungs, even when the person skips directly to Slack.
    let missing = missing_org_scopes(credential);
    let approval;
    if !missing.is_empty() {
        let names = missing.join(" and ");
        if credential.source == credentials::Source::Environment {
            lines.push("  Rungs 2 to 4 need org:read. PROOFLINE_TOKEN takes precedence over a stored sign-in. If it lacks org:read, replace it or unset it before signing in.".to_owned());
        } else {
            lines.push(format!(
                "  This sign-in lacks {names}. Run this command to upgrade it."
            ));
        }
        approval = format!("approve {names} in the browser");
        let browser_flag = if no_browser { " --no-browser" } else { "" };
        optional_steps.push((
            format!(
                "{indented}login --add-scope {}{browser_flag}",
                missing.join(" --add-scope ")
            ),
            approval.as_str(),
        ));
    }
    let rungs = setup::OptionalRungs::read(status);
    let slack_purpose = slack_purpose(rungs.as_ref().and_then(|rungs| rungs.slack), slack);
    // Rung 2's commands name the repository whose file needs attention, even
    // when the linked checkout is another one.
    let attention = rungs
        .as_ref()
        .and_then(setup::OptionalRungs::settings_attention);
    let settings_repository = attention.unwrap_or(repository);
    let doctor_purpose = match (attention, checkout) {
        (Some(affected), Some(checkout)) if !same_repository(affected, checkout) => format!(
            "run in a checkout of {affected}, not this checkout of {checkout}, to validate the local draft (requires current write access)"
        ),
        _ => "run in that repository's checkout to validate the local draft (requires current write access)".to_owned(),
    };
    let cloud_evidence = CloudEvidence::read(status);
    let cloud_evidence_purpose = cloud_evidence.purpose();
    let cloud_evidence_step = (
        format!("Rung 4  {prefix}{}", cloud_evidence.command()),
        cloud_evidence_purpose.as_str(),
    );
    optional_steps.extend([
        (
            format!("{indented}config get --explain --repo {settings_repository}"),
            "read the effective settings and their sources",
        ),
        (
            format!("{indented}doctor --repo {settings_repository}"),
            doctor_purpose.as_str(),
        ),
        (
            format!("Rung 3  {prefix}connections list --kind messages"),
            slack_purpose,
        ),
        cloud_evidence_step,
    ]);
    let mut optional = commands(&optional_steps).into_iter();
    if !missing.is_empty() {
        lines.extend(optional.next());
    }
    let settings_file = rungs
        .as_ref()
        .and_then(setup::OptionalRungs::settings_file_state);
    lines.push(settings_file.map_or_else(
        || "  Rung 2  Repository YAML".to_owned(),
        |state| format!("  Rung 2  Repository YAML: {state}"),
    ));
    lines.extend(optional);
    lines.push(
        "`proofline setup guide` prints the pointer a coding agent follows from here.".to_owned(),
    );
    lines
}

fn missing_org_scopes(credential: &Credential) -> Vec<&'static str> {
    // Environment tokens carry no local scope metadata. Only the read scope
    // is needed for the optional commands. Configuration requires browser consent.
    ["org:read", "org:configure"]
        .into_iter()
        .filter(|&scope| {
            scope == "org:read" || credential.source != credentials::Source::Environment
        })
        .filter(|&scope| !has_scope(credential, scope))
        .collect()
}

fn has_scope(credential: &Credential, required: &str) -> bool {
    credential
        .scope
        .as_deref()
        .is_some_and(|scope| scope.split_whitespace().any(|scope| scope == required))
}

/// What Rung 3 says beside `connections list --kind messages`. A server that
/// reports Rung 3 decides its state, as `setup status` prints it, whatever the
/// connection list read says. An older server leaves the state to that read,
/// and with neither the rung only names the command.
const fn slack_purpose(rung: Option<setup::RungState>, read: Option<Slack>) -> &'static str {
    const NOT_CONNECTED: &str = "Slack: not connected. Connecting requires admission to the Slack private beta. https://proofline.sh/help/connect-slack/";
    const IN_PROGRESS: &str = "Slack: in progress. See where the connection stands";
    const ATTENTION: &str = "Slack: needs attention. See the reason";
    const CONNECTED: &str = "Slack: connected. See the workspace";
    match (rung, read) {
        (Some(setup::RungState::Complete), _) | (None, Some(Slack::Connected)) => CONNECTED,
        (Some(setup::RungState::InProgress), _) => IN_PROGRESS,
        (Some(setup::RungState::AttentionRequired), _) | (None, Some(Slack::NeedsAttention)) => {
            ATTENTION
        }
        (Some(setup::RungState::NotStarted), _) | (None, Some(Slack::NotConnected)) => {
            NOT_CONNECTED
        }
        (None, None) => {
            "see whether Slack is connected. Connecting requires admission to the Slack private beta. https://proofline.sh/help/connect-slack/"
        }
    }
}

/// Read the connection list with the setup sign-in only when setup status
/// lacks a recognized Slack state. Without org:read or on failure, the
/// ladder still shows the command.
async fn slack_state(http: &Http, credential: &Credential, status: &Value) -> Option<Slack> {
    let reported = setup::OptionalRungs::read(status).and_then(|rungs| rungs.slack);
    if reported.is_some() || !has_scope(credential, "org:read") {
        return None;
    }
    connections::list_document_with(http, credential)
        .await
        .ok()
        .map(|document| Slack::read(&document))
}

/// Where Rung 4, cloud evidence, stands. The state comes from the setup
/// status's `rungs` when the server reports it, and otherwise from
/// `environment_evidence`: one entry per environment with its display name,
/// whether it declares a cloud connection and whether Kian holds ready
/// inventory for it. That list also names the environment. The rung reports
/// evidence readiness only; it never says an environment was checked
/// (invariant 8).
#[derive(Debug, Clone, PartialEq, Eq)]
enum CloudEvidence {
    /// An older server sent neither `rungs` nor `environment_evidence`.
    Unreported,
    /// No environment declares a cloud connection.
    NotStarted,
    /// A connection is in progress, for the named environment when one
    /// declares it, and no environment has ready Kian evidence yet.
    Pending(Option<String>),
    /// Kian holds ready inventory, for the named environment when the
    /// status names it.
    Done(Option<String>),
}

impl CloudEvidence {
    fn read(status: &Value) -> Self {
        let environments = status["environment_evidence"].as_array();
        let named = |field: &str| {
            environments?
                .iter()
                .find(|environment| environment[field] == true)
                .map(|environment| {
                    one_line(environment["display_name"].as_str().unwrap_or_default())
                })
        };
        let rung = setup::OptionalRungs::read(status).and_then(|rungs| rungs.cloud_evidence);
        match rung {
            Some(setup::RungState::Complete) => Self::Done(named("kian_evidence_ready")),
            Some(setup::RungState::InProgress | setup::RungState::AttentionRequired) => {
                Self::Pending(named("connected"))
            }
            Some(setup::RungState::NotStarted) => Self::NotStarted,
            None if environments.is_none() => Self::Unreported,
            None => named("kian_evidence_ready").map_or_else(
                || named("connected").map_or(Self::NotStarted, |name| Self::Pending(Some(name))),
                |name| Self::Done(Some(name)),
            ),
        }
    }

    /// The command after `proofline` that takes the rung's next step.
    const fn command(&self) -> &'static str {
        match self {
            Self::Pending(_) => "setup status",
            Self::Unreported | Self::NotStarted | Self::Done(_) => "connections list --kind clouds",
        }
    }

    fn purpose(&self) -> String {
        match self {
            Self::Unreported => "see the cloud connections behind environment checks: https://proofline.sh/help/create-environment/".to_owned(),
            Self::NotStarted => "not started: no environment has a cloud connection. Connect one: https://proofline.sh/help/create-environment/".to_owned(),
            Self::Pending(Some(name)) => format!(
                "pending: {name} has a cloud connection and Kian's inventory of it is not ready yet. Read readiness again later"
            ),
            Self::Pending(None) => "pending: a cloud connection is in progress and Kian's inventory is not ready yet. Read readiness again later".to_owned(),
            Self::Done(Some(name)) => format!(
                "done: Kian holds ready inventory for {name}. See the cloud connections behind environment checks"
            ),
            Self::Done(None) => "done: Kian holds ready inventory for an environment. See the cloud connections behind environment checks".to_owned(),
        }
    }
}

/// Up to [`SUMMARY_GAPS`] setup gaps from the status read, indented under
/// Rung 1. An older server sends no gap list; `setup status` reads it.
fn gap_summary(status: &Value, prefix: &str) -> Vec<String> {
    match setup::status_lines(status, prefix, setup::Layout::Lines) {
        Ok(Some(gaps)) if gaps.len() == 1 && gaps[0] == "Setup has no gaps." => {
            vec!["  Setup has no gaps.".to_owned()]
        }
        Ok(Some(gaps)) => {
            let more = gaps.len().saturating_sub(SUMMARY_GAPS);
            let mut lines = vec!["  Setup gaps:".to_owned()];
            lines.extend(
                gaps.into_iter()
                    .take(SUMMARY_GAPS)
                    .map(|gap| format!("    {gap}")),
            );
            if more > 0 {
                lines.push(format!("    and {more} more."));
            }
            lines
        }
        Ok(None) => Vec::new(),
        Err(error) => vec![format!("  Setup gaps could not be read: {error:#}.")],
    }
}

/// Commands and their purposes in aligned columns, indented two spaces.
fn commands(steps: &[(String, &str)]) -> Vec<String> {
    let width = steps
        .iter()
        .map(|(command, _)| command.len())
        .max()
        .unwrap_or(0);
    steps
        .iter()
        .map(|(command, purpose)| format!("  {command:width$}   {purpose}"))
        .collect()
}

fn organization_receipt(organization: Uuid) -> String {
    format!("Signed in to Proofline organization {organization}.")
}

/// What the status read says of the GitHub App once init stops waiting.
/// `prefix` is [`setup::program_prefix`] for the signed-in organization.
fn app_line(installed: bool, prefix: &str) -> String {
    if installed {
        "The GitHub App is installed.".to_owned()
    } else {
        format!(
            "Setup status neither records a GitHub App installation nor asks for one, as for an organization whose code is on another provider. `{prefix}setup status` lists what setup needs."
        )
    }
}

/// The step init names when setup status gives no install address.
fn install_without_address(prefix: &str) -> String {
    format!(
        "The organization has no GitHub App installation, and setup status names no install address. Run `{prefix}setup` to open installation. Waiting for the installation..."
    )
}

/// What init says when the wait for a missing installation ends.
fn missing_after_wait(timeout: u64, has_address: bool, prefix: &str) -> String {
    let step = if has_address {
        "Install it at the address above,".to_owned()
    } else {
        format!("Run `{prefix}setup` to install it,")
    };
    format!(
        "The GitHub App installation was not recorded within {timeout} minutes. {step} then rerun the same init command."
    )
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

fn announce_install(install_url: Option<&str>, opened: bool, prefix: &str) {
    let Some(address) = install_url else {
        say(&install_without_address(prefix));
        return;
    };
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
        .map_or_else(|| "setup status was refused".to_owned(), one_line);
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
                .map(one_line)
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
    use std::ffi::OsStr;
    use std::path::Path;

    use secrecy::SecretString;
    use serde_json::json;
    use uuid::Uuid;

    use super::{
        DEFAULT_POLL, Installation, MAX_POLL, Slack, Stop, app_line, install_without_address,
        installation, missing_after_wait, poll_interval, program, reusable, setup_scopes,
        sign_in_stop,
    };
    use crate::StorageRefused;
    use crate::api::ApiError;
    use crate::credentials::{Credential, Source};
    use crate::device::DeviceError;
    use crate::origin::{DEFAULT_ORIGIN, Origin};
    use crate::setup::{self, explicit_ca_cert};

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

    /// Each scripted response gives the time the read takes, in seconds.
    async fn poll(
        wait: u64,
        responses: Vec<(u64, serde_json::Value)>,
    ) -> Result<Installation, Stop> {
        use tokio::time::{Duration, Instant, sleep};

        let mut responses = responses.into_iter();
        let start = Instant::now();
        let result = super::poll_installation(
            Duration::from_secs(wait),
            "proofline ",
            || {
                let (delay, status) = responses.next().expect("unexpected status request");
                async move {
                    if delay > 0 {
                        sleep(Duration::from_secs(delay)).await;
                    }
                    Ok(status)
                }
            },
            |_| false,
        )
        .await;
        assert_eq!(responses.len(), 0, "expected another status request");
        assert!(
            start.elapsed() <= Duration::from_secs(wait),
            "waited {:?}",
            start.elapsed()
        );
        result.map(|(state, _)| state)
    }

    fn missing() -> serde_json::Value {
        json!({"blockers": [{"code": "GITHUB_NOT_INSTALLED", "action": {"external_url": INSTALL}}]})
    }

    fn recorded() -> serde_json::Value {
        json!({"github_installation_settings_url": SETTINGS})
    }

    #[tokio::test(start_paused = true)]
    async fn installation_before_the_deadline_finishes_the_wait() {
        assert_eq!(
            poll(10, vec![(0, missing()), (4, recorded())])
                .await
                .unwrap(),
            Installation::Recorded
        );
    }

    #[tokio::test(start_paused = true)]
    async fn installation_after_the_deadline_leaves_the_install_address() {
        assert_eq!(
            poll(10, vec![(0, missing()), (8, recorded())])
                .await
                .unwrap(),
            installation(&missing())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn installation_answer_at_the_deadline_cannot_finish_setup() {
        assert_eq!(
            poll(10, vec![(0, missing()), (5, recorded())])
                .await
                .unwrap(),
            installation(&missing())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn installation_pause_reaching_the_deadline_starts_no_read() {
        assert_eq!(
            poll(5, vec![(0, missing())]).await.unwrap(),
            installation(&missing())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn installation_timeout_keeps_the_latest_owner_request() {
        let pending = json!({"blockers": [{"code": "GITHUB_APPROVAL_PENDING", "action": {"external_url": INSTALL}}]});
        assert_eq!(
            poll(
                12,
                vec![(0, missing()), (0, pending.clone()), (5, recorded())]
            )
            .await
            .unwrap(),
            installation(&pending)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn installation_address_opens_once_across_changes_of_state() {
        let pending = json!({"blockers": [{"code": "GITHUB_APPROVAL_PENDING"}]});
        let mut responses = [missing(), pending, missing(), recorded()].into_iter();
        let mut opened = Vec::new();
        let (state, _) = super::poll_installation(
            std::time::Duration::from_secs(20),
            "proofline ",
            || std::future::ready(Ok(responses.next().unwrap())),
            |url| {
                opened.push(url.to_owned());
                true
            },
        )
        .await
        .unwrap();
        assert_eq!(state, Installation::Recorded);
        assert_eq!(opened, [INSTALL]);
    }

    #[tokio::test(start_paused = true)]
    async fn installation_timeout_before_any_answer_is_unavailable() {
        assert!(matches!(
            poll(5, vec![(8, recorded())]).await,
            Err(Stop::Unavailable(_))
        ));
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

    fn default() -> Origin {
        Origin::parse(DEFAULT_ORIGIN).unwrap()
    }

    fn ladder(
        status: &serde_json::Value,
        installed: bool,
        program: &str,
        origin: &Origin,
        ca_cert: Option<&Path>,
        credential: &Credential,
        slack: Option<Slack>,
    ) -> Vec<String> {
        let prefix = setup::program_prefix(
            program,
            Some(origin),
            Some(credential.organization_id),
            ca_cert,
        );
        super::ladder(
            status,
            installed,
            super::LadderCommands {
                program,
                prefix: &prefix,
                no_browser: false,
            },
            credential,
            slack,
            None,
        )
    }

    fn ladder_of(status: &serde_json::Value, organization: Uuid) -> Vec<String> {
        let credential = Credential {
            organization_id: organization,
            ..stored(&crate::config::SETUP_SCOPES.join(" "), None)
        };
        ladder(
            status,
            true,
            "proofline",
            &default(),
            None,
            &credential,
            None,
        )
    }

    /// The line that starts with `start`, trimmed, or a panic naming the ladder.
    fn line<'a>(lines: &'a [String], start: &str) -> &'a str {
        lines
            .iter()
            .map(|line| line.trim_start())
            .find(|line| line.starts_with(start))
            .unwrap_or_else(|| panic!("no line starts with {start:?}: {lines:#?}"))
    }

    #[test]
    fn gitlab_ladder_follows_merge_requests_without_an_app_or_pull_request_picker() {
        let status = json!({"gitlab_connection":"CONNECTED", "gaps":[], "code_review":"ON"});
        let text = ladder_of(&status, Uuid::now_v7()).join(" ");
        assert!(text.contains("merge request"), "{text}");
        assert!(
            !text.contains("GitHub") && !text.contains("reviews candidates"),
            "{text}"
        );
    }

    #[test]
    fn the_unconfirmed_ladder_neither_claims_nor_asks_for_an_installation() {
        let credential = stored("setup:write", None);
        let lines = ladder(
            &json!({"gaps": [], "blockers": []}),
            false,
            "proofline",
            &default(),
            None,
            &credential,
            None,
        );
        let prefix = format!("proofline --org {} ", credential.organization_id);
        assert_eq!(lines[1], app_line(false, &prefix));
        for line in &lines {
            assert!(!line.contains("is installed"), "{lines:#?}");
            assert!(!line.contains("Install"), "{lines:#?}");
            assert!(!line.contains("github.com"), "{lines:#?}");
        }
        assert!(app_line(false, &prefix).contains(&format!("`{prefix}setup status`")));
    }

    /// The recovery commands init prints while waiting, on timeout and for an
    /// unconfirmed installation open setup for the signed-in organization on
    /// the same service, with this binary and an explicit bundle.
    #[cfg(unix)]
    #[test]
    fn recovery_commands_keep_the_organization_service_binary_and_bundle() {
        let organization = Uuid::from_u128(42);
        let origin = Origin::parse("https://proofline.example:8443").unwrap();
        let bundle = Path::new("/etc/corp certs/it's root.pem");
        let prefix = setup::program_prefix(
            "'/opt/my bin/proofline'",
            Some(&origin),
            Some(organization),
            Some(bundle),
        );
        let expected = format!(
            "'/opt/my bin/proofline' --base-url https://proofline.example:8443 --org {organization} --ca-cert '/etc/corp certs/it'\\''s root.pem' "
        );
        assert_eq!(prefix, expected);
        assert!(
            install_without_address(&prefix)
                .contains(&format!("Run `{expected}setup` to open installation.")),
        );
        assert_eq!(
            missing_after_wait(5, false, &prefix),
            format!(
                "The GitHub App installation was not recorded within 5 minutes. Run `{expected}setup` to install it, then rerun the same init command."
            )
        );
        assert_eq!(
            missing_after_wait(5, true, &prefix),
            "The GitHub App installation was not recorded within 5 minutes. Install it at the address above, then rerun the same init command."
        );
        assert!(app_line(false, &prefix).contains(&format!("`{expected}setup status` lists")));
        assert_eq!(app_line(true, &prefix), "The GitHub App is installed.");

        let credential = Credential {
            organization_id: organization,
            ..stored("setup:write", None)
        };
        let lines = ladder(
            &json!({"gaps": [], "blockers": []}),
            false,
            "'/opt/my bin/proofline'",
            &origin,
            Some(bundle),
            &credential,
            None,
        );
        assert_eq!(lines[1], app_line(false, &expected));
    }

    #[test]
    fn a_recorded_first_review_completes_rung_one_and_leaves_the_rest_optional() {
        let organization = Uuid::from_u128(42);
        let lines = ladder_of(
            &json!({"first_pull_request_review_complete": true,
                "gaps": [gap("acme/api")], "blockers": []}),
            organization,
        );
        assert_eq!(
            lines[..5],
            [
                format!("Signed in to Proofline organization {organization}."),
                "The GitHub App is installed.".to_owned(),
                String::new(),
                "Rung 0  Sign-in: done.".to_owned(),
                "Rung 1  First review: done. Setup can stop here.".to_owned(),
            ]
        );
        // Gaps that remain belong to later rungs, which the person chooses.
        assert!(
            lines.iter().all(|line| !line.contains("acme/api ")),
            "{lines:#?}"
        );
        assert_eq!(lines[5], "Optional, when the person asks for one:");
        let prefix = format!("proofline --org {organization} ");
        assert_eq!(line(&lines, "Rung 2"), "Rung 2  Repository YAML");
        line(&lines, &format!("{prefix}doctor --repo OWNER/REPO "));
        for (rung, command) in [
            (
                "Rung 3",
                format!("{prefix}connections list --kind messages "),
            ),
            ("Rung 4", format!("{prefix}connections list --kind clouds ")),
        ] {
            assert!(
                line(&lines, rung).starts_with(&format!("{rung}  {command}")),
                "{lines:#?}"
            );
        }
        assert!(line(&lines, "Rung 3").ends_with("https://proofline.sh/help/connect-slack/"));
        assert!(line(&lines, &format!("{prefix}config get --explain")).contains("OWNER/REPO"));
    }

    #[test]
    fn rung_three_reports_slack_from_the_connection_list_read() {
        let organization = Uuid::from_u128(42);
        let prefix = format!("proofline --org {organization} ");
        let credential = Credential {
            organization_id: organization,
            ..stored(&crate::config::SETUP_SCOPES.join(" "), None)
        };
        let status = json!({"first_pull_request_review_complete": true,
            "gaps": [], "blockers": []});
        let rung_three = |slack| {
            let lines = ladder(
                &status,
                true,
                "proofline",
                &default(),
                None,
                &credential,
                slack,
            );
            line(&lines, "Rung 3").to_owned()
        };
        for (slack, purpose) in [
            (None, "see whether Slack is connected."),
            (Some(Slack::Connected), "Slack: connected."),
            (Some(Slack::NeedsAttention), "Slack: needs attention."),
            (Some(Slack::NotConnected), "Slack: not connected."),
        ] {
            let line = rung_three(slack);
            assert!(
                line.starts_with(&format!(
                    "Rung 3  {prefix}connections list --kind messages "
                )),
                "{line}"
            );
            assert!(line.contains(purpose), "{line}");
        }
        assert!(
            !rung_three(Some(Slack::Connected)).contains("connect-slack"),
            "a connected workspace needs no connection guide"
        );
        assert!(
            rung_three(Some(Slack::NotConnected))
                .ends_with("https://proofline.sh/help/connect-slack/")
        );
    }

    #[test]
    fn rung_four_reports_cloud_evidence_readiness_from_setup_status() {
        let organization = Uuid::from_u128(42);
        let prefix = format!("proofline --org {organization} ");
        let rung_four = |evidence: Option<serde_json::Value>| {
            let mut status = json!({"first_pull_request_review_complete": true,
                "gaps": [], "blockers": []});
            if let Some(evidence) = evidence {
                status["environment_evidence"] = evidence;
            }
            line(&ladder_of(&status, organization), "Rung 4").to_owned()
        };
        let environment = |name: &str, connected: bool, ready: bool| {
            json!({"environment_id": Uuid::from_u128(7), "display_name": name,
                "connected": connected, "kian_evidence_ready": ready})
        };

        // An older server leaves the rung as it was.
        let unreported = rung_four(None);
        assert!(
            unreported.starts_with(&format!("Rung 4  {prefix}connections list --kind clouds ")),
            "{unreported}"
        );
        assert!(unreported.ends_with(
            "see the cloud connections behind environment checks: https://proofline.sh/help/create-environment/"
        ));

        for evidence in [json!([]), json!([environment("Staging", false, false)])] {
            let line = rung_four(Some(evidence));
            assert!(
                line.starts_with(&format!("Rung 4  {prefix}connections list --kind clouds ")),
                "{line}"
            );
            assert!(line.contains("not started: no environment has a cloud connection."));
            assert!(line.ends_with("https://proofline.sh/help/create-environment/"));
        }

        let pending = rung_four(Some(json!([
            environment("Staging", false, false),
            environment("Production\u{1b}[2J", true, false),
        ])));
        assert!(
            pending.starts_with(&format!("Rung 4  {prefix}setup status ")),
            "{pending}"
        );
        assert!(pending.contains("pending: Production"), "{pending}");
        assert!(!pending.contains('\u{1b}'), "{pending}");

        let done = rung_four(Some(json!([
            environment("Staging", true, false),
            environment("Production", true, true),
        ])));
        assert!(
            done.starts_with(&format!("Rung 4  {prefix}connections list --kind clouds ")),
            "{done}"
        );
        assert!(done.contains("done: Kian holds ready inventory for Production."));
        // Readiness of evidence is never a claim that the environment was checked.
        for line in [&unreported, &pending, &done] {
            assert!(!line.contains("checked"), "{line}");
            assert!(!line.contains("safe"), "{line}");
        }
    }

    #[test]
    fn one_upgrade_before_rung_two_names_only_missing_organization_scopes() {
        check_optional_scopes(false, "");
        check_optional_scopes(true, " --no-browser");
    }

    fn check_optional_scopes(no_browser: bool, suffix: &str) {
        let organization = Uuid::from_u128(42);
        let prefix = format!("proofline --org {organization} ");
        let status = json!({"first_pull_request_review_complete": true, "blockers": []});
        let setup = crate::config::SETUP_SCOPES.join(" ");
        let optional = |credential: &Credential| {
            let lines = super::ladder(
                &status,
                true,
                super::LadderCommands {
                    program: "proofline",
                    prefix: &prefix,
                    no_browser,
                },
                credential,
                None,
                None,
            );
            let start = lines
                .iter()
                .position(|line| line == "Optional, when the person asks for one:")
                .unwrap();
            // Rung 1's stopping point stays above the optional rungs.
            assert_eq!(
                lines[start - 1],
                "Rung 1  First review: done. Setup can stop here."
            );
            lines[start + 1..].to_vec()
        };

        for (held, missing, flags) in [
            ("org:configure", "org:read", "--add-scope org:read"),
            ("org:read", "org:configure", "--add-scope org:configure"),
            (
                "",
                "org:read and org:configure",
                "--add-scope org:read --add-scope org:configure",
            ),
        ] {
            let lines = optional(&Credential {
                organization_id: organization,
                ..stored(&format!("setup:write {held}"), None)
            });
            assert_eq!(
                lines[0],
                format!("  This sign-in lacks {missing}. Run this command to upgrade it.")
            );
            assert_eq!(
                lines[1]
                    .strip_suffix(&format!("approve {missing} in the browser"))
                    .unwrap()
                    .trim(),
                format!("{prefix}login {flags}{suffix}")
            );
            assert_eq!(lines[2], "  Rung 2  Repository YAML");
            assert_eq!(
                lines.iter().filter(|line| line.contains("login ")).count(),
                1
            );
        }

        let lines = optional(&Credential {
            organization_id: organization,
            ..stored(&setup, None)
        });
        assert_eq!(lines[0], "  Rung 2  Repository YAML");
        assert!(lines.iter().all(|line| !line.contains("org:read")));
        assert!(line(&lines, "Rung 3").starts_with(&format!(
            "Rung 3  {prefix}connections list --kind messages "
        )));

        // PROOFLINE_TOKEN outranks a stored sign-in, so the step names both
        // ways to reach org:read.
        let lines = optional(&Credential {
            organization_id: organization,
            source: Source::Environment,
            scope: None,
            ..stored("", None)
        });
        assert_eq!(
            lines[0],
            "  Rungs 2 to 4 need org:read. PROOFLINE_TOKEN takes precedence over a stored sign-in. If it lacks org:read, replace it or unset it before signing in."
        );
        assert_eq!(
            lines[1]
                .strip_suffix("approve org:read in the browser")
                .unwrap()
                .trim(),
            format!("{prefix}login --add-scope org:read{suffix}")
        );
        assert_eq!(lines[2], "  Rung 2  Repository YAML");
    }

    #[test]
    fn an_unstarted_rung_one_lists_gaps_and_the_commands_that_reach_a_review() {
        let organization = Uuid::from_u128(42);
        let lines = ladder_of(
            &json!({"gaps": [gap("acme/api")], "blockers": []}),
            organization,
        );
        let prefix = format!("proofline --org {organization} ");
        assert_eq!(
            lines[4..7],
            [
                "Rung 1  First review: not done.".to_owned(),
                "  Setup gaps:".to_owned(),
                format!(
                    "    acme/api  Code reviews are off. Turn them on.  {prefix}config get --repo acme/api"
                ),
            ]
        );
        let candidates = lines
            .iter()
            .position(|l| l.contains("reviews candidates"))
            .unwrap();
        for (offset, command) in [
            format!("{prefix}reviews candidates   "),
            format!("{prefix}review --repo OWNER/REPO --pr N   "),
            format!("{prefix}setup status   "),
        ]
        .iter()
        .enumerate()
        {
            assert!(
                lines[candidates + offset]
                    .trim_start()
                    .starts_with(command.trim_end()),
                "{lines:#?}"
            );
        }
        // The purposes line up after the longest command.
        assert_eq!(
            lines[candidates].find("   list open pull requests"),
            lines[candidates + 2].find("   read the first")
        );
    }

    #[test]
    fn a_closed_only_first_review_hands_off_to_the_browser_step() {
        let organization = Uuid::from_u128(42);
        let page = format!("https://console.example/orgs/by-id/{organization}/setup?step=review");
        let closed_only = |extra: serde_json::Value| {
            let mut status = json!({"gaps": [], "blockers": [], "first_review_closed_only": true,
                "console_url": "https://console.example/orgs/github/acme"});
            status
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            ladder_of(&status, organization)
        };
        let lines = closed_only(json!({}));
        let rung = lines
            .iter()
            .position(|line| line == "Rung 1  First review: not done.")
            .unwrap();
        assert_eq!(
            lines[rung + 1..rung + 4],
            [
                "  Setup has no gaps.".to_owned(),
                "  No open pull request can take the first review. The First review step in the browser shows a recently closed one and asks you to confirm its review:".to_owned(),
                format!("    {page}"),
            ]
        );
        assert!(
            lines[rung + 4]
                .trim_start()
                .starts_with(&format!("proofline --org {organization} setup status")),
            "{lines:#?}"
        );
        for line in &lines {
            assert!(!line.contains("review --repo"), "{lines:#?}");
            assert!(!line.contains("reviews candidates"), "{lines:#?}");
        }

        // Without the flag, or with no usable console address, the open
        // candidates stay the way to a first review.
        for status in [
            json!({"first_review_closed_only": false}),
            json!({"console_url": "http://console.example/orgs/github/acme"}),
            json!({"console_url": "https://"}),
            json!({"console_url": null}),
        ] {
            let lines = closed_only(status);
            assert!(
                lines.iter().any(|l| l.contains("reviews candidates")),
                "{lines:#?}"
            );
            assert!(
                lines.iter().all(|l| !l.contains("step=review")),
                "{lines:#?}"
            );
        }
        let older = ladder_of(&json!({"gaps": [], "blockers": []}), organization);
        assert!(
            older.iter().any(|l| l.contains("reviews candidates")),
            "{older:#?}"
        );

        // Repository access and a recorded review come before the handoff.
        let review = Uuid::from_u128(7);
        for (extra, kept) in [
            (
                json!({"gaps": [{"code": "NO_REPOSITORY_ACCESS", "scope": {"kind": "organization"},
                    "sentence": "The App reaches no repository.", "command": "proofline setup status"}]}),
                "The App reaches no repository.".to_owned(),
            ),
            (
                json!({"blockers": [{"code": "GITHUB_IMPORT_RUNNING"}]}),
                "GitHub repository import is running".to_owned(),
            ),
            (
                json!({"stopped_first_review": {"review_id": review, "outcome": "FAILED"}}),
                format!("findings --review {review}"),
            ),
            (
                json!({"first_pull_request_review_complete": true}),
                "Rung 1  First review: done. Setup can stop here.".to_owned(),
            ),
        ] {
            let lines = closed_only(extra);
            assert!(lines.iter().any(|l| l.contains(&kept)), "{lines:#?}");
            assert!(
                lines.iter().all(|l| !l.contains("step=review")),
                "{lines:#?}"
            );
        }
    }

    #[test]
    fn github_access_actions_take_precedence_over_the_closed_only_handoff() {
        let settings = "https://github.com/organizations/acme/settings/installations/42";
        let repository = Uuid::from_u128(7);
        for (code, scope) in [
            (
                "GITHUB_PERMISSIONS_PENDING",
                json!({"kind": "organization"}),
            ),
            (
                "REPOSITORY_ACCESS_LOST",
                json!({"kind": "repository", "repository_id": repository, "full_name": "acme/app"}),
            ),
        ] {
            let mut status = json!({
                "first_review_closed_only": true,
                "console_url": "https://console.example/orgs/github/acme",
                "github_repository_access_url": settings,
                "gaps": [{"code": code, "scope": scope,
                    "sentence": "An App owner takes action at github_repository_access_url.",
                    "command": "proofline setup status"}],
            });
            let lines = ladder_of(&status, Uuid::from_u128(42));
            assert!(
                lines.iter().any(|line| line.contains(settings)),
                "{lines:#?}"
            );
            assert!(
                lines
                    .iter()
                    .all(|line| !line.contains("step=review")
                        && !line.contains("reviews candidates")),
                "{lines:#?}"
            );

            status["first_review_closed_only"] = json!(false);
            let lines = ladder_of(&status, Uuid::from_u128(42));
            assert!(
                lines.iter().any(|line| line.contains("reviews candidates")),
                "{lines:#?}"
            );
        }
    }

    #[test]
    fn a_stopped_first_review_names_its_record_under_rung_one() {
        let review = Uuid::from_u128(7);
        let lines = ladder_of(
            &json!({"gaps": [], "blockers": [],
                "stopped_first_review": {"review_id": review, "outcome": "FAILED"}}),
            Uuid::nil(),
        );
        assert_eq!(lines[4], "Rung 1  First review: not done.");
        assert!(
            lines[5].starts_with(&format!("  First review {review}  ")),
            "{lines:#?}"
        );
        assert!(
            lines[5].ends_with(&format!("findings --review {review}")),
            "{lines:#?}"
        );
        assert!(
            lines
                .iter()
                .all(|line| !line.contains("reviews candidates"))
        );
    }

    #[test]
    fn the_ladder_keeps_a_custom_origin_and_this_binary_in_its_commands() {
        let organization = Uuid::from_u128(42);
        let origin = Origin::parse("https://proofline.example:8443").unwrap();
        let scopes = crate::config::SETUP_SCOPES.join(" ");
        let credential = Credential {
            organization_id: organization,
            ..stored(&scopes, None)
        };
        let lines = ladder(
            &json!({"gaps": []}),
            true,
            "/opt/bin/proofline",
            &origin,
            None,
            &credential,
            None,
        );
        assert!(
            lines[3].ends_with("run later commands as /opt/bin/proofline."),
            "{lines:#?}"
        );
        let prefix = format!(
            "/opt/bin/proofline --base-url https://proofline.example:8443 --org {organization} "
        );
        assert!(line(&lines, &format!("{prefix}reviews candidates")).len() > prefix.len());
        assert!(lines.iter().all(|line| !line.contains("login --add-scope")));
        assert!(lines.windows(2).any(|pair| {
            pair[0].trim_start() == "Rung 2  Repository YAML"
                && pair[1]
                    .trim_start()
                    .starts_with(&format!("{prefix}config get --explain --repo OWNER/REPO "))
        }));
        line(&lines, &format!("{prefix}doctor --repo OWNER/REPO "));

        let loopback = Origin::parse("http://[::1]:8080").unwrap();
        let lines = ladder(
            &json!({"gaps": []}),
            true,
            "proofline",
            &loopback,
            None,
            &credential,
            None,
        );
        line(
            &lines,
            &format!("proofline --base-url 'http://[::1]:8080' --org {organization} review "),
        );
    }

    /// Every service command on the ladder, from the first-review steps and
    /// gap commands to the scope upgrade and each optional rung, keeps the
    /// bundle given on init's command line, quoted as one shell word.
    #[cfg(unix)]
    #[test]
    fn every_ladder_command_keeps_an_explicit_ca_bundle() {
        let organization = Uuid::from_u128(42);
        let origin = Origin::parse("https://proofline.example:8443").unwrap();
        let credential = Credential {
            organization_id: organization,
            ..stored("setup:write", None)
        };
        let bundle = Path::new("/etc/corp certs/it's root.pem");
        let status = json!({"gaps": [gap("acme/api")], "blockers": []});
        let lines = ladder(
            &status,
            true,
            "/opt/bin/proofline",
            &origin,
            Some(bundle),
            &credential,
            None,
        );
        let prefix = format!(
            "/opt/bin/proofline --base-url https://proofline.example:8443 --org {organization} --ca-cert '/etc/corp certs/it'\\''s root.pem' "
        );
        let commands: Vec<_> = lines
            .iter()
            .filter(|line| line.contains("/opt/bin/proofline "))
            .collect();
        for start in [
            "config get --repo acme/api",
            "reviews candidates",
            "review --repo OWNER/REPO --pr N",
            "setup status",
            "login --add-scope org:read",
            "config get --explain --repo OWNER/REPO",
            "doctor --repo OWNER/REPO",
            "connections list",
        ] {
            assert!(
                commands
                    .iter()
                    .any(|line| line.contains(&format!("{prefix}{start}"))),
                "{start}: {lines:#?}"
            );
        }
        assert!(
            commands
                .iter()
                .all(|line| line.matches("/opt/bin/proofline ").count()
                    == line.matches(&prefix).count()),
            "{lines:#?}"
        );

        let without = ladder(
            &status,
            true,
            "/opt/bin/proofline",
            &origin,
            None,
            &credential,
            None,
        );
        assert!(without.iter().all(|line| !line.contains("--ca-cert")));
        assert_eq!(
            without,
            lines
                .iter()
                .map(|line| line.replace(" --ca-cert '/etc/corp certs/it'\\''s root.pem'", ""))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn only_a_bundle_the_environment_does_not_select_is_printed_absolute() {
        assert_eq!(explicit_ca_cert(None, Some(OsStr::new("corp.pem"))), None);
        assert_eq!(
            explicit_ca_cert(Some(Path::new("corp.pem")), Some(OsStr::new("corp.pem"))),
            None
        );
        let relative = explicit_ca_cert(Some(Path::new("corp.pem")), None).unwrap();
        assert!(relative.is_absolute(), "{}", relative.display());
        assert!(relative.ends_with("corp.pem"));
        let absolute = std::env::temp_dir().join("corp.pem");
        assert_eq!(
            explicit_ca_cert(Some(&absolute), Some(OsStr::new("other.pem"))),
            Some(absolute)
        );
    }

    #[test]
    fn rung_one_stays_short_with_many_gaps_and_reports_an_import_or_older_status() {
        let gaps: Vec<_> = (0..20).map(|n| gap(&format!("acme/repo{n}"))).collect();
        let lines = ladder_of(&json!({"gaps": gaps}), Uuid::nil());
        assert!(lines.contains(&"    and 14 more.".to_owned()), "{lines:#?}");
        assert!(lines.iter().all(|line| !line.contains("acme/repo6 ")));

        let importing = ladder_of(
            &json!({"gaps": [], "blockers": [{"code": "GITHUB_IMPORT_RUNNING"}]}),
            Uuid::nil(),
        );
        assert_eq!(importing[6], "    GitHub repository import is running");
        assert!(
            importing
                .iter()
                .all(|line| !line.contains("reviews candidates"))
        );
        // An older server sends no gap list: the review commands remain.
        let older = ladder_of(&json!({"blockers": []}), Uuid::nil());
        assert!(older[5].contains("reviews candidates"), "{older:#?}");
        let unreadable = ladder_of(&json!({"gaps": [{"scope": "?"}]}), Uuid::nil());
        assert!(unreadable[5].starts_with("  Setup gaps could not be read"));
    }

    #[cfg(unix)]
    #[test]
    fn printed_commands_run_this_binary_when_path_finds_another_or_none() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = tempfile::tempdir().unwrap();
        let executable = |file: &Path, mode: u32| {
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, "").unwrap();
            std::fs::set_permissions(file, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let exe = directory.path().join("bin dir").join("proofline");
        executable(&exe, 0o755);
        let other = directory.path().join("other");
        executable(&other.join("proofline"), 0o755);
        // A file the user may not execute is not the shell's `proofline`.
        let plain = directory.path().join("plain");
        executable(&plain.join("proofline"), 0o644);
        let past_plain = std::env::join_paths([&plain, exe.parent().unwrap()]).unwrap();
        assert_eq!(program(Some(&exe), Some(&past_plain)), "proofline");

        let on_path = std::env::join_paths([exe.parent().unwrap(), &other]).unwrap();
        assert_eq!(program(Some(&exe), Some(&on_path)), "proofline");
        let shadowed = std::env::join_paths([&other, exe.parent().unwrap()]).unwrap();
        let quoted = format!("'{}'", exe.display());
        assert_eq!(program(Some(&exe), Some(&shadowed)), quoted);
        assert_eq!(program(Some(&exe), None), quoted);
        assert_eq!(program(None, None), "proofline");
        let bare = other.join("proofline");
        assert_eq!(
            program(Some(&bare), Some(OsStr::new(""))),
            bare.display().to_string()
        );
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
            retry_after: None,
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

    /// The optional rungs as init prints them, from `rungs` when the server
    /// reports it.
    fn optional_rungs(rungs: Option<serde_json::Value>) -> Vec<String> {
        let mut status = json!({"first_pull_request_review_complete": true,
            "gaps": [], "blockers": [],
            "environment_evidence": [{"display_name": "Staging",
                "connected": true, "kian_evidence_ready": false}]});
        if let Some(rungs) = rungs {
            status["rungs"] = rungs;
        }
        let lines = ladder_of(&status, Uuid::from_u128(42));
        let start = lines
            .iter()
            .position(|line| {
                line == "  Rung 2  Repository YAML"
                    || line.starts_with("  Rung 2  Repository YAML:")
            })
            .unwrap();
        let prefix = format!("--org {} ", Uuid::from_u128(42));
        lines[start..lines.len() - 1]
            .iter()
            .map(|line| {
                line.replace(&prefix, "")
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .collect()
    }

    /// A reported Rung 3 decides the Slack state over any connection list
    /// read: missing, agreeing or contradicting it.
    #[test]
    fn rung_three_follows_the_reported_slack_state_over_the_connection_list_read() {
        let organization = Uuid::from_u128(42);
        let credential = Credential {
            organization_id: organization,
            ..stored(&crate::config::SETUP_SCOPES.join(" "), None)
        };
        let prefix = format!("proofline --org {organization} ");
        let beta = "Connecting requires admission to the Slack private beta. https://proofline.sh/help/connect-slack/";
        for (state, purpose) in [
            ("not_started", format!("Slack: not connected. {beta}")),
            (
                "in_progress",
                "Slack: in progress. See where the connection stands".to_owned(),
            ),
            (
                "attention_required",
                "Slack: needs attention. See the reason".to_owned(),
            ),
            ("complete", "Slack: connected. See the workspace".to_owned()),
        ] {
            let status = json!({"first_pull_request_review_complete": true,
                "gaps": [], "blockers": [],
                "rungs": rungs("not_started", state, "not_started")});
            for read in [
                None,
                Some(Slack::Connected),
                Some(Slack::NeedsAttention),
                Some(Slack::NotConnected),
            ] {
                let lines = ladder(
                    &status,
                    true,
                    "proofline",
                    &default(),
                    None,
                    &credential,
                    read,
                );
                let rung = line(&lines, "Rung 3");
                assert_eq!(
                    rung.split_whitespace().collect::<Vec<_>>().join(" "),
                    format!("Rung 3 {prefix}connections list --kind messages {purpose}"),
                    "{state} with {read:?}"
                );
            }
        }
    }

    fn rungs(settings: &str, slack: &str, cloud: &str) -> serde_json::Value {
        let mut settings_file = json!({"rung": 2, "step": "settings_file", "state": settings});
        if settings == "attention_required" {
            settings_file["attention_repository"] = json!({"id": Uuid::from_u128(9),
                "name": "api", "full_name": "acme/api", "source_provider": "github"});
        }
        json!([
            {"rung": 0, "step": "sign_in", "state": "complete"},
            {"rung": 1, "step": "first_review", "state": "complete"},
            settings_file,
            {"rung": 3, "step": "slack", "state": slack},
            {"rung": 4, "step": "cloud_evidence", "state": cloud},
        ])
    }

    /// Snapshots of Rungs 2 to 4 for each reported state and for a server
    /// that omits `rungs`, with the organization option removed and spaces
    /// collapsed.
    #[test]
    fn optional_rungs_print_their_reported_states() {
        let config = "proofline config get --explain --repo OWNER/REPO read the effective settings and their sources";
        let doctor = "proofline doctor --repo OWNER/REPO run in that repository's checkout to validate the local draft (requires current write access)";
        let slack_off = "Rung 3 proofline connections list --kind messages Slack: not connected. Connecting requires admission to the Slack private beta. https://proofline.sh/help/connect-slack/";
        let pending = "Rung 4 proofline setup status pending: Staging has a cloud connection and Kian's inventory of it is not ready yet. Read readiness again later";
        assert_eq!(
            optional_rungs(None),
            [
                "Rung 2 Repository YAML",
                config,
                doctor,
                "Rung 3 proofline connections list --kind messages see whether Slack is connected. Connecting requires admission to the Slack private beta. https://proofline.sh/help/connect-slack/",
                pending,
            ]
        );
        assert_eq!(
            optional_rungs(Some(rungs("not_started", "not_started", "not_started"))),
            [
                "Rung 2 Repository YAML: not started.",
                config,
                doctor,
                slack_off,
                "Rung 4 proofline connections list --kind clouds not started: no environment has a cloud connection. Connect one: https://proofline.sh/help/create-environment/",
            ]
        );
        assert_eq!(
            optional_rungs(Some(rungs(
                "attention_required",
                "not_started",
                "in_progress"
            ))),
            [
                "Rung 2 Repository YAML: needs attention in acme/api.",
                "proofline config get --explain --repo acme/api read the effective settings and their sources",
                "proofline doctor --repo acme/api run in that repository's checkout to validate the local draft (requires current write access)",
                slack_off,
                pending,
            ]
        );
        assert_eq!(
            optional_rungs(Some(rungs("complete", "complete", "complete"))),
            [
                "Rung 2 Repository YAML: done.",
                config,
                doctor,
                "Rung 3 proofline connections list --kind messages Slack: connected. See the workspace",
                "Rung 4 proofline connections list --kind clouds done: Kian holds ready inventory for an environment. See the cloud connections behind environment checks",
            ]
        );
    }
}
