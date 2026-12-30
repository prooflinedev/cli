//! The `proofline` command-line client. It signs in through the browser, keeps
//! its token in the operating system keychain, and reads and requests reviews
//! through the public review API. It shares no code with the server crate.

mod agent;
mod annotations;
pub mod api;
pub mod clerk_pkce;
pub mod clerk_sign_in;
mod config;
mod connections;
mod coverage;
pub mod credentials;
mod deploy;
pub mod device;
mod doctor;
mod editor;
mod environments;
pub mod git;
mod github_actions;
mod gitlab_ci;
mod hooks;
mod init;
mod mcp;
mod memory;
pub mod model;
mod notifications;
mod organization_name;
pub mod origin;
pub mod outcome;
mod postgres_catalog;
mod preflight;
mod progress;
pub mod render;
mod repositories;
mod result;
mod sarif;
mod scan;
mod secret;
mod setup;
mod severity;
pub mod style;
pub mod text;
mod tls;
mod unique_json;
pub mod update;

use std::io::{IsTerminal as _, Write as _};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context as _, bail};
use clap::{Args, Parser, Subcommand};
use secrecy::{ExposeSecret as _, SecretString};
use serde::Deserialize as _;
use uuid::Uuid;

use crate::api::{Api, ApiError, DelegationState, Http};
use crate::credentials::{Credential, Resource, Source};
mod fixes;
mod knowledge;
mod tools;

use crate::model::{
    CommitReviewRequest, FileReviewRequest, ModelWarning, OpenItems, PatchReviewRequest,
    RepositoryNames, ReviewDetail, ReviewFilters, ReviewSummary,
};
use crate::origin::{DEFAULT_ORIGIN, Origin};
use crate::outcome::Outcome;
use crate::severity::Severity;
use crate::style::{Color, Sgr, Style};

const FIRST_POLL_SECONDS: u64 = 5;
const LONGEST_POLL_SECONDS: u64 = 60;
const SEARCH_PAGES: usize = 10;
/// What `findings`, `review` and `stop` need. The approval page shows each one
/// and can narrow them.
const DEFAULT_SCOPES: [&str; 3] = ["reviews:read", "findings:read", "reviews:request"];

/// An error layer that names what failed and, apart from it, the one thing
/// to run next. The binary prints the hint on its own line; elsewhere it reads
/// as `what; hint`.
#[derive(Debug)]
pub struct Hinted {
    /// `None` when the layer beneath already says what failed.
    what: Option<String>,
    hint: String,
    source: Option<anyhow::Error>,
}

impl std::fmt::Display for Hinted {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.what {
            Some(what) => write!(formatter, "{what}; {}", self.hint),
            None => formatter.write_str(&self.hint),
        }
    }
}

impl std::error::Error for Hinted {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        let source: &(dyn std::error::Error + 'static) = self.source.as_ref()?.as_ref();
        Some(source)
    }
}

/// `error`, explained by `what` and followed by `hint`.
pub(crate) fn hinted(
    error: impl Into<anyhow::Error>,
    what: impl Into<String>,
    hint: impl Into<String>,
) -> anyhow::Error {
    anyhow::Error::new(Hinted {
        what: Some(what.into()),
        hint: hint.into(),
        source: Some(error.into()),
    })
}

/// `error`, which already says what failed, followed by `hint`.
pub(crate) fn hint_after(
    error: impl Into<anyhow::Error>,
    hint: impl Into<String>,
) -> anyhow::Error {
    anyhow::Error::new(Hinted {
        what: None,
        hint: hint.into(),
        source: Some(error.into()),
    })
}

/// A failure with nothing beneath it, and its next step.
pub(crate) fn hint_only(what: impl Into<String>, hint: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(Hinted {
        what: Some(what.into()),
        hint: hint.into(),
        source: None,
    })
}

/// Names `command` as the sign-in for `what` when a new sign-in is what the
/// credential lacks. Any other credential failure keeps its own next step,
/// so the two never disagree.
pub(crate) fn sign_in_for(error: anyhow::Error, what: &str, command: &str) -> anyhow::Error {
    match error.downcast_ref::<credentials::CredentialError>() {
        Some(credentials::CredentialError::Missing(_) | credentials::CredentialError::Corrupt) => {
            hinted(
                error,
                format!("could not sign in for {what}"),
                format!("run `{command}`"),
            )
        }
        _ => error,
    }
}

/// Splits `error` into what failed, its causes joined by `: `, and at most
/// one hint: the outermost layer's, which knows the command being run.
pub fn present(error: &anyhow::Error) -> (String, Option<String>) {
    let mut what = Vec::new();
    let mut hint = None;
    for cause in error.chain() {
        let (message, own) = match (
            cause.downcast_ref::<Hinted>(),
            cause.downcast_ref::<credentials::CredentialError>(),
        ) {
            (Some(layer), _) => (layer.what.clone(), Some(layer.hint.clone())),
            (None, Some(credential)) => (Some(credential.what()), credential.hint()),
            (None, None) => (Some(cause.to_string()), None),
        };
        what.extend(message);
        hint = hint.or(own);
    }
    (what.join(": "), hint)
}

/// The hint for a command line clap refused, when the mistake is a common one:
/// `--setup` is the installer's flag, not the CLI's.
pub fn parse_hint(error: &clap::Error) -> Option<&'static str> {
    use clap::error::{ContextKind, ContextValue, ErrorKind};

    let setup = error.kind() == ErrorKind::UnknownArgument
        && matches!(
            error.get(ContextKind::InvalidArg),
            Some(ContextValue::String(argument)) if argument == "--setup"
        );
    setup.then_some(
        "`--setup` is the installer's option; run `proofline init` for first-time setup, or `proofline setup` for browser onboarding",
    )
}

/// The scopes `login --add-scope` asks for: the stored sign-in's, or the
/// default review scopes without one, followed by each added scope it lacks.
fn merged_scopes(stored: Option<&str>, added: &[String]) -> Vec<String> {
    let mut scopes: Vec<String> = stored
        .map(|scope| scope.split_whitespace().map(str::to_owned).collect())
        .unwrap_or_default();
    if scopes.is_empty() {
        scopes = DEFAULT_SCOPES.map(str::to_owned).to_vec();
    }
    for scope in added {
        if !scopes.contains(scope) {
            scopes.push(scope.clone());
        }
    }
    scopes
}

/// The heading of the options every command accepts, listed after a
/// command's own options.
const GLOBAL_OPTIONS: &str = "Global options";

/// The top-level help lists commands under these headings, everyday work
/// first. Every visible command belongs to exactly one.
const COMMAND_GROUPS: [(&str, &[&str]); 5] = [
    (
        "Get started",
        &["init", "login", "logout", "status", "setup", "doctor"],
    ),
    (
        "Reviews",
        &[
            "review",
            "findings",
            "walkthrough",
            "reviews",
            "history",
            "rerun",
            "stop",
            "ci",
            "hooks",
        ],
    ),
    (
        "Configuration",
        &[
            "config",
            "repos",
            "rules",
            "learnings",
            "memory",
            "connections",
            "connect",
            "disconnect",
            "env",
            "notifications",
            "follows",
            "secret",
        ],
    ),
    ("Tools", &["agent", "update", "completions", "help"]),
    (
        "Private beta & advanced",
        &[
            "fix",
            "fix-prompt",
            "recheck",
            "session",
            "ask",
            "scan",
            "export",
            "coverage",
            "postgres-catalog",
            "routing",
            "rules-applied",
            "run",
            "guidance",
            "architecture",
        ],
    ),
];

#[derive(Debug, Parser)]
#[command(
    name = "proofline",
    version,
    about = "Read, request and stop Proofline reviews from a terminal"
)]
pub struct Cli {
    /// Proofline console origin.
    #[arg(
        long,
        global = true,
        env = "PROOFLINE_BASE_URL",
        default_value = DEFAULT_ORIGIN,
        help_heading = GLOBAL_OPTIONS
    )]
    base_url: String,

    /// Organization ID, a UUID, to act in.
    ///
    /// With a token from the environment and no ID,
    /// the CLI asks the server for the token's organizations and uses the only
    /// one; pass an ID when the token reaches several or the lookup fails. A
    /// given ID always takes precedence. A browser sign-in already names its
    /// organization and refuses a different ID. Native knowledge, fix and
    /// config commands send this target per MCP call; the server authorizes
    /// it. The raw mcp bridge relays each call's own target and only checks
    /// this one against a stored sign-in.
    #[arg(
        long,
        global = true,
        env = "PROOFLINE_ORGANIZATION_ID",
        help_heading = GLOBAL_OPTIONS
    )]
    org: Option<Uuid>,

    /// PEM file of extra root certificates to trust beside the existing
    /// roots, such as the root of a TLS-inspecting corporate proxy.
    #[arg(
        long,
        global = true,
        env = "PROOFLINE_CA_CERT",
        value_name = "FILE",
        help_heading = GLOBAL_OPTIONS
    )]
    ca_cert: Option<PathBuf>,

    /// Color for terminal text.
    ///
    /// Auto styles each terminal stream unless `TERM=dumb`. A non-empty,
    /// nonzero `CLICOLOR_FORCE` forces styling in auto, even through a pipe.
    /// A non-empty `NO_COLOR` takes precedence in auto. Always and never
    /// override the environment.
    #[arg(
        long,
        global = true,
        value_enum,
        default_value = "auto",
        help_heading = "Global options"
    )]
    color: Color,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Read, propose and apply configuration through the hosted tools.
    #[command(subcommand)]
    Config(config::Command),
    /// Read organization or enterprise rule documents.
    ///
    /// Needs an `org:read` grant.
    #[command(subcommand)]
    Rules(config::RulesCommand),
    /// List learnings and request browser confirmation for a repository decision.
    ///
    /// Needs an `org:read` grant.
    #[command(subcommand)]
    Learnings(config::LearningsCommand),
    /// Read the organization's Git memory: policy, decisions and observations.
    ///
    /// Needs an `org:read` grant and the Memory private beta.
    #[command(subcommand)]
    Memory(memory::Command),
    /// Read the organization's provider connections.
    ///
    /// Needs an `org:read` grant.
    #[command(subcommand)]
    Connections(connections::Command),
    /// List the organization's linked repositories.
    ///
    /// Needs an `org:read` grant.
    #[command(subcommand)]
    Repos(repositories::Command),
    /// Propose registering or verifying a read-only cloud connection.
    ///
    /// Needs an `org:configure` grant (`org:read` for `--installer`).
    #[command(subcommand)]
    Connect(connections::ConnectCommand),
    /// Manage Kian environments: list, propose creation/bindings, and poll inventory sync status.
    ///
    /// Needs an `org:read` grant (`org:configure` for `create` and `bind`).
    #[command(subcommand)]
    Env(environments::Command),
    /// Ask an administrator to approve removal of a recorded connection.
    Disconnect(connections::DisconnectArgs),
    /// Read and change your own notification choices in the organization.
    #[command(subcommand)]
    Notifications(notifications::NotificationsCommand),
    /// List and change how closely you follow repositories and environments.
    #[command(subcommand)]
    Follows(notifications::FollowsCommand),
    /// Read fix context and verify fixes at an explicitly pushed commit.
    ///
    /// Fixes (`fix context`, `fix verify` and `fix status`) are in private
    /// beta (`beta-fixes`).
    #[command(subcommand, after_long_help = api::PRIVATE_BETA_GUIDANCE)]
    Fix(fixes::FixCommand),
    /// Store secrets that configuration refers to by name.
    #[command(subcommand)]
    Secret(secret::Command),
    /// List one page of reviews, retaining its continuation cursor.
    ///
    /// `reviews candidates` lists open GitHub pull requests and GitLab
    /// merge requests eligible for a first review.
    #[command(args_conflicts_with_subcommands = true)]
    Reviews {
        #[command(flatten)]
        list: tools::ListArgs,
        #[command(subcommand)]
        command: Option<tools::ReviewsCommand>,
    },
    /// Read the routing decisions of a review.
    Routing {
        review_id: Uuid,
        /// Print the service's JSON document instead of the decisions.
        #[arg(long)]
        json: bool,
    },
    /// Read every rule and guideline file a review used or skipped.
    RulesApplied {
        review_id: Uuid,
        /// Print the JSON document instead of the lists. Output that is not
        /// a terminal is always JSON.
        #[arg(long)]
        json: bool,
    },
    /// Read a specific recorded pull-request run.
    Run(tools::RunArgs),
    /// Preview, start or inspect a vendor coding-agent session.
    ///
    /// Vendor fix sessions are in private beta (`beta-fixes`).
    #[command(subcommand, after_long_help = api::PRIVATE_BETA_GUIDANCE)]
    Session(tools::SessionCommand),
    /// Retired: read wiki pages from an older Proofline server.
    ///
    /// The hosted Proofline service retired the codebase wiki and refuses
    /// these reads. They still work against an older server that serves the
    /// wiki. To ask a new question about code, run
    /// `proofline ask --repo owner/name 'QUESTION'`.
    #[command(subcommand, hide = true)]
    Wiki(knowledge::WikiCommand),
    /// Ask about code or investigate a question about a linked environment.
    ///
    /// Environment investigations are in private beta.
    #[command(after_long_help = api::PRIVATE_BETA_GUIDANCE)]
    Ask(knowledge::AskArgs),
    /// Read an environment's published architecture document.
    Architecture {
        environment_id: Uuid,
        /// Print the JSON tool result instead of the document text. Output
        /// that is not a terminal is always JSON.
        #[arg(long)]
        json: bool,
    },
    /// Read a review's stored walkthrough: its parts in reading order with
    /// the code each sentence cites.
    Walkthrough {
        /// The review, as `proofline reviews` lists it.
        #[arg(long, value_name = "ID")]
        review: Uuid,
        /// Print the JSON tool result instead of the walkthrough text. Output
        /// that is not a terminal is always JSON.
        #[arg(long)]
        json: bool,
    },
    /// Retired: read plans and their implementations on an older Proofline server.
    ///
    /// The hosted Proofline service retired implementation plans and refuses
    /// these calls, including starting an implementation. They still work
    /// against an older server that serves plans. To ask a new question about
    /// code, run `proofline ask --repo owner/name 'QUESTION'`.
    #[command(subcommand, hide = true)]
    Plan(knowledge::PlanCommand),
    /// Open browser onboarding, or read setup and its instructions from a shell.
    ///
    /// Without a subcommand, opens organization setup in a browser.
    /// Cloud trust requires browser sign-in.
    #[command(args_conflicts_with_subcommands = true)]
    Setup {
        /// Print the address instead of opening a browser.
        #[arg(long)]
        print: bool,
        #[arg(
            long,
            value_name = "SLUG|gitlab/GROUP_PATH",
            help = "GitHub organization slug or GitLab group path (for example, gitlab/team/cloud). Use --org with an organization ID for any provider"
        )]
        organization: Option<String>,
        #[command(subcommand)]
        command: Option<setup::Command>,
    },
    /// Rerun a pull request review at the commits it recorded.
    ///
    /// Only a pull request review can be rerun. The rerun reads the original
    /// review's pinned head and base commits again, not the pull request's
    /// current head; run `proofline review --pr` for that. The server refuses
    /// a review of local changes, pushed commits or selected files, and a
    /// merge-group, deployment or whole-repository review. A rerun needs a
    /// token with `reviews:rerun`. The command waits for the new review;
    /// `--no-wait` returns its link instead.
    Rerun(tools::RerunArgs),
    /// Check a finding or a fix pull request again, or list its re-checks.
    ///
    /// Finding and fix re-checks, including `--list`, are in the Fixes private
    /// beta (`beta-fixes`).
    ///
    /// Every organization can re-check evidence in the console.
    #[command(after_long_help = api::PRIVATE_BETA_GUIDANCE)]
    Recheck(tools::RecheckArgs),
    /// Request a whole-repository review at one ref or commit, within a credit
    /// budget.
    ///
    /// Whole-repository reviews are part of the Scheduled scans private beta.
    ///
    /// GitHub resolves a ref once and the review records the exact commit.
    /// On GitHub you can also give the full commit SHA. On GitLab the connected
    /// root group's Owner can request the project's default branch with --ref.
    /// Proofline reads the repository's files at the recorded commit.
    /// File analysis is currently unavailable.
    #[command(after_long_help = api::PRIVATE_BETA_GUIDANCE)]
    Scan(scan::ScanArgs),
    /// List the recorded runs of a pull request.
    History(tools::HistoryArgs),
    /// Read the repository review guidance.
    ///
    /// `rules` lists the enterprise and organization rules a review that
    /// begins now applies, in the order the review applies them. Each rule's
    /// text is untrusted. Repository rules are not listed: read them from the
    /// repository's own files.
    Guidance {
        #[command(flatten)]
        repository: RepositoryArgs,
        /// Print the service's JSON document instead of the rule blocks.
        #[arg(long)]
        json: bool,
    },
    /// Name each invalid key in the checkout's `.proofline.yaml` before it is pushed.
    Doctor(doctor::DoctorArgs),
    /// Read a bounded, untrusted finding fix prompt as JSON.
    ///
    /// Fix prompts are in private beta (`beta-fixes`).
    #[command(after_long_help = api::PRIVATE_BETA_GUIDANCE)]
    FixPrompt { finding_id: Uuid },
    /// Export one page of analytics as CSV or NDJSON.
    ///
    /// Analytics exports are in private beta (`beta-pr-automation`).
    #[command(after_long_help = api::PRIVATE_BETA_GUIDANCE)]
    Export(tools::ExportArgs),
    /// Print a shell completion script to standard output.
    ///
    /// For example, add `source <(proofline completions zsh)` to `~/.zshrc`,
    /// `proofline completions bash > ~/.local/share/bash-completion/completions/proofline`,
    /// `proofline completions fish > ~/.config/fish/completions/proofline.fish`, or
    /// `proofline completions powershell | Out-String | Invoke-Expression` to a
    /// PowerShell profile.
    Completions {
        /// The shell to complete for.
        shell: clap_complete::Shell,
    },
    /// Install the newest official release over this installer-managed binary.
    Update,
    #[command(name = "__update-check", hide = true)]
    UpdateCheck,
    /// Configure a coding agent to use the existing local MCP bridge.
    Agent(agent::AgentArgs),
    /// Sign in, check the source connection and print the setup ladder
    ///
    /// Uses `PROOFLINE_TOKEN` when set, then a stored sign-in that holds
    /// `setup:write`, and otherwise signs in through the browser with the
    /// setup scopes. For GitLab, it reports group and project selection.
    /// When a GitHub organization needs the GitHub App, it
    /// prints the install address and waits for setup status to record one.
    /// It then prints the setup ladder: Rung 0 the sign-in, Rung 1 the first
    /// pull or merge request review, and the optional Rungs 2 to 4 for
    /// `.proofline.yaml`, Slack and cloud evidence. Its commands run this
    /// binary by full path when `proofline` on `PATH` is another one. When
    /// standard output is not a terminal or `--brief` is set, the
    /// coding-agent pointer that `setup guide` prints follows the ladder.
    /// Progress goes to standard error.
    ///
    /// Exit codes:
    ///   0  signed in and the ladder is printed
    ///   2  the GitHub App installation was not recorded within `--timeout`
    ///   3  sign-in was refused, expired, cannot be kept on this host, or the
    ///      token was refused for setup
    ///   4  Proofline could not be reached or failed
    ///   1  any other error, such as a malformed command line
    #[command(verbatim_doc_comment)]
    Init(init::InitArgs),
    /// Sign in through the browser and keep the token in the OS keychain.
    ///
    /// When the keychain cannot be reached, the token is kept in the credential
    /// file instead. On Linux and macOS, when the keychain cannot be reached, such as over
    /// SSH or in a container with no Secret Service bus, the sign-in is kept in
    /// the owner-only file `$XDG_CONFIG_HOME/proofline/credentials.json`, or
    /// `~/.config/proofline/credentials.json`, and login says so. A locked or
    /// refusing keychain is not bypassed, and Windows has no credential file:
    /// then, and when the file cannot be used either, login refuses before any
    /// approval and names a personal token or browser setup instead.
    Login(LoginArgs),
    /// Remove this console's stored sign-ins.
    ///
    /// Removes the device sign-in and both Clerk sign-ins kept for the
    /// `--base-url` console, from the keychain and from the owner-only
    /// credential file. Other consoles' sign-ins stay. A removed token stays
    /// valid until it expires unless you revoke it in the console. A locked or
    /// refusing keychain is reported, and nothing is removed.
    Logout,
    /// Show which organization and token the CLI uses.
    ///
    /// Without a sign-in, it says how to sign in and exits 1.
    Status {
        /// Print the account, server and setup readout as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Review local changes, pushed commits or an open pull request.
    ///
    /// Reviews the checkout's local changes, its pushed commits, or an open
    /// pull request's current head.
    Review(ReviewArgs),
    /// Stop your own pending or running local patch, pushed-commit or named-file review.
    Stop(StopArgs),
    /// Show the findings of the latest review of a commit or pull request.
    Findings(FindingsArgs),
    /// Retired local MCP bridge; exits with the hosted server's address.
    #[command(hide = true)]
    Mcp,
    /// Commands for a CI job.
    #[command(subcommand)]
    Ci(CiCommand),
    /// Upload coverage reports produced by your CI.
    ///
    /// Coverage uploads are in private beta (`beta-pr-automation`).
    #[command(subcommand, after_long_help = api::PRIVATE_BETA_GUIDANCE)]
    Coverage(coverage::Command),
    /// Capture a PostgreSQL catalog snapshot in CI and upload it.
    ///
    /// The snapshot holds schema metadata, approximate row and byte counts
    /// and connection limits, never rows or index and constraint expressions.
    /// psql connects with the job's own libpq environment, so the database
    /// credential stays in CI.
    #[command(subcommand)]
    PostgresCatalog(postgres_catalog::Command),
    /// Install or remove Git hooks that review each commit and push.
    Hooks(hooks::HooksArgs),
    /// Run an installed Git hook; Git calls this from the hook script.
    #[command(hide = true)]
    Hook(hooks::HookArgs),
}

#[derive(Debug, Subcommand)]
enum CiCommand {
    /// Wait for the pull-request review of the commit under test and report it.
    ///
    /// The job authenticates with `PROOFLINE_TOKEN`. Without it, a GitHub Actions
    /// job that grants `id-token: write` exchanges its OIDC token for a one-hour
    /// token that reads its repository's reviews, and needs no organization ID.
    /// Such a job on a `pull_request` event that finds no review after two
    /// minutes asks once for a withheld review of its head. A GitLab CI job
    /// that declares an `id_tokens` entry named `PROOFLINE_ID_TOKEN`, with
    /// this console's `/ci` URL as its `aud`, exchanges that token the same
    /// way, and a merge request pipeline asks for the review.
    Review(CiReviewArgs),
    /// Wait for Proofline to record a check of the deploys of the commit
    /// under test and exit by what the checks recorded.
    ///
    /// Verify is in private beta. Until the organization is admitted,
    /// Proofline records no checks for its deploys. They read UNVERIFIED
    /// and the command exits 2.
    ///
    /// It reads the deploys of the commit in the repository, keeps those that
    /// `--github-environment`, `--environment-id`, `--aws-run`, `--task`,
    /// `--deployment`, `--run` and `--attempt` select, and waits until each
    /// has recorded the `--until` check. It then prints one line for each
    /// deploy and check through `--until`, and for each later check that
    /// recorded REGRESSED: the checkpoint, its result, the checkpoint's gap
    /// codes and the deploy's page. A rollback deploy first gets a line
    /// naming the deploys it restores and rolls back, and a deploy whose
    /// newest check found an earlier deploy serving again first gets a
    /// `rolled back` line. A `rolled back by the deploy of` line names a later
    /// rollback by its page or landing time. When selected deploys share a
    /// label, a `[Proofline environment UUID]`, `[GitHub deployment ID]` or
    /// `[deploy PAGE]` suffix can distinguish them. Older servers supply the
    /// deploy-wide gaps for every check. A last line on stderr names the
    /// reason for the exit.
    /// Authentication is as for `ci review`, so a GitHub Actions job granted
    /// `id-token: write` needs no stored secret.
    ///
    /// Outside a `workflow_run` event, name the deploy with
    /// `--github-environment`, `--environment-id`, `--aws-run`, `--deployment`
    /// or `--run`. A read without one exits 1 if it finds deploys in more
    /// than one Proofline environment, unless a failure or regression already
    /// gives exit 3.
    /// On `workflow_run`, the run and attempt default to the completed run's
    /// when `--run`, `--deployment` and `--aws-run` are omitted.
    ///
    /// Exit codes:
    ///   0  each check through `--until` recorded HEALTHY with no gap
    ///      on every selected deploy: no regression observed
    ///   3  a selected deploy failed or recorded REGRESSED
    ///   2  not established: a check through `--until` is INCOMPLETE,
    ///      SUPERSEDED or names a gap, a selected deploy is UNVERIFIED,
    ///      INACTIVE or in an unknown state, a deploy's verification ended
    ///      before recording the `--until` check, the check is not recorded
    ///      by `--timeout`, `--timeout` passed before any read answered, no
    ///      selected deploy is recorded, or the followed run did not succeed
    ///      and recorded no selected deploy
    ///   1  a usage, authentication or authorization error, including a
    ///      reader waiting for its own GitHub Actions run, or a read Proofline
    ///      still refused with 429 after the retries
    ///   4  Proofline or, during credential renewal, GitHub's OIDC issuer
    ///      could not be reached or failed transiently on the first read
    ///      or on five reads in a row
    #[command(verbatim_doc_comment, after_long_help = api::PRIVATE_BETA_GUIDANCE)]
    Deploy(deploy::CiDeployArgs),
}

#[derive(Debug, Args)]
struct CiReviewArgs {
    /// Full commit SHA under test. Defaults to `COMMIT_SHA`, then the pull
    /// request's head on a GitHub Actions pull-request event, then `GITHUB_SHA`,
    /// then a GitLab CI job's merge request head or `CI_COMMIT_SHA`.
    #[arg(long, value_name = "SHA")]
    commit: Option<String>,
    /// Also write the review as SARIF 2.1.0 to this file.
    #[arg(long, value_name = "FILE")]
    sarif: Option<PathBuf>,
    /// Also print each finding that is not resolved as a GitHub Actions
    /// annotation on stderr, so it shows on the pull request's diff. Unlike
    /// uploading `--sarif` to code scanning, this works on every GitHub plan.
    #[arg(long)]
    annotations: bool,
    /// Print JSON instead of text.
    #[arg(long)]
    json: bool,
    /// Minutes to wait for the review to appear and finish.
    #[arg(long, default_value_t = 30, value_name = "MINUTES")]
    timeout: u64,
    /// Exit 3 when the completed review has an open finding at or above this
    /// severity. A finding that is dismissed or accepted as a risk does not
    /// count. Without this flag, findings never fail the job. An incomplete
    /// review exits 2 whatever it found.
    #[arg(long, value_enum, value_name = "SEVERITY")]
    fail_on: Option<Severity>,
    #[command(flatten)]
    repository: RepositoryArgs,
}

#[derive(Debug, Args)]
struct LoginArgs {
    /// Sign in separately for the shared MCP resource (Clerk browser sign-in).
    #[arg(long, conflicts_with_all = ["scopes", "no_browser"])]
    mcp: bool,
    /// Use this loopback port for the MCP browser callback (default: an available port).
    #[arg(long, requires = "mcp", value_parser = clap::value_parser!(u16).range(1..))]
    port: Option<u16>,
    /// Review API scope to ask for; repeat for several. Replaces the stored
    /// sign-in's scopes. The approval page can narrow them.
    #[arg(long = "scope", value_name = "SCOPE", default_values_t = DEFAULT_SCOPES.map(str::to_owned))]
    scopes: Vec<String>,
    /// Scope to ask for in addition to the stored sign-in's scopes, or to the
    /// default review scopes without one; repeat for several.
    #[arg(long = "add-scope", value_name = "SCOPE", conflicts_with_all = ["scopes", "mcp"])]
    add_scopes: Vec<String>,
    /// Whether `--scope` was given rather than defaulted, which
    /// [`Cli::try_parse_command_line`] records. A Clerk sign-in then exchanges
    /// its token for one limited to those scopes.
    #[arg(skip)]
    scoped: bool,
    /// Print the approval address instead of opening a browser.
    #[arg(long)]
    no_browser: bool,
    #[arg(
        long,
        value_name = "github/LOGIN|gitlab/GROUP_PATH",
        help = "Limit sign-in to this GitHub organization or GitLab group. With Clerk, this uses the default review scopes unless you specify scopes. For MCP, use --org ORGANIZATION_ID instead"
    )]
    organization: Option<String>,
}

#[derive(Debug, Args)]
struct RepositoryArgs {
    /// Connected repository name or clone URL. Defaults to the checkout's remote.
    #[arg(long, value_name = "NAME_OR_URL")]
    repo: Option<String>,
    /// Source provider. `github.com` is GitHub and hosts starting with
    /// `gitlab.` are GitLab. For another host the CLI uses the provider your
    /// organization registers the repository under.
    #[arg(long, env = "PROOFLINE_SOURCE_PROVIDER")]
    source_provider: Option<SourceProvider>,
    /// Git remote that names the repository.
    #[arg(long, default_value = "origin")]
    remote: String,
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
enum SourceProvider {
    Github,
    Gitlab,
    Git,
}

impl SourceProvider {
    /// The order a host that settles no provider is asked about: GitHub
    /// first, which earlier versions assumed for every such host.
    const ASK_ORDER: [Self; 3] = [Self::Github, Self::Gitlab, Self::Git];

    const fn as_str(self) -> &'static str {
        match self {
            Self::Github => "github",
            Self::Gitlab => "gitlab",
            Self::Git => "git",
        }
    }

    /// The provider of a remote on `host` when the checkout alone settles
    /// it: the one `--source-provider` chose, else GitHub for github.com and
    /// GitLab for a `gitlab.` hostname. Any other normalized hostname can be
    /// a self-managed GitLab, an Enterprise Server or a plain Git server, so
    /// only the organization's registration tells ([`remote_source`]).
    fn for_host(chosen: Option<Self>, host: &str) -> Option<Self> {
        match (chosen, host) {
            (Some(provider), _) => Some(provider),
            (None, "github.com") => Some(Self::Github),
            (None, host) if host.starts_with("gitlab.") => Some(Self::Gitlab),
            (None, _) => None,
        }
    }

    /// What this provider calls a proposed change. A plain Git server has
    /// no change requests, so its reviews are of a change.
    const fn change_request(self) -> &'static str {
        match self {
            Self::Github => "pull request",
            Self::Gitlab => "merge request",
            Self::Git => "change",
        }
    }

    /// Why `proofline findings` found no review whose head is `sha`, and how
    /// to get one.
    fn no_head_review(self, name: &str, sha: &str) -> String {
        match self {
            Self::Git => format!(
                "no review of {name} has head commit {sha}; request one with `proofline review --commit {sha}`"
            ),
            Self::Github | Self::Gitlab => format!(
                "no review of {name} has head commit {sha}; push it and open a {}, or name one with --pr",
                self.change_request()
            ),
        }
    }

    /// What `proofline ci review` says when no review of `commit` appeared
    /// within `minutes`.
    fn no_ci_review(self, name: &str, commit: &str, minutes: u64) -> String {
        match self {
            Self::Git => format!(
                "No review of {name} has head commit {commit} after {minutes} minutes. Proofline reviews a commit on its own only as the head of an open pull or merge request, which a plain Git server does not have."
            ),
            Self::Github | Self::Gitlab => {
                let change = self.change_request();
                format!(
                    "No {} review of {name} has head commit {commit} after {minutes} minutes. Proofline reviews a commit once it is the head of an open {change}.",
                    change.replace(' ', "-")
                )
            }
        }
    }
}

enum RepositorySelector {
    /// A bare name, whose messages take GitHub's nouns.
    Name(String),
    /// A remote and the provider its host or `--source-provider` settles.
    Remote(Option<SourceProvider>, git::RemoteRepository),
}

#[derive(Debug, Args)]
struct OutputArgs {
    #[arg(from_global)]
    color: Option<Color>,
    /// Print JSON instead of text.
    #[arg(long)]
    json: bool,
    /// Minutes to wait for a running review.
    #[arg(long, default_value_t = 20, value_name = "MINUTES")]
    timeout: u64,
}

#[derive(Debug, Args)]
struct StopArgs {
    /// The review ID returned by `review --no-wait`.
    review_id: Uuid,
    /// Print the server's stop acknowledgment as JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct LocalSelectionArgs {
    /// Review the original index against the base, excluding unstaged changes.
    #[arg(long, conflicts_with_all = ["pr", "include_untracked"])]
    staged: bool,
    /// Add untracked files that Git does not ignore to the working-tree review.
    #[arg(long, conflicts_with_all = ["pr", "staged"])]
    include_untracked: bool,
}

#[derive(Debug, Args)]
struct ReviewArgs {
    /// Print the JSON result schema without requesting or reading a review.
    #[arg(long)]
    schema: bool,
    /// Pull request number. Without it, the checkout's local changes are
    /// reviewed against the commit they build on.
    #[arg(long, value_name = "NUMBER")]
    pr: Option<u64>,
    #[command(flatten)]
    local_selection: LocalSelectionArgs,
    /// Review the change this pushed commit makes against its first parent.
    /// The checkout resolves the name once. Both commits must be on the remote.
    /// With --files, review complete selected files at that commit instead.
    #[arg(
        long,
        value_name = "REVISION",
        conflicts_with_all = ["pr", "range", "staged", "include_untracked", "allow_path"]
    )]
    commit: Option<String>,
    /// Review the complete contents of up to twenty tracked files at --commit.
    #[arg(long, value_name = "PATH", num_args = 1..=20, requires = "commit",
        conflicts_with_all = ["pr", "range", "staged", "include_untracked", "allow_path"])]
    files: Vec<String>,
    /// Review the change from BASE to HEAD, both pushed, BASE an ancestor of
    /// HEAD. If both names are symbolic, Git confirms the base again after
    /// resolving the head.
    #[arg(
        long,
        value_name = "BASE..HEAD",
        conflicts_with_all = ["pr", "staged", "include_untracked", "allow_path"]
    )]
    range: Option<String>,
    /// Review only this literal repository-relative file in the local patch.
    #[arg(long, value_name = "PATH", conflicts_with_all = ["pr", "commit", "range", "files"])]
    path: Option<String>,
    /// Re-verify these open findings of one pull request against the local
    /// changes, and print each one's outcome. The outcome is local: the pull
    /// request's findings are unchanged. Needs an API token.
    #[arg(
        long,
        value_name = "FINDING_ID",
        num_args = 1..,
        conflicts_with_all = ["pr", "commit", "range"]
    )]
    verify: Vec<Uuid>,
    /// Request a fresh full review of the pull request after settlement. An
    /// active review is reused with its recorded scope unchanged.
    #[arg(long, requires = "pr")]
    full: bool,
    /// Return once the review is requested instead of waiting for its result.
    #[arg(long)]
    no_wait: bool,
    /// Exit 3 when the completed review has an open finding at or above this
    /// severity, as `ci review --fail-on` does.
    #[arg(long, value_enum, value_name = "SEVERITY", conflicts_with = "no_wait")]
    fail_on: Option<Severity>,
    /// Include secret-shaped patch content from this exact repository-relative
    /// path. Repeat for more paths; each override applies only to local review.
    #[arg(long, value_name = "PATH", conflicts_with = "pr")]
    allow_path: Vec<String>,
    #[command(flatten)]
    repository: RepositoryArgs,
    #[command(flatten)]
    output: OutputArgs,
}

#[derive(Debug, Args)]
#[group(multiple = false)]
struct Selector {
    /// Latest review of this pull request.
    #[arg(long, value_name = "NUMBER")]
    pr: Option<u64>,
    /// Latest review whose head is exactly this pushed commit. Defaults to
    /// the checkout's HEAD.
    #[arg(long, value_name = "SHA")]
    head: Option<String>,
    /// This review.
    #[arg(long, value_name = "ID")]
    review: Option<Uuid>,
}

#[derive(Debug, Args)]
struct FindingsArgs {
    #[command(flatten)]
    selector: Selector,
    /// Wait for a running review to finish.
    #[arg(long)]
    wait: bool,
    /// Export this retained pull-request review as SARIF 2.1.0.
    #[arg(long, requires = "review", conflicts_with_all = ["json", "pr", "head"])]
    sarif: bool,
    /// Print the editor result (`proofline.editor-result.v1`): the review's
    /// gaps, findings and reviewed lines as the editor extensions show them.
    #[arg(long, conflicts_with_all = ["json", "sarif"])]
    editor: bool,
    #[command(flatten)]
    repository: RepositoryArgs,
    #[command(flatten)]
    output: OutputArgs,
}

#[derive(Debug, Clone, Copy)]
enum OutputFormat {
    Text,
    Json,
    Sarif,
    Editor,
}

impl OutputFormat {
    const fn from_json(json: bool) -> Self {
        if json { Self::Json } else { Self::Text }
    }
}

/// How a command that shows a review ended. Anything short of a complete
/// result is not success, so a script cannot read a gap as a clean review.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Done,
    NotComplete,
    /// Proofline did not answer: it was unreachable, failed on its side, or
    /// had no finished review before the deadline.
    Unavailable,
    /// A complete review has an open finding at or above `--fail-on`.
    ThresholdReached,
    /// A Git hook's exit policy refuses the commit or push, or `status`
    /// found no sign-in.
    Blocked,
    /// A deploy failed or one of its checks recorded a regression.
    Regressed,
    /// `init`: the sign-in was refused or the token was refused for setup.
    Refused,
}

impl Cli {
    pub fn stderr_style(&self) -> Style {
        self.color.stderr()
    }

    /// These writes contact only the organization API.
    pub fn check_for_updates(&self) {
        if !matches!(
            self.command,
            Command::Doctor(doctor::DoctorArgs { env: true, .. })
                | Command::Secret(_)
                | Command::Disconnect(_)
                | Command::Config(
                    config::Command::Apply { file: Some(_), .. } | config::Command::Set { .. }
                )
        ) {
            update::on_invocation();
        }
    }

    /// The command-line definition, with the top-level help listing commands
    /// under [`COMMAND_GROUPS`]. Clap lists all subcommands under one
    /// heading, so the grouped list replaces it in the help template.
    #[must_use]
    pub fn grouped_command() -> clap::Command {
        let mut command = <Self as clap::CommandFactory>::command();
        // Building adds clap's own `help` subcommand to the list.
        command.build();
        let styles = command.get_styles();
        let (header, literal) = (*styles.get_header(), *styles.get_literal());
        let about = |name: &str| {
            command
                .find_subcommand(name)
                .and_then(clap::Command::get_about)
                .map(ToString::to_string)
                .unwrap_or_default()
        };
        let width = COMMAND_GROUPS
            .iter()
            .flat_map(|(_, names)| names.iter())
            .map(|name| name.len())
            .max()
            .unwrap_or_default();
        let groups: String = COMMAND_GROUPS
            .iter()
            .map(|(heading, names)| {
                let rows: String = names
                    .iter()
                    .map(|name| {
                        let pad = width - name.len();
                        format!("  {literal}{name}{literal:#}{:pad$}  {}\n", "", about(name))
                    })
                    .collect();
                format!("{header}{heading}:{header:#}\n{rows}\n")
            })
            .collect();
        let template = format!(
            "{{about-with-newline}}\n{{usage-heading}} {{usage}}\n\n{groups}\
             {header}Options:{header:#}\n{{options}}{{after-help}}"
        );
        command.help_template(template)
    }

    /// Parses the process's command line as `try_parse` does, and records
    /// whether `login` was given `--scope` or took its default scopes.
    pub fn try_parse_command_line() -> Result<Self, clap::Error> {
        let mut command = Self::grouped_command();
        let matches = command.try_get_matches_from_mut(std::env::args_os())?;
        let mut cli = <Self as clap::FromArgMatches>::from_arg_matches(&matches)
            .map_err(|error| error.format(&mut command))?;
        if let Command::Login(args) = &mut cli.command {
            args.scoped = matches.subcommand_matches("login").is_some_and(|login| {
                login.value_source("scopes") == Some(clap::parser::ValueSource::CommandLine)
            });
        }
        Ok(cli)
    }
}

/// Runs one command. `token` is `PROOFLINE_TOKEN`, read by the caller.
pub async fn run(cli: Cli, token: Option<SecretString>) -> anyhow::Result<Verdict> {
    if let Command::Doctor(args) = &cli.command
        && args.env
    {
        let origin = Origin::parse(&cli.base_url).ok();
        return doctor::environment(
            args.json,
            cli.ca_cert.as_deref(),
            origin.as_ref(),
            doctor::Purpose::Claude {
                probe: !args.offline,
            },
            std::io::stdout().lock(),
        )
        .await;
    }
    if let Err(error) = tls::trust(cli.ca_cert.as_deref()) {
        if matches!(cli.command, Command::Init(_)) {
            // Trust is loaded before init can run its interactive sign-in preflight.
            let origin = Origin::parse(&cli.base_url).ok();
            let ca_cert = setup::explicit_ca_cert(
                cli.ca_cert.as_deref(),
                std::env::var_os("PROOFLINE_CA_CERT").as_deref(),
            );
            init::preflight_hint(
                &init::current_program(),
                origin.as_ref(),
                ca_cert.as_deref(),
            );
        }
        return Err(error.into());
    }
    if let Command::Review(args) = &cli.command
        && args.schema
    {
        let document = result::schema()?;
        let mut stdout = std::io::stdout().lock();
        writeln!(stdout, "{}", serde_json::to_string_pretty(&document)?)?;
        return Ok(Verdict::Done);
    }
    match &cli.command {
        Command::Completions { shell } => {
            completions(*shell, &mut std::io::stdout().lock())?;
            return Ok(Verdict::Done);
        }
        Command::Update => return update::install().await.map(|()| Verdict::Done),
        Command::UpdateCheck => {
            update::check().await;
            return Ok(Verdict::Done);
        }
        _ => {}
    }
    let origin = Origin::parse(&cli.base_url)?;
    // A printed setup repair names a bundle given only on this command line.
    let follow_ca = setup::explicit_ca_cert(
        cli.ca_cert.as_deref(),
        std::env::var_os("PROOFLINE_CA_CERT").as_deref(),
    );
    let color = cli.color;
    match cli.command {
        Command::Completions { shell } => {
            completions(shell, &mut std::io::stdout().lock())?;
            Ok(Verdict::Done)
        }
        Command::Update => update::install().await.map(|()| Verdict::Done),
        Command::UpdateCheck => {
            update::check().await;
            Ok(Verdict::Done)
        }
        Command::Setup {
            command: Some(command),
            ..
        } => {
            if let Some((name, arguments)) = command.request() {
                // A stored sign-in selects its own organization, so its
                // commands need no --org.
                let stored = token.is_none();
                let program = init::current_program();
                let (result, verdict, organization) = config::setup_read(
                    origin.clone(),
                    token,
                    cli.org,
                    &program,
                    follow_ca.as_deref(),
                    name,
                    arguments,
                )
                .await?;
                let prefix = setup::program_prefix(
                    &program,
                    Some(&origin),
                    (!stored).then_some(organization),
                    follow_ca.as_deref(),
                );
                command.print_result(&result, verdict, &prefix, organization, color.stdout())
            } else {
                write!(std::io::stdout().lock(), "{}", setup::GUIDE)?;
                Ok(Verdict::Done)
            }
        }
        Command::Setup {
            print,
            organization,
            command: None,
        } => {
            let url = setup::browser_url(&origin, organization.as_deref(), cli.org);
            writeln!(std::io::stdout().lock(), "{url}")?;
            clerk_pkce::try_open_browser(url.as_str(), print);
            Ok(Verdict::Done)
        }
        Command::Rules(command) => {
            config::read_rules(origin, token, cli.org, command, color.stdout()).await
        }
        Command::Learnings(command) => config::learnings(origin, token, cli.org, command).await,
        Command::Memory(command) => {
            memory::run(origin, token, cli.org, command, color.stdout()).await
        }
        Command::Connections(command) => {
            connections::run(origin, token, cli.org, command, color.stdout()).await
        }
        Command::Repos(command) => {
            repositories::run(origin, token, cli.org, command, color.stdout()).await
        }
        Command::Connect(command) => {
            connections::verify(origin, token, cli.org, follow_ca.as_deref(), command).await
        }
        Command::Env(command) => {
            environments::run(origin, token, cli.org, command, color.stdout()).await
        }
        Command::Disconnect(args) => {
            connections::disconnect(origin, token, cli.org, args, color.stdout()).await
        }
        Command::Notifications(command) => {
            notifications::notifications(origin, token, cli.org, command, color.stdout()).await
        }
        Command::Follows(command) => {
            notifications::follows(origin, token, cli.org, command, color.stdout()).await
        }
        Command::Config(command) => {
            config::run(
                origin,
                token,
                cli.org,
                follow_ca.as_deref(),
                command,
                color.stdout(),
            )
            .await
        }
        Command::Secret(secret::Command::Set(args)) => {
            let value = secret::value(&args)?;
            if token.is_some() && cli.org.is_none() {
                bail!(
                    "`secret set` with PROOFLINE_TOKEN needs the organization: pass --org ORGANIZATION_ID or set PROOFLINE_ORGANIZATION_ID"
                );
            }
            let scope = secret::scope()?;
            let api = connect(Http::new(origin)?, token, cli.org)
                .await
                .map_err(|error| {
                    sign_in_for(
                        error,
                        "`proofline secret set`",
                        &format!("proofline login --add-scope {scope}"),
                    )
                })?;
            secret::set(&api, &args, &value).await
        }
        Command::Fix(command @ fixes::FixCommand::List { pr, json, .. }) => {
            knowledge::read(
                origin,
                token,
                cli.org,
                follow_ca.as_deref(),
                command.request()?,
                (
                    |value, style| render::open_fixable_findings(value, pr, style),
                    json,
                    color.stdout(),
                ),
            )
            .await
        }
        Command::Fix(command) => {
            knowledge::run(
                origin,
                token,
                cli.org,
                follow_ca.as_deref(),
                command.request()?,
            )
            .await
        }
        Command::Wiki(command) => {
            let (view, json) = command.view();
            let request = command.request()?;
            knowledge::read(
                origin,
                token,
                cli.org,
                follow_ca.as_deref(),
                request,
                (view, json, color.stdout()),
            )
            .await
        }
        Command::Ask(args) => {
            knowledge::ask(
                origin,
                token,
                cli.org,
                follow_ca.as_deref(),
                args,
                color.stdout(),
            )
            .await
        }
        Command::Architecture {
            environment_id,
            json,
        } => {
            knowledge::read(
                origin,
                token,
                cli.org,
                follow_ca.as_deref(),
                (
                    "get_architecture_document",
                    serde_json::json!({"environment_id": environment_id}),
                ),
                (render::architecture, json, color.stdout()),
            )
            .await
        }
        Command::Walkthrough { review, json } => {
            knowledge::walkthrough::read(
                origin,
                token,
                cli.org,
                follow_ca.as_deref(),
                review,
                json,
                color.stdout(),
            )
            .await
        }
        Command::Plan(command) => {
            knowledge::run(
                origin,
                token,
                cli.org,
                follow_ca.as_deref(),
                command.request(),
            )
            .await
        }
        Command::Reviews {
            command: Some(tools::ReviewsCommand::Candidates { search, json }),
            ..
        } => {
            let api = connect(Http::new(origin)?, token, cli.org).await?;
            tools::read(
                &api.list_review_candidates(search.as_deref()).await?,
                json,
                |document| render::candidates(document, search.as_deref()),
            )
        }
        Command::Reviews { list: args, .. } => {
            let api = connect(Http::new(origin)?, token, cli.org).await?;
            let repository = match args.repo.as_deref() {
                Some(name) => Some(api.review_repository_by_name(name).await?),
                None => args.repository_id,
            };
            // One repository without a search or cursor is the bounded
            // lookup the setup chat's `find_reviews` makes; a search or a
            // cursor pages the listing.
            let found = match repository {
                Some(repository) if args.search.is_none() && args.cursor.is_none() => {
                    api.find_repository_reviews(repository, args.pr, args.head_sha.as_deref())
                        .await?
                }
                repository => {
                    api.list_page(repository, args.search.as_deref(), args.cursor.as_deref())
                        .await?
                }
            };
            tools::read(&found, args.json, render::reviews)
        }
        Command::Routing { review_id, json } => {
            let api = connect(Http::new(origin)?, token, cli.org).await?;
            let document = api
                .get(api.url_get_review_routing(&review_id.to_string()))
                .await?;
            if tools::prints_json(json, std::io::IsTerminal::is_terminal(&std::io::stdout())) {
                return tools::json(&document);
            }
            let mut out = std::io::stdout().lock();
            for line in render::routing(&document, color.stdout())? {
                writeln!(out, "{line}")?;
            }
            Ok(Verdict::Done)
        }
        Command::RulesApplied { review_id, json } => {
            let api = connect(Http::new(origin)?, token, cli.org).await?;
            tools::read(
                &api.get(api.url_get_review_rules_applied(&review_id.to_string()))
                    .await?,
                json,
                render::rules_applied,
            )
        }
        Command::Run(args) => {
            let api = connect(Http::new(origin)?, token, cli.org).await?;
            let document = retained_run(&api, &args).await?;
            if tools::prints_json(
                args.json,
                std::io::IsTerminal::is_terminal(&std::io::stdout()),
            ) {
                return tools::json(&document);
            }
            let lines = render::run(&document, |id| api.review_url(id), color.stdout())?;
            let mut out = std::io::stdout().lock();
            for line in lines {
                writeln!(out, "{line}")?;
            }
            Ok(Verdict::Done)
        }
        Command::Session(command) => {
            let api = connect(Http::new(origin)?, token, cli.org).await?;
            tools::session(&api, command).await
        }
        Command::Agent(args) => agent::run(args, origin).await.map(|()| Verdict::Done),
        Command::Init(args) => init::run(Http::new(origin)?, token, cli.org, &args).await,
        Command::Login(mut args) => {
            let http = Http::new(origin)?;
            if !args.add_scopes.is_empty() {
                // Merge before `login` refuses an environment token, so the
                // stored sign-in it replaces is the one read here.
                let stored = credentials::load(http.origin(), None, None).await.ok();
                args.scopes = merged_scopes(
                    stored.as_ref().and_then(|stored| stored.scope.as_deref()),
                    &args.add_scopes,
                );
                args.scoped = true;
            }
            login(&http, &args, cli.org, token.is_some())
                .await
                .map(|_| Verdict::Done)
        }
        Command::Logout => logout(&origin, token.is_some())
            .await
            .map(|()| Verdict::Done),
        Command::Status { json } => {
            status(
                Http::new(origin)?,
                token,
                cli.org,
                follow_ca.as_deref(),
                json,
            )
            .await
        }
        Command::Review(args) => {
            let api = connect(Http::new(origin)?, token, cli.org).await?;
            review(&api, &args).await
        }
        Command::Stop(args) => {
            let api = connect(Http::new(origin)?, token, cli.org).await?;
            let (raw, stopped) = api.stop_review(args.review_id).await?;
            let mut stdout = std::io::stdout().lock();
            if args.json {
                writeln!(stdout, "{}", serde_json::to_string(&raw)?)?;
            } else {
                writeln!(stdout, "Stopped review {}.", stopped.review_id)?;
            }
            Ok(Verdict::Done)
        }
        Command::Rerun(args) => {
            let api = connect(Http::new(origin)?, token, cli.org).await?;
            tools::rerun(&api, &args).await
        }
        Command::Recheck(args) => {
            let scope = args.scope()?;
            let api = connect(Http::new(origin)?, token, cli.org)
                .await
                .map_err(|error| {
                    sign_in_for(
                        error,
                        "`proofline recheck`",
                        &format!("proofline login --add-scope {scope}"),
                    )
                })?;
            tools::recheck(&api, &args, color.stdout()).await
        }
        Command::Scan(args) => {
            let request = scan::request(&args)?;
            let api = connect(Http::new(origin)?, token, cli.org).await?;
            scan::run(&api, &args, &request).await
        }
        Command::History(args) => {
            let api = connect(Http::new(origin)?, token, cli.org).await?;
            let runs =
                pull_request_runs(&api, &args.repository, args.pr, args.cursor.as_deref()).await?;
            tools::read(&runs.raw, args.json, |document| {
                render::history(document, runs.provider.change_request())
            })
        }
        Command::Doctor(args) => {
            doctor::run(
                Http::new(origin)?,
                token,
                cli.org,
                &args,
                follow_ca.as_deref(),
                color.stdout(),
            )
            .await
        }
        Command::Guidance { repository, json } => {
            let api = connect(Http::new(origin)?, token, cli.org).await?;
            let (_, repository) = connected_repository(&api, &repository).await?;
            let document = api.guidance(repository).await?;
            if tools::prints_json(json, std::io::IsTerminal::is_terminal(&std::io::stdout())) {
                return tools::json(&document);
            }
            let mut out = std::io::stdout().lock();
            for line in render::guidance(&document, color.stdout())? {
                writeln!(out, "{line}")?;
            }
            Ok(Verdict::Done)
        }
        Command::FixPrompt { finding_id } => {
            let api = connect(Http::new(origin)?, token, cli.org).await?;
            tools::json(&api.fix_prompt(finding_id).await?)
        }
        Command::Export(args) => {
            let api = connect(Http::new(origin)?, token, cli.org).await?;
            tools::export(&api, &args).await
        }
        Command::Findings(args) => {
            if let Some(head) = &args.selector.head {
                git::commit_sha(head)?;
            }
            let api = connect(Http::new(origin)?, token, cli.org).await?;
            findings(&api, &args).await
        }
        Command::Mcp => Err(mcp_retired(&origin, &init::current_program())),
        Command::Ci(CiCommand::Review(args)) => {
            let commit = ci_commit(args.commit.as_deref())?;
            let http = Http::new(origin)?;
            let event = std::env::var(github_actions::EVENT_NAME).unwrap_or_default();
            let issuer = github_actions::Issuer::from_environment();
            let gitlab = match &token {
                None => gitlab_ci::Issuer::from_environment(http.origin())?,
                Some(_) => None,
            };
            let result = match gitlab {
                Some(issuer) => {
                    let asks = gitlab_ci::merge_request_pipeline();
                    gitlab_job(http, issuer, asks, cli.org, &args, &commit, color).await
                }
                None => ci_job(http, token, issuer, &event, cli.org, &args, &commit, color).await,
            };
            ci_ending(result)
        }
        Command::Ci(CiCommand::Deploy(mut args)) => {
            let cloud_build = std::env::var("COMMIT_SHA").is_ok_and(|sha| !sha.trim().is_empty());
            if args.needs_producing_run(cloud_build)
                && let Some(produced) = github_actions::producing_run()?
            {
                args.follow(&produced, cloud_build);
            }
            let reader_run = github_actions::current_run_id();
            args.check_reader_run(reader_run)?;
            let commit = ci_commit(args.commit.as_deref())?;
            args.timeout_minutes()?;
            let http = Http::new(origin)?;
            let credential = deploy::JobCredential::choose(
                token,
                http.origin(),
                github_actions::Issuer::from_environment(),
                gitlab_ci::variable,
            )?;
            let result = async {
                let api = match credential {
                    deploy::JobCredential::GitLab(issuer) => {
                        gitlab_ci::api(http, &issuer, cli.org).await?
                    }
                    deploy::JobCredential::GitHubActions(issuer) => {
                        github_actions::api(http, &issuer, cli.org, None).await?
                    }
                    deploy::JobCredential::Stored(token) => connect(http, token, cli.org).await?,
                };
                deploy::wait(&api, &args, &commit, reader_run).await
            }
            .await;
            ci_ending(result)
        }
        Command::Hooks(args) => hooks::manage(args).await.map(|()| Verdict::Done),
        Command::Coverage(coverage::Command::Upload(args)) => {
            let request = coverage::request(&args).await?;
            let api = connect(Http::new(origin)?, token, cli.org).await?;
            coverage::upload(&api, &args, &request).await?;
            Ok(Verdict::Done)
        }
        Command::PostgresCatalog(postgres_catalog::Command::Capture(args)) => {
            postgres_catalog::capture_command(&args).await?;
            Ok(Verdict::Done)
        }
        Command::PostgresCatalog(postgres_catalog::Command::Upload(args)) => {
            postgres_catalog::upload_command(Http::new(origin)?, &args).await?;
            Ok(Verdict::Done)
        }
        Command::Hook(args) => hooks::run(args, origin, token, cli.org).await,
    }
}

async fn connect(
    http: Http,
    token: Option<SecretString>,
    org: Option<Uuid>,
) -> anyhow::Result<Api> {
    let credential = credentials::load_api(http.origin(), token, org)
        .await?
        .credential;
    Ok(Api::new(http, credential.token, credential.organization_id))
}

/// Writes the completion script for `shell`. It needs no origin, token or
/// network, so it works before `proofline login`.
fn completions(shell: clap_complete::Shell, out: &mut dyn std::io::Write) -> anyhow::Result<()> {
    const NAME: &str = "proofline";
    let full = <Cli as clap::CommandFactory>::command();
    // The static generators offer hidden subcommands too, so leave them out.
    let mut command = full.get_arguments().cloned().fold(
        clap::Command::new(NAME).version(env!("CARGO_PKG_VERSION")),
        clap::Command::arg,
    );
    command = full
        .get_subcommands()
        .filter(|subcommand| !subcommand.is_hide_set())
        .cloned()
        .fold(command, clap::Command::subcommand);
    clap_complete::generate(shell, &mut command, NAME, out);
    out.flush()?;
    Ok(())
}

fn say(line: &str) {
    // Progress goes to standard error so standard output stays the result.
    progress::say(line);
}

/// What `proofline login` prints while it waits for approval. The address
/// stands alone on its line, so a terminal or a coding agent relaying it takes
/// no surrounding words or full stop as part of the link.
#[must_use]
pub fn sign_in_lines(
    code: &str,
    address: &str,
    opened: bool,
    organization: Option<&str>,
) -> Vec<String> {
    vec![
        format!("Your sign-in code is {code}."),
        if opened {
            "Approve it in the browser window that opened. If none did, open this address and enter the code:".to_owned()
        } else {
            "Open this address in a browser and enter the code:".to_owned()
        },
        address.to_owned(),
        organization.map_or_else(
            || "Choose the organization, scopes and repositories there. Waiting for approval...".to_owned(),
            |organization| {
                format!("Approve it for {organization} there, and choose the scopes and repositories. Waiting for approval...")
            },
        ),
    ]
}

/// What `proofline login` says when this host cannot keep a sign-in, such as
/// a coding agent's shell over SSH or in a container. A personal token can
/// carry review scopes, so it names where to make one. It cannot carry
/// `setup:write` or `org:configure`, which only a browser-approved CLI sign-in
/// holds, so a request for either sends the person to guided setup in the
/// browser and to a host with working credential storage instead. Each
/// address stands alone on its line.
#[must_use]
pub fn storage_refusal(origin: &Origin, scopes: &[String], detail: &str) -> String {
    let delegated: Vec<&str> = scopes
        .iter()
        .map(String::as_str)
        .filter(|scope| matches!(*scope, "setup:write" | "org:configure"))
        .collect();
    if delegated.is_empty() {
        return format!(
            "no sign-in can be kept here: the operating system keychain is unavailable ({detail}). Create a personal token with the scopes {} at\n{}\nand set it as PROOFLINE_TOKEN in the environment this CLI runs in.",
            scopes.join(", "),
            origin.join(["account", "tokens"]),
        );
    }
    let (named, verb) = match delegated.as_slice() {
        [scope] => ((*scope).to_owned(), "requires"),
        scopes => (scopes.join(" and "), "require"),
    };
    format!(
        "no sign-in can be kept here: the operating system keychain is unavailable ({detail}). \
         {named} {verb} a CLI sign-in approved in the browser and kept in usable credential storage, \
         and a personal token cannot carry {}. Continue setup in the browser at\n{}\n\
         To set up from the CLI, run this proofline login again on a host whose operating system keychain works, such as a signed-in desktop session.",
        if delegated.len() == 1 { "it" } else { "them" },
        origin.join(["setup"]),
    )
}

/// `login` refused before asking for a code: this host cannot keep a sign-in.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct StorageRefused(String);

async fn login(
    http: &Http,
    args: &LoginArgs,
    org: Option<Uuid>,
    environment: bool,
) -> anyhow::Result<Credential> {
    let clerk = clerk_sign_in::Config::from_environment()?;
    if environment {
        bail!("PROOFLINE_TOKEN is set, and it takes precedence over a sign-in; unset it first");
    }
    // Refuse before the person approves anything if the token cannot be kept.
    if let Err(error) = credentials::probe(http.origin()).await {
        let detail = match error {
            credentials::CredentialError::Keychain(detail) => detail,
            other => other.to_string(),
        };
        return Err(StorageRefused(storage_refusal(http.origin(), &args.scopes, &detail)).into());
    }
    if let Some(settings) = clerk.for_sign_in(http).await? {
        return clerk_login(http, &settings, args, org).await;
    }
    if args.mcp {
        bail!(
            "{} does not sign in through Clerk by default, and login --mcp needs it; set PROOFLINE_CLERK_DISCOVERY=1, or both PROOFLINE_CLERK_ISSUER and PROOFLINE_CLERK_CLIENT_ID",
            http.origin()
        );
    }
    let challenge = device::start(http, &args.scopes, args.organization.as_deref()).await?;
    let code = challenge.user_code.expose_secret();
    let address = challenge
        .verification_uri_complete
        .as_ref()
        .map_or(challenge.verification_uri.as_str(), |complete| {
            complete.expose_secret()
        });
    let opened = clerk_pkce::try_open_browser(address, args.no_browser);
    for line in sign_in_lines(
        code,
        &challenge.verification_uri,
        opened,
        args.organization.as_deref(),
    ) {
        say(&line);
    }
    let credential = progress::Wait::start("Waiting for approval")
        .during(device::finish(http, &challenge, org))
        .await?;
    let kept = credentials::store(http.origin(), &credential).await?;
    say(&signed_in_line(
        http.origin(),
        &credential,
        std::io::stderr().is_terminal(),
    ));
    if kept == Source::File {
        say(
            "The operating system keychain is unavailable, so the token is kept in an owner-only credential file under your configuration directory.",
        );
    }
    Ok(credential)
}

/// The confirmation after a sign-in that stored a Proofline token. A terminal
/// gets the console, the organization and a summary of what the token can do.
/// Redirected standard error keeps the exact scopes that scripts and agents
/// read.
fn signed_in_line(origin: &Origin, credential: &Credential, terminal: bool) -> String {
    let organization = credential.organization_id;
    if !terminal {
        let scopes = credential
            .scope
            .as_deref()
            .map(|scope| format!(" with {}", text::one_line(scope)))
            .unwrap_or_default();
        return format!("Signed in to {origin} for organization {organization}{scopes}.");
    }
    let access = credential
        .scope
        .as_deref()
        .map(|scope| {
            let admission = if requests_scans(scope) {
                format!(" Starting a whole-repository review {SCAN_ADMISSION}.")
            } else {
                String::new()
            };
            format!(" It can use {}.{admission}", access_summary(scope))
        })
        .unwrap_or_default();
    format!("Signed in to {origin} for organization {organization}.{access}")
}

/// The confirmation after an unscoped Clerk sign-in. A terminal gets the
/// organization's name when the organization listing gave one; redirected
/// standard error keeps the organization ID.
fn clerk_signed_in_line(
    origin: &Origin,
    organization_id: Uuid,
    organization_name: Option<&str>,
    mcp: bool,
    terminal: bool,
) -> String {
    let resource = if mcp {
        " on the shared MCP resource"
    } else {
        ""
    };
    match organization_name.filter(|_| terminal) {
        Some(name) => format!(
            "Signed in to {origin} through Clerk for {}, with your full access{resource}.",
            text::one_line(name)
        ),
        None if terminal => format!(
            "Signed in to {origin} through Clerk for organization {organization_id}, with your full access{resource}."
        ),
        None => format!(
            "Signed in to {origin} through Clerk for organization {organization_id} with your full access{resource}."
        ),
    }
}

/// `scans:request` permits asking for a whole-repository review; the server
/// starts one only for an organization admitted to the Scheduled scans private
/// beta, which no token scope shows.
fn requests_scans(scope: &str) -> bool {
    scope
        .split_whitespace()
        .any(|scope| scope == "scans:request")
}

const SCAN_ADMISSION: &str = "also requires Scheduled scans private beta admission";

/// What a space-separated scope list lets a token do, in a person's words.
/// `status --json` keeps the exact scopes.
fn access_summary(scope: &str) -> String {
    const NAMES: [(&str, &str); 8] = [
        ("reviews:read", "reviews"),
        ("findings:read", "findings"),
        ("reviews:request", "review requests"),
        ("scans:request", "whole-repository review requests"),
        ("guidance:read", "guidance"),
        ("setup:write", "setup"),
        ("org:read", "organization settings"),
        ("org:configure", "organization changes"),
    ];
    let granted: Vec<&str> = scope.split_whitespace().collect();
    let mut names: Vec<String> = NAMES
        .iter()
        .filter(|(scope, _)| granted.contains(scope))
        .map(|(_, name)| (*name).to_owned())
        .collect();
    names.extend(
        granted
            .iter()
            .filter(|scope| !NAMES.iter().any(|(known, _)| known == *scope))
            .map(|scope| text::one_line(scope)),
    );
    match names.as_slice() {
        [] => "nothing".to_owned(),
        [only] => only.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// How long a token has left, as a person reads it.
fn time_left(seconds: u64) -> String {
    const MINUTE: u64 = 60;
    const HOUR: u64 = 60 * MINUTE;
    const DAY: u64 = 24 * HOUR;
    let (count, unit) = match seconds {
        0 => return "expired".to_owned(),
        1..MINUTE => return "< 1 minute".to_owned(),
        MINUTE..HOUR => (seconds / MINUTE, "minute"),
        HOUR..DAY => (seconds / HOUR, "hour"),
        _ => (seconds / DAY, "day"),
    };
    format!("in {count} {unit}{}", if count == 1 { "" } else { "s" })
}

/// The one organization an unscoped Clerk sign-in can act in. With several,
/// a person at a terminal picks one by number; otherwise, or with none,
/// nothing is stored and the person is told what to pass.
async fn only_organization(
    http: &Http,
    token: &SecretString,
) -> anyhow::Result<clerk_sign_in::Organization> {
    use std::io::IsTerminal as _;

    let mut listed = clerk_sign_in::organizations(http, token).await?;
    if listed.len() == 1 {
        return Ok(listed.remove(0));
    }
    match listed.as_slice() {
        [] => bail!(
            "your account belongs to no organization on {} that admits CLI sign-in through Clerk; nothing was stored",
            http.origin()
        ),
        several if std::io::stdin().is_terminal() && std::io::stderr().is_terminal() => {
            // The sign-in has finished, so nothing else waits on this thread.
            let chosen =
                choose_organization(several, std::io::stdin().lock(), std::io::stderr().lock())?
                    .ok_or_else(|| several_organizations(several))?;
            Ok(listed.swap_remove(chosen))
        }
        several => Err(several_organizations(several)),
    }
}

/// The refusal for an account in several organizations, listing their IDs.
fn several_organizations(several: &[clerk_sign_in::Organization]) -> anyhow::Error {
    anyhow::anyhow!(
        "your account can act in several organizations; nothing was stored. Pass --org with one of these IDs:\n{}",
        several
            .iter()
            .map(|organization| format!(
                "  {}  {}",
                organization.id,
                text::one_line(&organization.name)
            ))
            .collect::<Vec<_>>()
            .join("\n")
    )
}

/// Asks on `output` which of `several` organizations to sign in to, and reads
/// its number from `input` until one is valid. Returns its index in
/// `several`, or `None` when input ends.
fn choose_organization(
    several: &[clerk_sign_in::Organization],
    mut input: impl std::io::BufRead,
    mut output: impl std::io::Write,
) -> anyhow::Result<Option<usize>> {
    writeln!(output, "Your account can act in several organizations:")?;
    for (number, organization) in several.iter().enumerate() {
        writeln!(
            output,
            "  {}) {}  {}",
            number + 1,
            text::one_line(&organization.name),
            organization.id
        )?;
    }
    loop {
        write!(output, "Organization number (1-{}): ", several.len())?;
        output.flush()?;
        let mut answer = String::new();
        if input.read_line(&mut answer)? == 0 {
            writeln!(output)?;
            return Ok(None);
        }
        match answer.trim().parse::<usize>() {
            Ok(number) if (1..=several.len()).contains(&number) => {
                return Ok(Some(number - 1));
            }
            _ => writeln!(output, "Enter a number from 1 to {}.", several.len())?,
        }
    }
}

/// Only the API token exchange can restrict a Clerk sign-in to a named
/// organization. It resolves the selector among the authorized connections.
async fn clerk_login(
    http: &Http,
    clerk: &clerk_sign_in::Settings,
    args: &LoginArgs,
    org: Option<Uuid>,
) -> anyhow::Result<Credential> {
    if args.mcp && args.organization.is_some() {
        bail!(
            "Clerk cannot restrict an MCP sign-in by name. Replace --organization with --org ORGANIZATION_ID for MCP, or omit --mcp for a scoped API sign-in"
        );
    }
    let scoped = args.scoped || args.organization.is_some();
    // A Clerk token names no organization, and the stored credential records
    // the one its commands act in. Without --org, an API sign-in asks which
    // organizations it can act in once it holds the token.
    if args.mcp && org.is_none() {
        bail!(
            "a Clerk sign-in without --scope does not say which organization it acts in; pass --org with the organization ID"
        );
    }
    let (signed, resource) = if args.mcp {
        (
            clerk_sign_in::sign_in_mcp(http.origin(), clerk, args.port, say).await?,
            Resource::Mcp,
        )
    } else {
        (
            clerk_sign_in::sign_in(
                http.origin(),
                clerk,
                !args.no_browser,
                if scoped {
                    clerk_sign_in::approved_scopes(&args.scopes)
                } else {
                    &[]
                },
                say,
            )
            .await?,
            Resource::Api,
        )
    };
    let (credential, kept) = if !scoped {
        // Only the organization list names the organization; --org skips it.
        let (organization_id, organization_name) = if let Some(org) = org {
            (org, None)
        } else {
            let only = only_organization(http, &signed.access_token).await?;
            (only.id, Some(only.name))
        };
        // Only an unscoped sign-in keeps Clerk's refresh token, filed with the
        // issuer and client that renew it.
        let renewal = signed
            .refresh_token
            .map(|refresh_token| clerk.renewal(refresh_token));
        let credential = Credential {
            token: signed.access_token,
            organization_id,
            scope: None,
            expires_at: signed.expires_at,
            source: Source::Keychain,
        };
        let kept = credentials::store_clerk(
            http.origin(),
            resource,
            &credential,
            renewal.as_ref(),
            organization_name.as_deref(),
        )
        .await?;
        say(&clerk_signed_in_line(
            http.origin(),
            organization_id,
            organization_name.as_deref(),
            args.mcp,
            std::io::stderr().is_terminal(),
        ));
        (credential, kept)
    } else {
        let organization = args
            .organization
            .clone()
            .or_else(|| org.map(|org| org.to_string()));
        let credential = clerk_sign_in::exchange(
            http,
            &signed.access_token,
            organization.as_deref(),
            &args.scopes,
            org,
        )
        .await?;
        drop(signed);
        let kept = credentials::store(http.origin(), &credential).await?;
        say(&signed_in_line(
            http.origin(),
            &credential,
            std::io::stderr().is_terminal(),
        ));
        (credential, kept)
    };
    if kept == Source::File {
        say(
            "The operating system keychain is unavailable, so the token is kept in an owner-only credential file under your configuration directory.",
        );
    }
    Ok(credential)
}

async fn logout(origin: &Origin, environment: bool) -> anyhow::Result<()> {
    let removed = credentials::remove(origin).await?;
    for line in logout_notes(
        origin,
        removed,
        environment,
        std::io::stderr().is_terminal(),
    ) {
        say(&line);
    }
    Ok(())
}

/// What `logout` tells the person. Logout only deletes local records, so each
/// note names the console control that ends the removed sign-in's access: a
/// Proofline-issued token is revoked under Personal tokens, while a Clerk token
/// works only through the connection the person made for each organization,
/// which Connected apps disconnects. A terminal gets one confirmation line;
/// redirected standard error keeps one line for each removed sign-in.
fn logout_notes(
    origin: &Origin,
    removed: credentials::Removed,
    environment: bool,
    terminal: bool,
) -> Vec<String> {
    let mut notes = Vec::new();
    if !terminal {
        if removed.proofline {
            notes.push(format!(
                "Removed the {origin} token from this computer. It stays valid until it expires unless you revoke it under Personal tokens in the console."
            ));
        }
        if removed.clerk {
            notes.push(format!(
                "Removed the {origin} Clerk sign-in from this computer. Its access token stays valid until it expires unless you disconnect the CLI under Connected apps on each organization's API tokens settings page."
            ));
        }
        if !removed.proofline && !removed.clerk {
            notes.push(format!("No {origin} token is stored on this computer."));
        }
    } else if removed.proofline && removed.clerk {
        notes.push(format!(
            "Signed out of {origin}. Both tokens stay valid until they expire; to end them sooner, revoke the Proofline token under Personal tokens and disconnect the CLI under Connected apps on each organization's API tokens page."
        ));
    } else if removed.proofline {
        notes.push(format!(
            "Signed out of {origin}. The token stays valid until it expires; to end it sooner, revoke it under Personal tokens in the console."
        ));
    } else if removed.clerk {
        notes.push(format!(
            "Signed out of {origin}. The Clerk token stays valid until it expires; to end it sooner, disconnect the CLI under Connected apps on each organization's API tokens page."
        ));
    } else {
        notes.push(format!(
            "No sign-in for {origin} is stored on this computer."
        ));
    }
    if environment {
        notes.push(
            "PROOFLINE_TOKEN is still set in this shell, so commands still use it.".to_owned(),
        );
    }
    notes
}

/// What `status` reports, printed as aligned text or, with `--json`, as is.
#[derive(serde::Serialize)]
struct StatusReport {
    signed_in: bool,
    console: String,
    organization: StatusOrganization,
    credential: StatusCredential,
    /// The scopes a stored sign-in recorded; `null` when the token's scopes
    /// are not recorded here (`PROOFLINE_TOKEN`, or a Clerk sign-in with the
    /// account's full access).
    scopes: Option<Vec<String>>,
    /// Unix seconds, when the sign-in recorded an expiry.
    expires_at: Option<u64>,
    expired: bool,
    server: StatusServer,
    /// Present only when the sign-in may hold the browser-delegated setup grants.
    setup: Option<StatusSetup>,
    /// The command that renews this sign-in for its scopes, when it needs one.
    #[serde(skip)]
    login: String,
    /// The sentence that renews an ended setup delegation.
    #[serde(skip)]
    renew_delegation: String,
    /// The gap list on a terminal; on a pipe, the delegation and gap lines.
    #[serde(skip)]
    setup_lines: Vec<String>,
}

/// Where `status` prints its report. Scripts that read a pipe keep the
/// `key: value` lines that predate the terminal readout.
#[derive(Clone, Copy, PartialEq, Eq)]
enum StatusView {
    Terminal,
    Pipe,
    Json,
}

#[derive(serde::Serialize)]
struct StatusOrganization {
    id: Uuid,
    name: Option<String>,
}

#[derive(serde::Serialize)]
struct StatusCredential {
    /// `environment`, `keychain` or `file`.
    source: &'static str,
    /// `proofline` for a device, scoped or personal token; `clerk` for a
    /// Clerk sign-in.
    kind: &'static str,
}

#[derive(serde::Serialize)]
struct StatusServer {
    /// JSON probe value: `reviews`, or `scans` for a sign-in narrowed to
    /// whole-repository review requests, whose probe reads only the
    /// repository-name lookup.
    probe: &'static str,
    /// Whether the console answered at all.
    reachable: bool,
    accepted: bool,
    http_status: Option<u16>,
    error: Option<String>,
}

impl StatusServer {
    fn probe_label(&self) -> &'static str {
        if self.probe == "scans" {
            "the repository-name lookup"
        } else {
            self.probe
        }
    }
}

#[derive(serde::Serialize, Default)]
struct StatusSetup {
    delegation: Option<StatusDelegation>,
    delegation_error: Option<String>,
    /// The hosted setup status's gaps and blockers, read only while
    /// `setup:write` is delegated and active.
    gaps: Option<serde_json::Value>,
    blockers: Option<serde_json::Value>,
    gaps_error: Option<String>,
}

#[derive(serde::Serialize)]
struct StatusDelegation {
    /// `active` or `ended`.
    state: &'static str,
    scopes: Vec<String>,
}

async fn status(
    http: Http,
    token: Option<SecretString>,
    org: Option<Uuid>,
    ca_cert: Option<&std::path::Path>,
    json: bool,
) -> anyhow::Result<Verdict> {
    use std::io::IsTerminal as _;

    let view = if json {
        StatusView::Json
    } else if std::io::stdout().is_terminal() {
        StatusView::Terminal
    } else {
        StatusView::Pipe
    };
    let loaded = match credentials::load_api(http.origin(), token, org).await {
        Ok(loaded) => loaded,
        // A pipe keeps the earlier contract: empty stdout and the error.
        Err(error)
            if view != StatusView::Pipe
                && matches!(
                    error.downcast_ref::<credentials::CredentialError>(),
                    Some(credentials::CredentialError::Missing(_))
                ) =>
        {
            let mut stdout = std::io::stdout().lock();
            if json {
                serde_json::to_writer_pretty(
                    &mut stdout,
                    &serde_json::json!({ "signed_in": false, "console": http.origin().to_string() }),
                )?;
                writeln!(stdout)?;
            } else {
                let program = init::current_program();
                let lines = signed_out_lines(&program, http.origin(), org, ca_cert);
                writeln!(stdout, "{}", lines.join("\n"))?;
            }
            return Ok(Verdict::Blocked);
        }
        Err(error) => return Err(error),
    };
    let program = init::current_program();
    let (report, result) = status_report(&http, loaded, view, &program, ca_cert).await;
    let mut stdout = std::io::stdout().lock();
    match view {
        StatusView::Json => {
            serde_json::to_writer_pretty(&mut stdout, &report)?;
            writeln!(stdout)?;
        }
        StatusView::Terminal => writeln!(stdout, "{}", status_lines(&report).join("\n"))?,
        StatusView::Pipe => writeln!(stdout, "{}", piped_status_lines(&report).join("\n"))?,
    }
    result?;
    Ok(Verdict::Done)
}

/// What `status` prints without a sign-in. Both commands start with
/// `program` and keep the service, the requested `organization` and an
/// explicit `ca_cert`, so a copied one signs in where `status` looked.
fn signed_out_lines(
    program: &str,
    origin: &Origin,
    organization: Option<Uuid>,
    ca_cert: Option<&std::path::Path>,
) -> [String; 2] {
    let prefix = setup::program_prefix(program, Some(origin), organization, ca_cert);
    [
        format!("Not signed in to {origin}."),
        format!(
            "Run `{prefix}init` to sign in and set up an organization, or `{prefix}login` to sign in to one that is set up. A personal token in PROOFLINE_TOKEN also works."
        ),
    ]
}

/// How `status` tells a person to renew a sign-in with `login`. A stored
/// sign-in cannot replace `PROOFLINE_TOKEN`, so with one set the repair
/// replaces or unsets it first, without naming its value.
fn sign_in_repair(login: &str, environment: bool) -> String {
    if environment {
        format!(
            "PROOFLINE_TOKEN takes precedence over a stored sign-in; replace it with a working token, or unset it and run `{login}`"
        )
    } else {
        format!("run `{login}`")
    }
}

/// How `status` tells a person to renew the ended setup delegation with
/// `init`, which signs in through the browser only without `PROOFLINE_TOKEN`.
fn delegation_repair(init: &str, environment: bool) -> String {
    if environment {
        format!("Unset PROOFLINE_TOKEN, then run `{init}` and approve it in the browser")
    } else {
        format!("Run `{init}` and approve it in the browser")
    }
}

/// Probes the server with the loaded sign-in and, when it may hold the
/// delegated setup grants, reads them and the setup gaps.
async fn status_report(
    http: &Http,
    loaded: credentials::ApiCredential,
    view: StatusView,
    program: &str,
    ca_cert: Option<&std::path::Path>,
) -> (StatusReport, Result<(), ApiError>) {
    let credentials::ApiCredential {
        credential,
        from_clerk,
        organization_name,
    } = loaded;
    let organization_id = credential.organization_id;
    let scopes: Option<Vec<String>> = credential
        .scope
        .as_deref()
        .map(|scope| scope.split_whitespace().map(str::to_owned).collect());
    let holds = |wanted: &str| {
        scopes
            .as_ref()
            .is_some_and(|scopes| scopes.iter().any(|scope| scope == wanted))
    };
    // A stored sign-in names its scopes; an environment token may hold any.
    let has_setup_grant = holds("setup:write") || holds("org:configure");
    let delegates = scopes.is_none() || has_setup_grant;
    // Each repair reaches this service and organization with the running
    // CLI. `init` requests the setup scopes again; a Clerk sign-in, which
    // records no scopes, renews through `login`.
    let prefix =
        setup::program_prefix(program, Some(http.origin()), Some(organization_id), ca_cert);
    let login = format!("{prefix}{}", if has_setup_grant { "init" } else { "login" });
    let environment = credential.source == Source::Environment;
    let renew_delegation = delegation_repair(&format!("{prefix}init"), environment);
    let expired = credential
        .expires_at
        .is_some_and(|expires_at| expires_at <= device::now());
    // A sign-in narrowed to scans cannot read reviews, so the probe reads the
    // route that scope opens instead (#33149).
    let scans_only = !holds("reviews:read") && holds("scans:request");
    let api = Api::new(http.clone(), credential.token.clone(), organization_id);
    let (result, probe) = if scans_only {
        (api.scan_repository_names().await.map(drop), "scans")
    } else {
        (api.review_filters().await.map(drop), "reviews")
    };
    let server = StatusServer {
        probe,
        reachable: result
            .as_ref()
            .map_or_else(|error| error.status().is_some(), |()| true),
        accepted: result.is_ok(),
        http_status: result.as_ref().err().and_then(ApiError::status),
        error: result.as_ref().err().map(ToString::to_string),
    };
    let mut setup_lines = Vec::new();
    let setup = if result.is_ok() && !from_clerk && delegates {
        Some(
            setup_diagnostics(
                &api,
                http,
                &credential,
                view,
                ca_cert,
                &renew_delegation,
                &mut setup_lines,
            )
            .await,
        )
    } else {
        None
    };
    let report = StatusReport {
        signed_in: true,
        console: http.origin().to_string(),
        organization: StatusOrganization {
            id: organization_id,
            name: organization_name,
        },
        credential: StatusCredential {
            source: match credential.source {
                Source::Environment => "environment",
                Source::Keychain => "keychain",
                Source::File => "file",
            },
            kind: if from_clerk { "clerk" } else { "proofline" },
        },
        scopes,
        expires_at: credential.expires_at,
        expired,
        server,
        setup,
        login,
        renew_delegation,
        setup_lines,
    };
    (report, result)
}

/// The human `status` readout: aligned account and server lines, then any
/// setup gaps under their own heading.
fn status_lines(report: &StatusReport) -> Vec<String> {
    let organization = report.organization.name.as_deref().map_or_else(
        || report.organization.id.to_string(),
        |name| format!("{} ({})", text::one_line(name), report.organization.id),
    );
    let token = match report.credential.source {
        "environment" => "PROOFLINE_TOKEN",
        "keychain" => "OS keychain",
        _ => "credential file",
    };
    let token = if report.credential.kind == "clerk" {
        format!("{token} (Clerk sign-in)")
    } else {
        token.to_owned()
    };
    let access = match (
        &report.scopes,
        report.credential.source,
        report.credential.kind,
    ) {
        (Some(scopes), ..) => {
            let scopes = scopes.join(" ");
            if requests_scans(&scopes) {
                format!(
                    "{}; starting a whole-repository review {SCAN_ADMISSION}",
                    access_summary(&scopes)
                )
            } else {
                access_summary(&scopes)
            }
        }
        (None, "environment", _) => "whatever PROOFLINE_TOKEN grants".to_owned(),
        (None, ..) => "your full account access".to_owned(),
    };
    let mut fields = vec![
        ("Console", report.console.clone()),
        ("Organization", organization),
        ("Token", token),
        ("Access", access),
    ];
    if let Some(expires_at) = report.expires_at {
        fields.push((
            "Expires",
            if report.expired {
                format!(
                    "expired; {}",
                    sign_in_repair(&report.login, report.credential.source == "environment")
                )
            } else {
                time_left(expires_at.saturating_sub(device::now()))
            },
        ));
    }
    let server = &report.server;
    fields.push((
        "Server",
        match (&server.error, server.http_status) {
            (None, _) => format!("accepted the token for {}", server.probe_label()),
            (Some(_), Some(401)) => format!(
                "the token is expired, revoked or malformed; {}",
                sign_in_repair(&report.login, report.credential.source == "environment")
            ),
            (Some(error), _) => error.clone(),
        },
    ));
    if let Some(setup) = &report.setup {
        if let Some(error) = &setup.delegation_error {
            fields.push((
                "Setup",
                format!("the delegation could not be read: {error}"),
            ));
        } else if let Some(delegation) = &setup.delegation {
            let granted = access_summary(&delegation.scopes.join(" "));
            fields.push((
                "Setup",
                if delegation.state == "active" {
                    format!("delegated for {granted}")
                } else {
                    format!(
                        "delegation ended for {granted} because the approving browser sign-in ended; review access still works. {}",
                        report.renew_delegation
                    )
                },
            ));
        }
        if let Some(error) = &setup.gaps_error {
            fields.push(("Setup gaps", format!("unavailable ({error})")));
        }
    }
    let width = fields.iter().map(|(key, _)| key.len()).max().unwrap_or(0) + 3;
    let mut lines: Vec<String> = fields
        .into_iter()
        .map(|(key, value)| format!("{:width$}{value}", format!("{key}:")))
        .collect();
    if !report.setup_lines.is_empty() {
        lines.push(String::new());
        lines.push("Setup status:".to_owned());
        lines.extend(report.setup_lines.iter().map(|line| {
            if line.is_empty() {
                String::new()
            } else {
                format!("  {line}")
            }
        }));
    }
    lines
}

/// The `status` lines a pipe receives: the lowercase `key: value` lines,
/// exact scopes and hour count that scripts read before the terminal
/// readout, followed by the delegation and gap lines.
fn piped_status_lines(report: &StatusReport) -> Vec<String> {
    let mut lines = vec![
        format!("console: {}", report.console),
        format!("organization: {}", report.organization.id),
        format!(
            "token: {}",
            match report.credential.source {
                "environment" => "PROOFLINE_TOKEN",
                "keychain" => "OS keychain",
                _ => "credential file",
            }
        ),
    ];
    if let Some(scopes) = &report.scopes {
        lines.push(format!("scopes: {}", text::one_line(&scopes.join(" "))));
    }
    if let Some(expires_at) = report.expires_at {
        lines.push(if report.expired {
            format!(
                "expires: expired; {}",
                sign_in_repair(&report.login, report.credential.source == "environment")
            )
        } else {
            format!(
                "expires: in {} hours",
                expires_at.saturating_sub(device::now()).div_ceil(3600)
            )
        });
    }
    let server = &report.server;
    lines.push(match (&server.error, server.http_status) {
        (None, _) => format!("server: accepted the token for {}", server.probe_label()),
        (Some(_), Some(401)) => format!(
            "server: the token is expired, revoked or malformed; {}",
            sign_in_repair(&report.login, report.credential.source == "environment")
        ),
        (Some(error), _) => format!("server: {error}"),
    });
    lines.extend(report.setup_lines.iter().cloned());
    lines
}

/// Reports the browser-delegated grants, and reads setup only while its
/// grant is active. `lines` receives the gap list a person reads or, for a
/// pipe, the delegation and gap lines.
async fn setup_diagnostics(
    api: &Api,
    http: &Http,
    credential: &Credential,
    view: StatusView,
    ca_cert: Option<&std::path::Path>,
    renew_delegation: &str,
    lines: &mut Vec<String>,
) -> StatusSetup {
    let pipe = view == StatusView::Pipe;
    let delegation = match api.agent_delegation().await {
        Ok(delegation) => delegation,
        Err(error) => {
            if pipe {
                lines.push(format!("setup delegation: could not be read: {error}"));
            }
            return StatusSetup {
                delegation_error: Some(error.to_string()),
                ..StatusSetup::default()
            };
        }
    };
    if delegation.scopes.is_empty() {
        return StatusSetup::default();
    }
    let active = delegation.state == Some(DelegationState::Active);
    if pipe {
        let scopes = text::one_line(&delegation.scopes.join(", "));
        lines.push(if active {
            format!("setup delegation: active for {scopes}")
        } else {
            format!(
                "setup delegation: ended for {scopes} because the approving browser sign-in ended; review access still works. {renew_delegation}"
            )
        });
    }
    let mut setup = StatusSetup::default();
    if active && delegation.scopes.iter().any(|scope| scope == "setup:write") {
        let read = setup::read_status(http, credential)
            .await
            .and_then(|result| {
                // A pipe keeps one line per gap, each naming the organization.
                let (target, layout) = if pipe {
                    (Some(credential.organization_id), setup::Layout::Lines)
                } else {
                    (
                        (credential.source == Source::Environment)
                            .then_some(credential.organization_id),
                        setup::Layout::Blocks,
                    )
                };
                let program = init::current_program();
                let gaps = setup::status_command_lines(
                    setup::status_data(&result),
                    &setup::program_prefix(&program, Some(http.origin()), target, ca_cert),
                    credential.organization_id,
                    layout,
                )?
                .context("the server returned no setup gap list")?;
                Ok((result, gaps))
            });
        match read {
            Ok((result, gaps)) => {
                setup.gaps = result.pointer("/structuredContent/data/gaps").cloned();
                setup.blockers = result.pointer("/structuredContent/data/blockers").cloned();
                lines.extend(gaps);
            }
            Err(error) => {
                if pipe {
                    lines.push(format!("setup gaps: unavailable ({error})"));
                }
                setup.gaps_error = Some(format!("{error:#}"));
            }
        }
    }
    setup.delegation = Some(StatusDelegation {
        state: if active { "active" } else { "ended" },
        scopes: delegation.scopes,
    });
    setup
}

async fn repository_selector(args: &RepositoryArgs) -> anyhow::Result<RepositorySelector> {
    let remote = match &args.repo {
        Some(value) if value.contains(':') => {
            git::RemoteRepository::parse(value).ok_or(git::GitError::UnknownRemote)?
        }
        Some(name) if args.source_provider.is_none() && name.split('/').count() <= 2 => {
            return Ok(RepositorySelector::Name(name.clone()));
        }
        Some(name) => {
            let mut remote = git::remote_repository(&args.remote).await?;
            remote.full_name.clone_from(name);
            remote
        }
        None => git::remote_repository(&args.remote).await?,
    };
    let provider = SourceProvider::for_host(args.source_provider, &remote.host);
    Ok(RepositorySelector::Remote(provider, remote))
}

/// Resolves `remote` under the provider the selector settled. Without one,
/// asks the server under each provider in turn, since the organization
/// registers the remote's host under exactly one.
async fn remote_source(
    api: &Api,
    settled: Option<SourceProvider>,
    remote: &git::RemoteRepository,
    read: RepositoryRead,
) -> anyhow::Result<(String, Uuid, SourceProvider)> {
    if let Some(provider) = settled {
        let (name, id) = api.resolve_source(provider.as_str(), remote, read).await?;
        return Ok((name, id, provider));
    }
    for provider in SourceProvider::ASK_ORDER {
        match api.resolve_source(provider.as_str(), remote, read).await {
            Ok((name, id)) => return Ok((name, id, provider)),
            Err(error) if error.status() == Some(404) => {}
            Err(error) => return Err(error.into()),
        }
    }
    Err(unregistered(api, remote))
}

/// Why a remote whose host settles no provider could not be used: no
/// provider the server was asked about has it.
fn unregistered(api: &Api, remote: &git::RemoteRepository) -> anyhow::Error {
    anyhow::anyhow!(
        "organization {} registers no repository {} on {} that this token can read, under GitHub, GitLab or plain Git; check the remote and the token's repositories, or name the provider with --source-provider or PROOFLINE_SOURCE_PROVIDER",
        api.organization_id(),
        remote.full_name,
        remote.host
    )
}

/// The one candidate whose name is `name`, ignoring case, with the name as
/// the server spells it. A name shared by two IDs is refused rather than
/// guessed.
fn unique(
    api: &Api,
    name: &str,
    candidates: impl Iterator<Item = (Uuid, String)>,
    absent: impl FnOnce() -> anyhow::Error,
) -> anyhow::Result<(Uuid, String)> {
    let mut found = candidates.filter(|(_, candidate)| candidate.eq_ignore_ascii_case(name));
    match (found.next(), found.next()) {
        (Some(choice), None) => Ok(choice),
        (None, _) => Err(absent()),
        (Some(_), Some(_)) => bail!(
            "{} lists more than one repository named {name}, so the CLI cannot tell which one to use",
            api.origin()
        ),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RepositoryRead {
    Connected,
    Scan,
    History,
}

/// A connected repository, for requesting a review: it need not have one yet.
async fn connected_repository(api: &Api, args: &RepositoryArgs) -> anyhow::Result<(String, Uuid)> {
    resolve_repository(api, args, RepositoryRead::Connected).await
}

async fn resolve_repository(
    api: &Api,
    args: &RepositoryArgs,
    read: RepositoryRead,
) -> anyhow::Result<(String, Uuid)> {
    let (name, id, _) = locate_repository(api, args, read).await?;
    Ok((name, id))
}

/// [`resolve_repository`], with the provider whose nouns its messages use.
async fn locate_repository(
    api: &Api,
    args: &RepositoryArgs,
    read: RepositoryRead,
) -> anyhow::Result<(String, Uuid, SourceProvider)> {
    let name = match repository_selector(args).await? {
        RepositorySelector::Remote(provider, remote) => {
            return remote_source(api, provider, &remote, read).await;
        }
        RepositorySelector::Name(name) => name,
    };
    let (name, id) = match read {
        RepositoryRead::Connected => connected(api, name, api.repository_names().await?)?,
        RepositoryRead::Scan => connected(api, name, api.scan_repository_names().await?)?,
        RepositoryRead::History => reviewed(api, &name, api.review_filters().await?)?,
    };
    Ok((name, id, SourceProvider::Github))
}

fn connected(api: &Api, name: String, names: RepositoryNames) -> anyhow::Result<(String, Uuid)> {
    let candidates = names
        .repositories
        .into_iter()
        .map(|repository| (repository.id, repository.full_name));
    let (id, _) = unique(api, &name, candidates, || {
        anyhow::anyhow!(
            "{name} is not a repository in organization {} that this token can read; check the repository name and the token's repositories",
            api.organization_id()
        )
    })?;
    Ok((name, id))
}

/// The repository named `name` among the review collection's filter choices.
fn reviewed(api: &Api, name: &str, filters: ReviewFilters) -> anyhow::Result<(String, Uuid)> {
    let candidates = filters
        .repositories
        .into_iter()
        .map(|choice| (choice.id, choice.name));
    let (id, full_name) = unique(api, name, candidates, || {
        anyhow::anyhow!(
            "{name} has no reviews in organization {} that this token can read; check the repository name and the token's repositories",
            api.organization_id()
        )
    })?;
    Ok((full_name, id))
}

/// Pull request `number`'s runs as the server sent them, and the repository
/// they belong to as its full name and ID.
struct PullRequestRuns {
    full_name: String,
    repository_id: Uuid,
    provider: SourceProvider,
    raw: serde_json::Value,
    scoped: bool,
}

/// Reads pull request `number`'s runs through its own route rather than the
/// organization's review list (#34229). The route matches the name without
/// its owner, so the response's filters must name the repository under its
/// full name before anything it returned is used. A `cursor` reads the
/// later page it names, never the first.
async fn pull_request_runs(
    api: &Api,
    args: &RepositoryArgs,
    number: u64,
    cursor: Option<&str>,
) -> anyhow::Result<PullRequestRuns> {
    let (full_name, repository_id, provider) = match repository_selector(args).await? {
        RepositorySelector::Remote(provider, remote) => {
            remote_source(api, provider, &remote, RepositoryRead::History).await?
        }
        RepositorySelector::Name(name) => {
            let provider = SourceProvider::Github;
            let (raw, filters) = api
                .pull_request_reviews(route_name(&name), number, cursor)
                .await?;
            let ambiguous = filters
                .repositories
                .iter()
                .filter(|repo| route_name(&repo.name).eq_ignore_ascii_case(route_name(&name)))
                .count()
                > 1;
            let (full_name, repository_id) = reviewed(api, &name, filters)?;
            if !ambiguous {
                return Ok(PullRequestRuns {
                    full_name,
                    repository_id,
                    provider,
                    raw,
                    scoped: false,
                });
            }
            (full_name, repository_id, provider)
        }
    };
    let raw = api
        .scoped_history(route_name(&full_name), number, repository_id, cursor)
        .await?;
    let filters = ReviewFilters::deserialize(&raw["filters"])?;
    if !filters
        .repositories
        .iter()
        .any(|choice| choice.id == repository_id)
    {
        bail!(
            "{full_name} has no reviews in organization {} that this token can read",
            api.organization_id()
        );
    }
    Ok(PullRequestRuns {
        full_name,
        repository_id,
        provider,
        raw,
        scoped: true,
    })
}

async fn retained_run(api: &Api, args: &tools::RunArgs) -> anyhow::Result<serde_json::Value> {
    let runs = pull_request_runs(api, &args.repository, args.pr, None).await?;
    let name = route_name(&runs.full_name);
    if !runs.scoped {
        return Ok(api
            .get(api.url_get_pull_request_review(name, &args.pr.to_string(), &args.run.to_string()))
            .await?);
    }
    let mut raw = runs.raw;
    loop {
        let page: model::ReviewPage = serde_json::from_value(raw)?;
        if let Some(run) = page.items.iter().find(|item| {
            item.repository_id == Some(runs.repository_id)
                && item.pull_request_number.and_then(|n| u64::try_from(n).ok()) == Some(args.pr)
                && item.run_number.and_then(|n| u64::try_from(n).ok()) == Some(args.run)
        }) {
            return Ok(api.get(api.url_get_review(&run.id.to_string())).await?);
        }
        let Some(cursor) = page.next_cursor else {
            bail!(
                "{} #{} has no review run {}",
                runs.full_name,
                args.pr,
                args.run
            );
        };
        raw = api
            .scoped_history(name, args.pr, runs.repository_id, Some(&cursor))
            .await?;
    }
}

/// The newest review of pull request `number`, counting only runs of the
/// repository whose full name matched.
async fn pull_request_review(
    api: &Api,
    args: &RepositoryArgs,
    number: u64,
) -> anyhow::Result<Uuid> {
    let runs = pull_request_runs(api, args, number, None).await?;
    let page = serde_json::from_value::<model::ReviewPage>(runs.raw)
        .with_context(|| format!("{} returned an unreadable review list", api.origin()))?;
    page.items
        .iter()
        .find(|item| {
            item.kind == "PULL_REQUEST"
                && item.repository_id == Some(runs.repository_id)
                && item.pull_request_number == i64::try_from(number).ok()
        })
        .map(|item| item.id)
        .with_context(|| format!("{} #{number} has no review", runs.full_name))
}

/// The `{repository}` segment of the pull-request review routes: the name
/// without its owner. The route cannot check the owner, so callers check the
/// full name against the organization's reviewed repositories before they
/// use what it returns.
fn route_name(full_name: &str) -> &str {
    full_name
        .rsplit_once('/')
        .map_or(full_name, |(_, name)| name)
}

/// The newest review in `repository` that `matches`, searching with `search`.
async fn latest(
    api: &Api,
    repository: Uuid,
    search: &str,
    matches: impl Fn(&ReviewSummary) -> bool,
) -> anyhow::Result<Option<Uuid>> {
    let mut cursor: Option<String> = None;
    for _ in 0..SEARCH_PAGES {
        let page = api
            .reviews(Some(repository), Some(search), cursor.as_deref())
            .await?;
        if let Some(found) = page.items.iter().find(|item| matches(item)) {
            return Ok(Some(found.id));
        }
        match page.next_cursor {
            Some(next) if cursor.as_ref() != Some(&next) => cursor = Some(next),
            _ => return Ok(None),
        }
    }
    Ok(None)
}

async fn review(api: &Api, args: &ReviewArgs) -> anyhow::Result<Verdict> {
    let Some(number) = args.pr else {
        if !args.files.is_empty() {
            return review_files(api, args).await;
        }
        if args.commit.is_some() || args.range.is_some() {
            return review_pushed(api, args).await;
        }
        return review_local(api, args).await;
    };
    let (name, repository_id, provider) =
        locate_repository(api, &args.repository, RepositoryRead::Connected).await?;
    let request = if args.full {
        api.request_full_review(repository_id, number).await
    } else {
        api.request_review(repository_id, number).await
    };
    let requested = match request {
        Ok(requested) => requested,
        Err(error) if error.status() == Some(403) && !error.is_private_beta_required() => {
            return Err(anyhow::Error::new(error).context(
                "this sign-in cannot request reviews; run `proofline login` and keep the reviews:request permission",
            ));
        }
        Err(error) => return Err(error.into()),
    };
    let paused = format!(
        "; automatic reviews are stopped on this {}",
        provider.change_request()
    );
    say(&format!(
        "{} review run {} of {name} #{}{}.",
        match (requested.existing, args.full) {
            (true, _) => "Found the existing",
            (false, true) => "Requested a full",
            (false, false) => "Requested",
        },
        requested.run_number,
        number,
        if requested.automatic_reviews_paused {
            paused.as_str()
        } else {
            ""
        }
    ));
    if let Some(warning) = &requested.model_warning {
        say(&format!(
            "{} {}",
            args.output
                .color
                .unwrap_or_default()
                .stderr()
                .paint(Sgr::Yellow, "This review checks fixed rules only:"),
            text::terminal_safe(&warning.cause)
        ));
    }
    finish(
        api,
        requested.review_id,
        requested.model_warning.as_ref(),
        args,
    )
    .await
}

/// Reviews the checkout's local changes against the commit they build on.
/// Nothing is pushed: GitHub needs only the base commit.
async fn review_local(api: &Api, args: &ReviewArgs) -> anyhow::Result<Verdict> {
    let selection = if args.local_selection.staged {
        git::LocalSelection::Staged
    } else if args.local_selection.include_untracked {
        git::LocalSelection::IncludeUntracked
    } else {
        git::LocalSelection::Tracked
    };
    let changes = git::local_changes(
        std::path::Path::new("."),
        &args.repository.remote,
        selection,
        args.path.as_deref(),
    )
    .await?;
    let files = changes.files();
    if files == 0 && !args.verify.is_empty() {
        bail!(
            "nothing to re-verify against: the selected local changes match {}; --verify re-verifies findings against uncommitted changes",
            changes.base_commit_sha
        );
    }
    if files == 0 {
        say(&format!(
            "Nothing to review: the selected local changes match {}.",
            changes.base_commit_sha
        ));
        return Ok(Verdict::Done);
    }
    preflight::check(&changes, &args.allow_path)?;
    let (name, repository_id) = connected_repository(api, &args.repository).await?;
    let request = PatchReviewRequest {
        base_commit_sha: changes.base_commit_sha,
        patch: changes.patch,
        trigger_source: None,
        verify_finding_ids: args.verify.clone(),
    };
    let requested = api.request_patch_review(repository_id, &request).await?;
    say(&format!(
        "{} review of {files} changed {} in {name} on {}.",
        if requested.existing {
            "Found the existing"
        } else {
            "Requested a"
        },
        if files == 1 { "file" } else { "files" },
        request.base_commit_sha
    ));
    for verifying in &requested.verify {
        say(&format!(
            "Re-verifying finding {} against the local changes (request {} of 3).",
            verifying.finding_id, verifying.iteration
        ));
    }
    finish(api, requested.review_id, None, args).await
}

async fn review_files(api: &Api, args: &ReviewArgs) -> anyhow::Result<Verdict> {
    let revision = args
        .commit
        .as_deref()
        .context("--files requires --commit")?;
    let (commit_sha, paths) =
        git::named_files(std::path::Path::new("."), revision, &args.files).await?;
    let (name, repository_id) = connected_repository(api, &args.repository).await?;
    let request = FileReviewRequest { commit_sha, paths };
    let requested = api.request_file_review(repository_id, &request).await?;
    say(&format!(
        "{} whole-file review of {} selected files in {name} at {}.",
        if requested.existing {
            "Found the existing"
        } else {
            "Requested a"
        },
        request.paths.len(),
        request.commit_sha
    ));
    finish(api, requested.review_id, None, args).await
}

/// Reviews pushed commits: one commit against its parent, or a range. The
/// names are pinned to exact commits here; nothing leaves the
/// machine but the two SHAs; the connected repository holds the code.
async fn review_pushed(api: &Api, args: &ReviewArgs) -> anyhow::Result<Verdict> {
    let checkout = std::path::Path::new(".");
    let change = match (&args.commit, &args.range) {
        (Some(revision), _) => git::pushed_commit(checkout, revision).await?,
        (None, Some(range)) => git::pushed_range(checkout, range).await?,
        (None, None) => bail!("name the pushed commits with --commit or --range"),
    };
    let (name, repository_id) = connected_repository(api, &args.repository).await?;
    let request = CommitReviewRequest {
        base_commit_sha: change.base_commit_sha,
        head_commit_sha: change.head_commit_sha,
    };
    let requested = api.request_commit_review(repository_id, &request).await?;
    say(&format!(
        "{} review of {name} {}..{}.",
        if requested.existing {
            "Found the existing"
        } else {
            "Requested a"
        },
        request.base_commit_sha,
        request.head_commit_sha
    ));
    finish(api, requested.review_id, None, args).await
}

/// Prints the requested review's link, or waits for it and prints its result.
/// A rules-only warning joins the JSON acknowledgment; the caller already
/// stated it to a person.
async fn finish(
    api: &Api,
    review_id: Uuid,
    model_warning: Option<&ModelWarning>,
    args: &ReviewArgs,
) -> anyhow::Result<Verdict> {
    if args.no_wait {
        let mut stdout = std::io::stdout().lock();
        let url = api.review_url(review_id);
        if args.output.json {
            let mut acknowledgment = serde_json::json!({
                "review_id": review_id,
                "review_url": url.as_str(),
            });
            if let Some(warning) = model_warning {
                acknowledgment["model_warning"] = serde_json::to_value(warning)?;
            }
            writeln!(stdout, "{}", serde_json::to_string_pretty(&acknowledgment)?)?;
        } else {
            writeln!(stdout, "{url}")?;
        }
        return Ok(Verdict::Done);
    }
    show(
        api,
        review_id,
        true,
        FailedReads::after_an_answer(),
        &args.output,
        OutputFormat::from_json(args.output.json),
        args.fail_on,
    )
    .await
}

async fn findings(api: &Api, args: &FindingsArgs) -> anyhow::Result<Verdict> {
    let review_id = match (&args.selector.review, args.selector.pr) {
        (Some(id), _) => *id,
        (None, Some(number)) => pull_request_review(api, &args.repository, number).await?,
        (None, None) => {
            let sha = match &args.selector.head {
                Some(raw) => git::commit_sha(raw)?,
                None => git::head().await?,
            };
            let (name, repository_id, provider) =
                locate_repository(api, &args.repository, RepositoryRead::History).await?;
            // An audit is a revision scan of this commit too, but its
            // findings are in its report, so it never answers for the head.
            latest(api, repository_id, &sha, |item| {
                item.audit_mode.is_none() && item.head_commit_sha.as_deref() == Some(sha.as_str())
            })
            .await?
            .with_context(|| provider.no_head_review(&name, &sha))?
        }
    };
    let format = if args.sarif {
        OutputFormat::Sarif
    } else if args.editor {
        OutputFormat::Editor
    } else {
        OutputFormat::from_json(args.output.json)
    };
    show(
        api,
        review_id,
        args.wait,
        FailedReads::default(),
        &args.output,
        format,
        None,
    )
    .await
}

#[derive(Debug, thiserror::Error)]
#[error("--timeout {minutes} minutes is too large to wait; choose a shorter timeout")]
struct PollTimeoutTooLarge {
    minutes: u64,
}

fn poll_deadline(minutes: u64) -> Result<tokio::time::Instant, PollTimeoutTooLarge> {
    let seconds = minutes
        .checked_mul(60)
        .ok_or(PollTimeoutTooLarge { minutes })?;
    tokio::time::Instant::now()
        .checked_add(Duration::from_secs(seconds))
        .ok_or(PollTimeoutTooLarge { minutes })
}

/// How many reads in a row may fail in transport, time out or get a 5xx
/// answer before a wait ends. A wait makes from dozens to hundreds of reads,
/// and one blip on any of them would otherwise end it (#39591). Five failures
/// on the poll schedule span about five minutes once it reads once a minute.
const FAILED_READS: u32 = 5;

/// The reads of one wait that failed since Proofline last answered. A failed
/// read says nothing about what the wait is for, so it is read again, unless
/// Proofline refused it, sent an answer this CLI cannot read or never
/// answered at all: a first read that fails may name the wrong server, which
/// waiting would only report later.
#[derive(Default)]
struct FailedReads {
    answered: bool,
    in_a_row: u32,
}

impl FailedReads {
    /// For a wait that starts after Proofline answered another request, such
    /// as the one that asked for the review.
    const fn after_an_answer() -> Self {
        Self {
            answered: true,
            in_a_row: 0,
        }
    }

    const fn answered(&mut self) {
        *self = Self::after_an_answer();
    }

    /// Counts a failed read. `Ok` returns the error to report before reading
    /// again, and `Err` the one that ends the wait.
    fn failed(&mut self, error: anyhow::Error) -> anyhow::Result<anyhow::Error> {
        self.in_a_row += 1;
        if self.answered && self.in_a_row < FAILED_READS && unavailable(&error) {
            return Ok(error);
        }
        Err(self.ending(error))
    }

    /// The error of the last failed read, as the reason the wait ends.
    fn ending(&self, error: anyhow::Error) -> anyhow::Error {
        if self.in_a_row > 1 {
            error.context(format!("{} reads in a row failed", self.in_a_row))
        } else {
            error
        }
    }
}

/// The seconds Proofline asked in `Retry-After` to wait after a failed read,
/// or 0. A wait's own pause may be longer, never shorter.
fn asked_pause(error: &anyhow::Error) -> u64 {
    error
        .downcast_ref::<ApiError>()
        .and_then(ApiError::retry_after)
        .map_or(0, u64::from)
}

/// A review read: the server's answer, its parsed detail and its outcome.
type ReviewRead = (serde_json::Value, ReviewDetail, Option<Outcome>);

/// Reads the review, polling until it finishes or `deadline` passes. Without
/// a deadline, or with one already passed (`--timeout 0`), it reads once.
/// Otherwise no read starts at or after the deadline, and a read still
/// pending then is dropped, whatever the HTTP client's own timeout, so the
/// last answer before the deadline decides. `None` means no read answered
/// before the deadline. Every read confirms the server's answer is of the
/// review requested, not a cache or routing mix-up that would otherwise let
/// a result for a different review decide this one's outcome. A poll reads
/// again through the failures `failed` allows. When a Proofline that has
/// answered is unavailable for longer, the error names the review's page.
async fn read_review(
    api: &Api,
    review_id: Uuid,
    deadline: Option<tokio::time::Instant>,
    mut failed: FailedReads,
    sarif: bool,
) -> anyhow::Result<Option<ReviewRead>> {
    let deadline = match deadline {
        Some(deadline) if tokio::time::Instant::now() < deadline => deadline,
        _ => return read_review_once(api, review_id, sarif).await.map(Some),
    };
    let read = poll_until(
        deadline,
        &mut failed,
        || read_review_once(api, review_id, sarif),
        |read: &ReviewRead| read.2.is_some(),
        |read: &ReviewRead| format!("Review is {}", text::one_line(&read.1.status)),
    )
    .await;
    read.map_err(|error| {
        if failed.answered && unavailable(&error) {
            error.context(format!(
                "the review continues at {}, but its result could not be read",
                api.review_url(review_id)
            ))
        } else {
            error
        }
    })
}

/// Reads until `done` holds or `deadline` passes, waiting 5 seconds after the
/// first read and twice as long after each later one, up to a minute. No read
/// starts at or after the deadline. A read still pending then is dropped and
/// the last answer before it stands; `None` means no read answered. After an
/// unfinished read, the status line shows the `phase` it names. A read that
/// fails is reported and read again on the same schedule while `failed`
/// allows it, and leaves the last answer standing.
async fn poll_until<T, F>(
    deadline: tokio::time::Instant,
    failed: &mut FailedReads,
    mut read: impl FnMut() -> F,
    done: impl Fn(&T) -> bool,
    phase: impl Fn(&T) -> String,
) -> anyhow::Result<Option<T>>
where
    F: Future<Output = anyhow::Result<T>>,
{
    let mut delay = FIRST_POLL_SECONDS;
    // A request the deadline cuts off leaves the last read standing.
    let mut last = None;
    // Shown only once a read is unfinished, so a finished review prints none.
    let mut wait: Option<progress::Wait> = None;
    loop {
        let reading = tokio::time::timeout_at(deadline, read());
        let reading = match &wait {
            Some(wait) => wait.during(reading).await,
            None => reading.await,
        };
        let Ok(answer) = reading else {
            return Ok(last);
        };
        let now = tokio::time::Instant::now();
        match answer {
            Ok(answer) => {
                failed.answered();
                if done(&answer) || now >= deadline {
                    return Ok(Some(answer));
                }
                progress::show(&mut wait, phase(&answer));
                last = Some(answer);
            }
            Err(error) => {
                let error = failed.failed(error)?;
                delay = delay.max(asked_pause(&error));
                say(&if now + Duration::from_secs(delay) < deadline {
                    format!(
                        "Reading the review failed: {error:#}; checking again in {delay} seconds."
                    )
                } else {
                    format!(
                        "Reading the review failed: {error:#}; the time limit comes before the next check."
                    )
                });
            }
        }
        let next = now + Duration::from_secs(delay);
        let pause = tokio::time::sleep_until(deadline.min(next));
        match &wait {
            Some(wait) => wait.during(pause).await,
            None => pause.await,
        }
        if tokio::time::Instant::now() >= deadline {
            return Ok(last);
        }
        delay = (delay * 2).min(LONGEST_POLL_SECONDS);
    }
}

async fn read_review_once(api: &Api, review_id: Uuid, sarif: bool) -> anyhow::Result<ReviewRead> {
    let (raw, detail) = api.review(review_id).await?;
    outcome::same_review(&detail, review_id)?;
    if sarif {
        sarif::validate_subject(&detail, review_id)?;
    }
    let state = outcome::terminal(&detail);
    Ok((raw, detail, state))
}

/// Said when no read of the review answered before the deadline.
fn say_not_established(api: &Api, review_id: Uuid, timeout_minutes: u64) {
    say(&format!(
        "Proofline did not answer a read of the review within {timeout_minutes} minutes, so its result could not be established; it continues at {}",
        api.review_url(review_id)
    ));
}

/// Prints the review, after waiting for it to finish when `wait` is set.
async fn show(
    api: &Api,
    review_id: Uuid,
    wait: bool,
    failed: FailedReads,
    output: &OutputArgs,
    format: OutputFormat,
    fail_on: Option<Severity>,
) -> anyhow::Result<Verdict> {
    let color = output.color.unwrap_or_default();
    let deadline = if wait {
        Some(poll_deadline(output.timeout)?)
    } else {
        None
    };
    let sarif = matches!(format, OutputFormat::Sarif);
    let Some((raw, detail, state)) = read_review(api, review_id, deadline, failed, sarif).await?
    else {
        say_not_established(api, review_id, output.timeout);
        return Ok(Verdict::Unavailable);
    };
    // `audit_mode` marks an audit, as on a listed review (`ReviewSummary`).
    if raw.get("audit_mode").is_some_and(|mode| !mode.is_null()) {
        print_audit(api, raw, &detail, format, color.stdout())?;
        return Ok(Verdict::NotComplete);
    }
    print_review(api, review_id, raw, &detail, state, format, color.stdout())?;
    match state {
        Some(Outcome::Completed) => {
            let verdict = review_verdict(&detail, fail_on);
            match verdict {
                Verdict::ThresholdReached => {
                    say("The review has an open finding at or above the --fail-on severity.");
                }
                Verdict::Unavailable => say(
                    "Proofline returned the completed review without `open_items`, so --fail-on could not be measured. It is not a pass.",
                ),
                Verdict::Done
                | Verdict::NotComplete
                | Verdict::Blocked
                | Verdict::Regressed
                | Verdict::Refused => {}
            }
            return Ok(verdict);
        }
        Some(ended) => say_not_complete(ended, color.stderr()),
        None if wait => say(&format!(
            "After {} minutes the review was {} when last read; see its current status at {}",
            output.timeout,
            text::one_line(&detail.status),
            api.review_url(review_id)
        )),
        None => say(&format!(
            "{} pass {} to wait for its result.",
            color
                .stderr()
                .paint(Sgr::Yellow, "The review has not finished;"),
            color.stderr().paint(Sgr::Bold, "--wait")
        )),
    }
    Ok(Verdict::NotComplete)
}

fn say_not_complete(ended: Outcome, style: Style) {
    let (prefix, detail) = if ended == Outcome::Incomplete {
        (
            "The result is incomplete:",
            "a code or environment check is unavailable or incomplete.",
        )
    } else {
        (
            "The review did not finish,",
            "so it has no complete result.",
        )
    };
    say(&format!("{} {detail}", style.paint(Sgr::Yellow, prefix)));
}

/// The refusal of the retired `proofline mcp` stdio bridge, which names the
/// hosted endpoint and the command that replaces an agent's entry for it.
fn mcp_retired(origin: &Origin, program: &str) -> anyhow::Error {
    let prefix = setup::program_prefix(program, Some(origin), None, None);
    anyhow::anyhow!(
        "`proofline mcp` is retired. Coding agents connect to Proofline's hosted MCP server at {}/mcp and sign in through the browser. Run `{prefix}agent install CLIENT`, where CLIENT is claude-code, codex, cursor, gemini or kiro, to replace the agent's proofline entry.",
        origin.as_key()
    )
}

/// The commit a CI job tests: `--commit`, else the runner's `COMMIT_SHA`
/// (Cloud Build), else the GitHub Actions job's commit: the pull request's head
/// on a pull-request event, `GITHUB_SHA` otherwise. A GitLab CI job tests its
/// merge request's source head, or `CI_COMMIT_SHA`. Only a full SHA is
/// accepted, never a ref.
fn ci_commit(flag: Option<&str>) -> anyhow::Result<String> {
    let cloud_build = std::env::var("COMMIT_SHA")
        .ok()
        .filter(|value| !value.trim().is_empty());
    let raw = match (flag, cloud_build) {
        (Some(raw), _) => raw.to_owned(),
        (None, Some(raw)) => raw,
        (None, None) => github_actions::commit_under_test()?
            .or_else(gitlab_ci::commit_under_test)
            .context(
                "name the commit under test with --commit, COMMIT_SHA, GITHUB_SHA or CI_COMMIT_SHA",
            )?,
    };
    Ok(git::commit_sha(&raw)?)
}

/// A CI command's result, with a failure that is Proofline's reported as
/// unavailable (exit 4) rather than as the caller's error (exit 1).
fn ci_ending(result: anyhow::Result<Verdict>) -> anyhow::Result<Verdict> {
    match result {
        Err(error) if unavailable(&error) => {
            say(&format!(
                "proofline: {}",
                text::terminal_safe(&format!("{error:#}"))
            ));
            Ok(Verdict::Unavailable)
        }
        result => result,
    }
}

/// Whether a failure is Proofline's rather than the caller's: the console
/// could not be reached or failed on its side.
fn unavailable(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<ApiError>()
        .is_some_and(ApiError::transient)
}

/// `ci review` once its inputs are read. In GitHub Actions without
/// `PROOFLINE_TOKEN`, the job's signed identity is the credential, and only
/// then, on a `pull_request` event, may the job ask for a review itself.
async fn ci_job(
    http: Http,
    token: Option<SecretString>,
    issuer: Option<github_actions::Issuer>,
    event: &str,
    org: Option<Uuid>,
    args: &CiReviewArgs,
    commit: &str,
    color: Color,
) -> anyhow::Result<Verdict> {
    let (api, request) = match (token, issuer) {
        (None, Some(issuer)) => {
            let head = github_actions::pull_request_head(event, commit);
            let api = github_actions::api(http.clone(), &issuer, org, head).await?;
            let request = github_actions::ReviewRequest::for_event(event, http, issuer, commit);
            (api, request)
        }
        (token, _) => (connect(http, token, org).await?, None),
    };
    ci_review(&api, args, commit, request.as_ref(), color).await
}

/// `ci review` in a GitLab CI job without `PROOFLINE_TOKEN`: the job's ID
/// token is the credential, and a merge request pipeline (`asks`) may ask
/// for a review itself.
async fn gitlab_job(
    http: Http,
    issuer: gitlab_ci::Issuer,
    asks: bool,
    org: Option<Uuid>,
    args: &CiReviewArgs,
    commit: &str,
    color: Color,
) -> anyhow::Result<Verdict> {
    let api = gitlab_ci::api(http.clone(), &issuer, org).await?;
    let request = github_actions::ReviewRequest::for_merge_request(asks, http, issuer);
    ci_review(&api, args, commit, request.as_ref(), color).await
}

/// How long a pull-request job waits for the App's review of its head before
/// it asks for one.
const REQUEST_AFTER: Duration = Duration::from_secs(120);

/// Confirms `detail` is actually the pull-request review of `commit` in
/// `repository_id` before it is allowed to decide a CI verdict or produce a
/// SARIF artifact. [`read_review`] already confirms `detail` is the review
/// requested by id; a search match on `commit` against a summary row does
/// not guarantee the detail fetched moments later, by that id, kept the same
/// story, so the fields the search relied on are checked again here against
/// the server's own account of the subject. The repository is compared by
/// id, not `repository_full_name`: a GitHub rename changes the name but not
/// the id, and comparing names would then refuse a review that is actually
/// of the right repository. The id is checked only when the server names
/// one, since it is absent on an old server or a review that names no
/// repository.
fn confirm_ci_subject(
    detail: &ReviewDetail,
    commit: &str,
    repository_id: Uuid,
) -> anyhow::Result<()> {
    if detail.kind != "PULL_REQUEST" {
        bail!(
            "proofline asked for the pull-request review of {commit}, but the server returned a {} review",
            text::one_line(&detail.kind)
        );
    }
    if !detail
        .head_commit_sha
        .as_deref()
        .is_some_and(|head| head.eq_ignore_ascii_case(commit))
    {
        bail!(
            "proofline asked for the review of {commit}, but the server returned head commit {}",
            detail
                .head_commit_sha
                .as_deref()
                .map_or_else(|| "none".to_owned(), text::one_line)
        );
    }
    if let Some(detail_repository) = detail.repository_id
        && detail_repository != repository_id
    {
        bail!(
            "proofline asked for a review in repository {repository_id}, but the server returned a review in repository {detail_repository}"
        );
    }
    Ok(())
}

/// Waits for the review the App runs for the pull request whose head is
/// `commit`, then reports it. With `request`, a job that has found no review
/// after [`REQUEST_AFTER`] asks once for one and reports the review it gets;
/// a refusal is reported and the wait goes on. Without it nothing is
/// requested, so the job never starts a second review of the head.
async fn ci_review(
    api: &Api,
    args: &CiReviewArgs,
    commit: &str,
    request: Option<&github_actions::ReviewRequest>,
    color: Color,
) -> anyhow::Result<Verdict> {
    let started = tokio::time::Instant::now();
    let deadline = poll_deadline(args.timeout)?;
    let (name, repository_id, provider) =
        locate_repository(api, &args.repository, RepositoryRead::Connected).await?;
    let Some(review_id) = wait_for_head_review(
        api,
        &name,
        provider,
        repository_id,
        commit,
        args.timeout,
        started,
        deadline,
        request,
    )
    .await?
    else {
        return Ok(Verdict::Unavailable);
    };
    let sarif_path = args.sarif.as_deref();
    let Some((raw, detail, state)) = read_review(
        api,
        review_id,
        Some(deadline),
        FailedReads::after_an_answer(),
        sarif_path.is_some(),
    )
    .await?
    else {
        say_not_established(api, review_id, args.timeout);
        return Ok(Verdict::Unavailable);
    };
    confirm_ci_subject(&detail, commit, repository_id)?;
    if let Some(path) = sarif_path {
        write_sarif(api, review_id, &detail, path).await?;
    }
    if args.annotations {
        annotations::write(&detail, &mut std::io::stderr().lock())?;
    }
    print_review(
        api,
        review_id,
        raw,
        &detail,
        state,
        OutputFormat::from_json(args.json),
        color.stdout(),
    )?;
    let verdict = ci_verdict(state, detail.open_items.as_ref(), args.fail_on);
    say_ci_ending(
        api,
        review_id,
        &detail,
        state,
        verdict,
        args.timeout,
        color.stderr(),
    );
    Ok(verdict)
}

/// Polls for the newest `PULL_REQUEST` review whose head is `commit` until
/// `deadline`, asking once through `request` from [`REQUEST_AFTER`] past
/// `started`. `None` means no review appeared, which it has already said. A
/// search that fails establishes nothing: it neither asks for a review, which
/// could be a second one of the head, nor reports that none appeared.
async fn wait_for_head_review(
    api: &Api,
    name: &str,
    provider: SourceProvider,
    repository_id: Uuid,
    commit: &str,
    timeout_minutes: u64,
    started: tokio::time::Instant,
    deadline: tokio::time::Instant,
    mut request: Option<&github_actions::ReviewRequest>,
) -> anyhow::Result<Option<Uuid>> {
    let request_at = started + REQUEST_AFTER;
    let mut delay = FIRST_POLL_SECONDS;
    let mut wait: Option<progress::Wait> = None;
    // The repository lookup before this wait was answered.
    let mut failed = FailedReads::after_an_answer();
    let short = commit.get(..12).unwrap_or(commit);
    loop {
        let listing = latest(api, repository_id, commit, |item| {
            item.kind == "PULL_REQUEST" && item.head_commit_sha.as_deref() == Some(commit)
        });
        let found = match &wait {
            Some(wait) => wait.during(listing).await,
            None => listing.await,
        };
        let now = tokio::time::Instant::now();
        let found = match found {
            Ok(found) => {
                failed.answered();
                found
            }
            Err(error) => {
                let error = failed.failed(error)?;
                if now >= deadline {
                    return Err(failed.ending(error));
                }
                // A request already due waits for a search that answers, so
                // only one still ahead cuts this pause short, and never below
                // the one Proofline asked for.
                let asked = asked_pause(&error);
                let ahead = request
                    .map(|_| request_at)
                    .filter(|at| *at > now)
                    .map(|at| at.max(now + Duration::from_secs(asked)));
                delay = delay.max(asked);
                let pause = next_pause(delay, now, deadline, ahead);
                say(&format!(
                    "Looking for a review of {name} at {short} failed: {error:#}; checking again in {} seconds.",
                    pause.as_millis().div_ceil(1_000)
                ));
                let pause = tokio::time::sleep(pause);
                match &wait {
                    Some(wait) => wait.during(pause).await,
                    None => pause.await,
                }
                delay = (delay * 2).min(LONGEST_POLL_SECONDS);
                continue;
            }
        };
        if found.is_some() {
            return Ok(found);
        }
        if now >= deadline {
            say(&provider.no_ci_review(name, commit, timeout_minutes));
            return Ok(None);
        }
        if now >= request_at
            && let Some(asking) = request.take()
            && let Some(id) = ask_for_review(asking, name, commit).await
        {
            return Ok(Some(id));
        }
        let wait = progress::show(
            &mut wait,
            format!("Waiting for a review of {name} at {short}"),
        );
        let pending = request.is_some().then_some(request_at);
        wait.during(tokio::time::sleep(next_pause(
            delay, now, deadline, pending,
        )))
        .await;
        delay = (delay * 2).min(LONGEST_POLL_SECONDS);
    }
}

/// Sends the job's one review request and says what came of it.
async fn ask_for_review(
    asking: &github_actions::ReviewRequest,
    name: &str,
    commit: &str,
) -> Option<Uuid> {
    match asking.send().await {
        Ok(id) => {
            say(&format!(
                "No review of {name} at {commit} appeared, so this job requested one."
            ));
            Some(id)
        }
        Err(error) => {
            say(&format!(
                "proofline: this job could not request a review: {error:#}"
            ));
            None
        }
    }
}

/// How long the head-review wait sleeps: `delay` seconds, cut short at
/// `deadline` and, while a request is still pending, at `request_at`.
fn next_pause(
    delay: u64,
    now: tokio::time::Instant,
    deadline: tokio::time::Instant,
    request_at: Option<tokio::time::Instant>,
) -> Duration {
    let wake = request_at.map_or(deadline, |at| deadline.min(at));
    Duration::from_secs(delay).min(wake.saturating_duration_since(now))
}

/// Writes the review's SARIF document to `path`.
async fn write_sarif(
    api: &Api,
    review_id: Uuid,
    detail: &ReviewDetail,
    path: &std::path::Path,
) -> anyhow::Result<()> {
    let document = sarif::review(
        detail,
        review_id,
        api.organization_id(),
        api.review_url(review_id).as_str(),
    )?;
    tokio::fs::write(path, serde_json::to_vec_pretty(&document)?)
        .await
        .with_context(|| format!("could not write SARIF to {}", path.display()))
}

/// The line `ci review` ends with: where a running review continues, why a
/// complete review failed the job, or why the review has no complete result.
fn say_ci_ending(
    api: &Api,
    review_id: Uuid,
    detail: &ReviewDetail,
    state: Option<Outcome>,
    verdict: Verdict,
    timeout_minutes: u64,
    style: Style,
) {
    match state {
        None => say(&format!(
            "The {timeout_minutes}-minute limit has passed. The review was {} when last read and continues at {}",
            text::one_line(&detail.status),
            api.review_url(review_id)
        )),
        Some(Outcome::Completed) => match verdict {
            Verdict::ThresholdReached => {
                say("The review has an open finding at or above the --fail-on severity.");
            }
            Verdict::Unavailable => say(
                "Proofline returned the completed review without `open_items`, so --fail-on could not be measured. It is not a pass.",
            ),
            Verdict::Done
            | Verdict::NotComplete
            | Verdict::Blocked
            | Verdict::Regressed
            | Verdict::Refused => {}
        },
        Some(ended) => say_not_complete(ended, style),
    }
}

/// How `ci review` ends for a review read as `state`. Completeness decides
/// first: only a complete review is measured against `fail_on`, because the
/// findings of a review that did not finish are not its whole result. The
/// server's `open_items` counts alone measure it: they hold the open findings
/// of both lanes under their current decisions, so a finding someone
/// dismissed, accepted as a risk or marked fixed does not count. Without the
/// counts the threshold cannot be measured, which is never a pass.
fn ci_verdict(
    state: Option<Outcome>,
    open_items: Option<&OpenItems>,
    fail_on: Option<Severity>,
) -> Verdict {
    match state {
        None => Verdict::Unavailable,
        Some(Outcome::Incomplete | Outcome::Failed | Outcome::Stopped) => Verdict::NotComplete,
        Some(Outcome::Completed) => match (fail_on, open_items) {
            (None, _) => Verdict::Done,
            (Some(_), None) => Verdict::Unavailable,
            (Some(threshold), Some(open)) => {
                let count = match threshold {
                    Severity::Warning => open.open_findings,
                    Severity::Serious => open.serious_findings,
                };
                if count > 0 {
                    Verdict::ThresholdReached
                } else {
                    Verdict::Done
                }
            }
        },
    }
}

/// How `review --fail-on` ends for a complete review. A pull request counts
/// its open items, as `ci review` does; other reviews have no finding
/// decisions, so their unresolved findings count, as in a Git hook.
fn review_verdict(detail: &ReviewDetail, fail_on: Option<Severity>) -> Verdict {
    let Some(threshold) = fail_on else {
        return Verdict::Done;
    };
    if detail.kind == "PULL_REQUEST" {
        return ci_verdict(
            Some(Outcome::Completed),
            detail.open_items.as_ref(),
            fail_on,
        );
    }
    if outcome::findings_reach(detail, threshold) {
        Verdict::ThresholdReached
    } else {
        Verdict::Done
    }
}

/// A whole-repository review read as a review: its findings are in its report, which
/// the review page links, so it is never a result to read as complete.
fn print_audit(
    api: &Api,
    raw: serde_json::Value,
    detail: &ReviewDetail,
    format: OutputFormat,
    style: Style,
) -> anyhow::Result<()> {
    let url = api.review_url(detail.id);
    let mut stdout = std::io::stdout().lock();
    match format {
        OutputFormat::Json => {
            let document = serde_json::json!({
                "schema": result::FORMAT,
                "outcome": result::REPOSITORY_AUDIT,
                "review_url": url.as_str(),
                "review": raw,
            });
            writeln!(stdout, "{}", serde_json::to_string_pretty(&document)?)?;
        }
        OutputFormat::Editor => {
            let document =
                editor::result(detail, &raw, Some(result::REPOSITORY_AUDIT), url.as_str());
            writeln!(stdout, "{}", serde_json::to_string_pretty(&document)?)?;
        }
        // `read_review` refuses SARIF for any review but a pull request's.
        OutputFormat::Sarif | OutputFormat::Text => {
            write!(stdout, "{}", render::styled_audit(&url, style))?;
        }
    }
    Ok(())
}

fn print_review(
    api: &Api,
    requested_review: Uuid,
    raw: serde_json::Value,
    detail: &ReviewDetail,
    state: Option<Outcome>,
    format: OutputFormat,
    style: Style,
) -> anyhow::Result<()> {
    let mut stdout = std::io::stdout().lock();
    match format {
        OutputFormat::Json => {
            // `outcome` is the CLI's reading of completeness, null while the
            // review runs; `review` is the API's document, every field included.
            let document = serde_json::json!({
                "schema": result::FORMAT,
                "outcome": state.map(Outcome::as_str),
                "review_url": api.review_url(detail.id).as_str(),
                "review": raw,
            });
            writeln!(stdout, "{}", serde_json::to_string_pretty(&document)?)?;
        }
        OutputFormat::Editor => {
            let url = api.review_url(detail.id);
            let document = editor::result(detail, &raw, state.map(Outcome::as_str), url.as_str());
            writeln!(stdout, "{}", serde_json::to_string_pretty(&document)?)?;
        }
        OutputFormat::Sarif => {
            let document = sarif::review(
                detail,
                requested_review,
                api.organization_id(),
                api.review_url(requested_review).as_str(),
            )?;
            writeln!(stdout, "{}", serde_json::to_string_pretty(&document)?)?;
        }
        OutputFormat::Text => {
            write!(
                stdout,
                "{}",
                render::styled_review(detail, state, &api.review_url(detail.id), style)
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::extract::{RawQuery, Request};
    use axum::http::{HeaderMap, header};
    use axum::middleware::Next;
    use axum::response::IntoResponse;
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use serde_json::json;

    use super::*;

    const ORG: &str = "0190f3a0-0000-7000-8000-000000000001";

    /// The provider of a remote on gitlab.com, on an Enterprise Server host
    /// chosen with `--source-provider github`, on github.com, and of a plain
    /// Git server chosen with `--source-provider git`.
    fn providers() -> [(&'static str, SourceProvider); 4] {
        let on = |chosen, host| SourceProvider::for_host(chosen, host).unwrap();
        [
            ("gitlab.com", on(None, "gitlab.com")),
            (
                "ghe",
                on(Some(SourceProvider::Github), "github.example.com"),
            ),
            ("github.com", on(None, "github.com")),
            ("git", on(Some(SourceProvider::Git), "git.example.com")),
        ]
    }

    #[test]
    fn only_a_recognized_host_settles_its_provider() {
        let settled = |host| SourceProvider::for_host(None, host).map(SourceProvider::as_str);
        assert_eq!(settled("github.com"), Some("github"));
        assert_eq!(settled("gitlab.com"), Some("gitlab"));
        assert_eq!(settled("gitlab.example.test"), Some("gitlab"));
        // A self-managed GitLab and an Enterprise Server host look alike.
        assert_eq!(settled("code.example.test"), None);
        assert_eq!(settled("github.example.com"), None);
    }

    #[tokio::test]
    async fn gitlab_remotes_keep_their_host_and_project_path() {
        for (url, host, chosen, provider) in [
            (
                "git@gitlab.com:team/sub/api.git",
                "gitlab.com",
                None,
                "gitlab",
            ),
            (
                "https://gitlab.example.test/team/sub/api.git",
                "gitlab.example.test",
                None,
                "gitlab",
            ),
            (
                "ssh://git@code.example.test/team/sub/api.git",
                "code.example.test",
                Some(SourceProvider::Gitlab),
                "gitlab",
            ),
            (
                "https://gitlab.example.test/team/sub/api.git",
                "gitlab.example.test",
                Some(SourceProvider::Github),
                "github",
            ),
        ] {
            let provider = Some(provider);
            let selector = repository_selector(&RepositoryArgs {
                repo: Some(url.to_owned()),
                source_provider: chosen,
                remote: "origin".to_owned(),
            })
            .await
            .unwrap();
            let RepositorySelector::Remote(source, remote) = selector else {
                panic!("expected a remote")
            };
            assert_eq!(source.map(SourceProvider::as_str), provider);
            assert_eq!(remote.host, host);
            assert_eq!(remote.full_name, "team/sub/api");
        }
    }

    #[test]
    fn review_request_names_the_providers_change_request() {
        let said: Vec<_> = providers()
            .map(|(host, provider)| (host, provider.change_request()))
            .into();
        assert_eq!(
            said,
            [
                ("gitlab.com", "merge request"),
                ("ghe", "pull request"),
                ("github.com", "pull request"),
                ("git", "change"),
            ]
        );
    }

    #[test]
    fn findings_for_an_unreviewed_head_names_the_providers_change_request() {
        let sha = "a".repeat(40);
        let said = providers().map(|(_, provider)| provider.no_head_review("acme/api", &sha));
        assert_eq!(
            said[0],
            format!(
                "no review of acme/api has head commit {sha}; push it and open a merge request, or name one with --pr"
            )
        );
        for github in &said[1..3] {
            assert_eq!(
                *github,
                format!(
                    "no review of acme/api has head commit {sha}; push it and open a pull request, or name one with --pr"
                )
            );
        }
        assert_eq!(
            said[3],
            format!(
                "no review of acme/api has head commit {sha}; request one with `proofline review --commit {sha}`"
            )
        );
    }

    #[test]
    fn ci_review_timeout_names_the_providers_change_request() {
        let said = providers().map(|(_, provider)| provider.no_ci_review("acme/api", "abc", 20));
        assert_eq!(
            said[0],
            "No merge-request review of acme/api has head commit abc after 20 minutes. Proofline reviews a commit once it is the head of an open merge request."
        );
        for github in &said[1..3] {
            assert_eq!(
                github,
                "No pull-request review of acme/api has head commit abc after 20 minutes. Proofline reviews a commit once it is the head of an open pull request."
            );
        }
        assert!(!said[3].contains("open a"), "{}", said[3]);
        assert!(said[3].starts_with("No review of acme/api has head commit abc after 20 minutes."));
    }

    #[test]
    fn empty_history_names_the_providers_change_request() {
        let empty = json!({"items": [], "truncated": false});
        let said = providers()
            .map(|(_, provider)| render::history(&empty, provider.change_request()).unwrap());
        assert_eq!(said[0], ["No runs recorded for this merge request."]);
        assert_eq!(said[1], ["No runs recorded for this pull request."]);
        assert_eq!(said[2], ["No runs recorded for this pull request."]);
        assert_eq!(said[3], ["No runs recorded for this change."]);
    }

    #[test]
    fn add_scope_keeps_the_stored_scopes_and_adds_only_new_ones() {
        let added = ["org:read".to_owned(), "setup:write".to_owned()];
        assert_eq!(
            merged_scopes(Some("reviews:read findings:read setup:write"), &added),
            ["reviews:read", "findings:read", "setup:write", "org:read"]
        );
        assert_eq!(
            merged_scopes(None, &added[..1]),
            [
                "reviews:read",
                "findings:read",
                "reviews:request",
                "org:read"
            ]
        );
        assert_eq!(merged_scopes(Some(" "), &added[..1]).len(), 4);
    }

    #[test]
    fn add_scope_is_repeatable_and_refuses_scope_and_mcp() {
        let parsed = Cli::try_parse_from([
            "proofline",
            "login",
            "--add-scope",
            "org:read",
            "--add-scope",
            "org:configure",
        ])
        .expect("parses");
        let Command::Login(args) = parsed.command else {
            panic!("not login");
        };
        assert_eq!(args.add_scopes, ["org:read", "org:configure"]);
        for other in [["--scope", "org:read"], ["--mcp", "--org=x"]] {
            let mut line = vec!["proofline", "login", "--add-scope", "org:read"];
            line.extend(&other[..1]);
            if other[0] == "--scope" {
                line.push(other[1]);
            }
            assert!(Cli::try_parse_from(line).is_err(), "{other:?}");
        }
    }

    #[test]
    fn present_splits_what_failed_from_the_outermost_hint() {
        let missing = anyhow::Error::new(credentials::CredentialError::Missing(
            "https://proofline.sh".to_owned(),
        ));
        assert_eq!(
            present(&missing),
            (
                "not signed in to https://proofline.sh".to_owned(),
                Some("run `proofline login`, or set PROOFLINE_TOKEN".to_owned())
            )
        );
        let wrapped = sign_in_for(
            missing,
            "`proofline secret set`",
            "proofline login --add-scope secrets:write",
        );
        let (what, hint) = present(&wrapped);
        assert_eq!(
            what,
            "could not sign in for `proofline secret set`: not signed in to https://proofline.sh"
        );
        assert_eq!(
            hint.as_deref(),
            Some("run `proofline login --add-scope secrets:write`")
        );
        assert!(!what.contains("run `"), "{what}");

        // A failure a sign-in does not fix keeps its own hint.
        let keychain = sign_in_for(
            credentials::CredentialError::Keychain("no bus".to_owned()).into(),
            "`proofline recheck`",
            "proofline login --add-scope reviews:request",
        );
        assert_eq!(
            present(&keychain).1.as_deref(),
            Some("set PROOFLINE_TOKEN to a personal token instead")
        );

        // A plain context above a hinted layer keeps the hint beneath it.
        let outer = hint_only("the approval read needs org:read", "run `x`").context("reading");
        assert_eq!(
            present(&outer),
            (
                "reading: the approval read needs org:read".to_owned(),
                Some("run `x`".to_owned())
            )
        );
    }

    #[test]
    fn setup_at_the_root_points_to_init_and_setup() {
        let error = Cli::try_parse_from(["proofline", "--setup"]).expect_err("refused");
        let hint = parse_hint(&error).expect("hint");
        assert!(hint.contains("`proofline init`"), "{hint}");
        assert!(hint.contains("`proofline setup`"), "{hint}");
        let other = Cli::try_parse_from(["proofline", "--bogus"]).expect_err("refused");
        assert_eq!(parse_hint(&other), None);
    }

    fn organizations() -> Vec<clerk_sign_in::Organization> {
        ["acme", "staging"]
            .iter()
            .enumerate()
            .map(|(index, name)| clerk_sign_in::Organization {
                id: Uuid::from_u128(index as u128 + 1),
                name: (*name).to_owned(),
            })
            .collect()
    }

    #[test]
    fn a_terminal_picks_an_organization_by_number() {
        let several = organizations();
        let mut output = Vec::new();
        let chosen = choose_organization(&several, &b"3\nx\n2\n"[..], &mut output).expect("reads");
        assert_eq!(chosen, Some(1));
        let shown = String::from_utf8(output).expect("utf-8");
        assert!(shown.contains("  1) acme  "), "{shown}");
        assert!(shown.contains("  2) staging  "), "{shown}");
        assert_eq!(
            shown.matches("Enter a number from 1 to 2.").count(),
            2,
            "{shown}"
        );
    }

    #[test]
    fn ended_input_picks_no_organization() {
        let several = organizations();
        let chosen = choose_organization(&several, &b""[..], Vec::new()).expect("reads");
        assert_eq!(chosen, None);
        let refusal = several_organizations(&several).to_string();
        assert!(
            refusal.contains("Pass --org with one of these IDs"),
            "{refusal}"
        );
        assert!(
            refusal.contains(&format!("  {}  acme", several[0].id)),
            "{refusal}"
        );
    }

    const REPOSITORY: &str = "0190f3a0-0000-7000-8000-0000000000f0";
    const REQUESTED: &str = "0190f3a0-0000-7000-8000-0000000000f1";
    const HEAD: &str = "89abcdef0123456789abcdef0123456789abcdef";

    /// One request the stand-in console received: method and path, when on
    /// the test's clock, its bearer and its query.
    type Received = (String, Duration, String, String);

    /// How the stand-in console answers a job's review request.
    #[derive(Clone, Copy)]
    enum Grant {
        /// It starts the review, which is complete when read.
        Completes,
        /// It starts the review, which is still running whenever it is read.
        StaysRunning,
        /// It refuses the request.
        Refused,
        /// It starts the review. Each read answers after 20 seconds, still
        /// running the first two times and complete after that.
        AnswersSlowly,
    }

    /// How the stand-in console answers a job's credential exchanges.
    #[derive(Clone, Copy)]
    enum Exchange {
        /// Each exchange grants a numbered credential for this many seconds.
        Grants(i64),
        /// The first grants one for this many seconds, and each later
        /// exchange answers with this status.
        ThenAnswers(i64, u16),
    }

    /// An hour-long credential, as Proofline grants.
    const HOURLY: Exchange = Exchange::Grants(3_600);

    /// `unix` seconds as RFC 3339 in UTC, as the exchange writes `expires_at`.
    pub(crate) fn rfc3339(unix: i64) -> String {
        let (days, seconds) = (unix.div_euclid(86_400), unix.rem_euclid(86_400));
        let days = days + 719_468;
        let era = days.div_euclid(146_097);
        let of_era = days - era * 146_097;
        let year_of_era = (of_era - of_era / 1_460 + of_era / 36_524 - of_era / 146_096) / 365;
        let of_year = of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
        let shifted_month = (5 * of_year + 2) / 153;
        let day = of_year - (153 * shifted_month + 2) / 5 + 1;
        let month = if shifted_month < 10 {
            shifted_month + 3
        } else {
            shifted_month - 9
        };
        let year = year_of_era + era * 400 + i64::from(month <= 2);
        format!(
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
            seconds / 3_600,
            seconds % 3_600 / 60,
            seconds % 60
        )
    }

    /// When the console is down, and the `Retry-After` its answers then carry.
    #[derive(Clone, Default)]
    struct Outage {
        seconds: std::ops::Range<u64>,
        retry_after: Option<u64>,
    }

    /// A runner that issues numbered OIDC tokens, a credential exchange that
    /// answers as `exchange` says, and a console on which no review of `HEAD`
    /// ever appears, except the one a job requests, which the console answers
    /// as `grant` says. In the seconds of `outage`, every read of a review
    /// answers 502.
    async fn console(
        start: tokio::time::Instant,
        grant: Grant,
        exchange: Exchange,
        outage: Outage,
    ) -> (String, Arc<Mutex<Vec<Received>>>) {
        let issued = Arc::new(Mutex::new(0_u32));
        let exchanged = Arc::new(Mutex::new(0_u32));
        let reads = Arc::new(Mutex::new(0_u32));
        let lifetime = match exchange {
            Exchange::Grants(lifetime) | Exchange::ThenAnswers(lifetime, _) => lifetime,
        };
        let app = Router::new()
            // A GitLab CI job's exchange and its review request.
            .route(
                "/api/v1/ci/gitlab/credentials",
                post(move || async move {
                    let now = i64::try_from(device::now()).unwrap();
                    Json(json!({
                        "organization_id": ORG,
                        "repository_id": REPOSITORY,
                        "token": "plj_gitlab-job",
                        "expires_at": rfc3339(now + lifetime),
                    }))
                }),
            )
            .route(
                "/api/v1/ci/gitlab/review",
                post(|| async {
                    Json(json!({
                        "review_id": REQUESTED,
                        "run_number": 1,
                        "existing": false,
                        "automatic_reviews_paused": false,
                    }))
                }),
            )
            .route(
                "/github/token",
                get(move || {
                    let issued = Arc::clone(&issued);
                    async move {
                        let number = {
                            let mut issued = issued.lock().unwrap();
                            *issued += 1;
                            *issued
                        };
                        Json(json!({ "value": format!("job-identity-{number}") }))
                    }
                }),
            )
            .route(
                "/api/v1/ci/github-actions/credentials",
                post(move || {
                    let exchanged = Arc::clone(&exchanged);
                    async move {
                        let number = {
                            let mut exchanged = exchanged.lock().unwrap();
                            *exchanged += 1;
                            *exchanged
                        };
                        let lifetime = match exchange {
                            Exchange::ThenAnswers(_, status) if number > 1 => {
                                let status = axum::http::StatusCode::from_u16(status).unwrap();
                                return (status, Json(json!({ "detail": "refused" })))
                                    .into_response();
                            }
                            Exchange::Grants(lifetime) | Exchange::ThenAnswers(lifetime, _) => {
                                lifetime
                            }
                        };
                        let now = i64::try_from(device::now()).unwrap();
                        Json(json!({
                            "organization_id": ORG,
                            "repository_id": REPOSITORY,
                            "token": format!("plj_job-{number}"),
                            "expires_at": rfc3339(now + lifetime),
                        }))
                        .into_response()
                    }
                }),
            )
            .route(
                "/api/v1/ci/github-actions/review",
                post(move || async move {
                    if matches!(grant, Grant::Refused) {
                        return (
                            axum::http::StatusCode::FORBIDDEN,
                            Json(json!({ "detail": "automatic reviews are paused" })),
                        )
                            .into_response();
                    }
                    Json(json!({
                        "review_id": REQUESTED,
                        "run_number": 1,
                        "existing": false,
                        "automatic_reviews_paused": false,
                    }))
                    .into_response()
                }),
            )
            .route(
                &format!("/api/v1/organizations/{ORG}/repository-names"),
                get(|| async {
                    Json(json!({ "repositories": [{ "id": REPOSITORY, "full_name": "acme/app" }] }))
                }),
            )
            .route(
                &format!("/api/v1/organizations/{ORG}/reviews"),
                get(|| async {
                    Json(json!({
                        "items": [], "next_cursor": null, "truncated": false,
                        "filters": { "repositories": [], "environments": [], "authors": [] },
                    }))
                }),
            )
            .route(
                &format!("/api/v1/organizations/{ORG}/reviews/{REQUESTED}"),
                get(move || {
                    let reads = Arc::clone(&reads);
                    async move {
                    let read = {
                        let mut reads = reads.lock().unwrap();
                        *reads += 1;
                        *reads
                    };
                    let status = match grant {
                        Grant::StaysRunning => "RUNNING",
                        Grant::AnswersSlowly => {
                            tokio::time::sleep(Duration::from_secs(20)).await;
                            if read <= 2 { "RUNNING" } else { "COMPLETED" }
                        }
                        Grant::Completes | Grant::Refused => "COMPLETED",
                    };
                    Json(json!({
                        "id": REQUESTED,
                        "kind": "PULL_REQUEST",
                        "status": status,
                        "head_commit_sha": HEAD,
                        "pull_request_number": 12,
                        "run_number": 1,
                        "assessment_count": 1,
                        "open_items": {
                            "open_findings": 0, "serious_findings": 0,
                            "accepted_risks": 0, "not_assessed": [],
                        },
                        "assessments": [{
                            "id": "0190f3a0-0000-7000-8000-0000000000f2",
                            "environment_display_name": "production",
                            "status": "COMPLETED",
                            "findings": [],
                            "checks": { "receipt_recorded": true, "status": "READY", "families": [] },
                        }],
                    }))
                    }
                }),
            );
        let received = Arc::new(Mutex::new(Vec::new()));
        let observed = Arc::clone(&received);
        let app = app.layer(axum::middleware::from_fn(
            move |headers: HeaderMap, RawQuery(query): RawQuery, request: Request, next: Next| {
                let observed = Arc::clone(&observed);
                let outage = outage.clone();
                async move {
                    let at = tokio::time::Instant::now().duration_since(start);
                    let down = outage.seconds.contains(&at.as_secs())
                        && request.uri().path().contains(&format!("{ORG}/reviews"));
                    let bearer = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or_default()
                        .to_owned();
                    observed.lock().unwrap().push((
                        format!("{} {}", request.method(), request.uri().path()),
                        at,
                        bearer,
                        query.unwrap_or_default(),
                    ));
                    if down {
                        let mut answer = axum::http::StatusCode::BAD_GATEWAY.into_response();
                        if let Some(seconds) = outage.retry_after {
                            answer
                                .headers_mut()
                                .insert(header::RETRY_AFTER, seconds.into());
                        }
                        return answer;
                    }
                    next.run(request).await
                }
            },
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (origin, received)
    }

    /// The job asks for a review once, two minutes in, with an OIDC token
    /// issued for that request, and only when its own signed identity on a
    /// `pull_request` event is the credential. The clock is paused, so the
    /// waits take no time.
    #[tokio::test(start_paused = true)]
    async fn only_a_pull_request_job_on_its_own_identity_asks_once_after_two_minutes() {
        // A paused clock jumps to the next timer whenever the runtime waits,
        // even on a loopback socket about to answer, which would fire the
        // client's request timeout. A 10 ms ticker bounds each jump.
        let ticker = tokio::spawn(async {
            for _ in 0..1_000_000 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        let review = "POST /api/v1/ci/github-actions/review".to_owned();
        let token_requests = "GET /github/token".to_owned();
        // Whether the job holds `PROOFLINE_TOKEN`, its event, and the verdict.
        for (stored_token, event, verdict) in [
            (false, "pull_request", Verdict::Done),
            (true, "pull_request", Verdict::Unavailable),
            (false, "push", Verdict::Unavailable),
        ] {
            let case = format!("token {stored_token}, {event}");
            let start = tokio::time::Instant::now();
            let (origin, received) =
                console(start, Grant::Completes, HOURLY, Outage::default()).await;
            let http = Http::new(Origin::parse(&origin).unwrap()).unwrap();
            let issuer = github_actions::Issuer::new(
                format!("{origin}/github/token").parse().unwrap(),
                SecretString::from("runner-secret"),
            );
            let args = CiReviewArgs {
                commit: None,
                sarif: None,
                annotations: false,
                json: false,
                timeout: 3,
                fail_on: None,
                repository: RepositoryArgs {
                    repo: Some("acme/app".to_owned()),
                    source_provider: None,
                    remote: "origin".to_owned(),
                },
            };
            let token = stored_token.then(|| SecretString::from("plp_stored"));
            let org = stored_token.then(|| ORG.parse().unwrap());
            let ended = ci_job(
                http,
                token,
                Some(issuer),
                event,
                org,
                &args,
                HEAD,
                Color::Never,
            )
            .await
            .unwrap();
            assert_eq!(ended, verdict, "{case}");

            let received = received.lock().unwrap().clone();
            let requests: Vec<_> = received
                .iter()
                .filter(|(request, ..)| *request == review)
                .collect();
            let issued = received
                .iter()
                .filter(|(request, ..)| *request == token_requests)
                .count();
            if verdict == Verdict::Done {
                let [(_, at, bearer, query)] = requests.as_slice() else {
                    panic!("{case}: {received:?}");
                };
                assert!(
                    (REQUEST_AFTER..REQUEST_AFTER + Duration::from_secs(1)).contains(at),
                    "{case}: {at:?}"
                );
                // The exchange spent the first token; the request has its own.
                assert_eq!(issued, 2, "{case}");
                assert_eq!(bearer, "Bearer job-identity-2", "{case}");
                assert_eq!(*query, format!("pull_request_head={HEAD}"), "{case}");
            } else {
                assert!(requests.is_empty(), "{case}: {received:?}");
                // The wait ran past two minutes to its deadline.
                let last = received.iter().map(|(_, at, ..)| *at).max().unwrap();
                assert!(last >= Duration::from_secs(180), "{case}: {last:?}");
                assert_eq!(issued, usize::from(!stored_token), "{case}");
            }
        }
        ticker.abort();
    }

    /// A GitLab CI job's ID token is its credential for the whole run: each
    /// renewal exchanges that token again, and a merge request pipeline asks
    /// once with it, two minutes in. Any other pipeline asks for nothing.
    #[tokio::test(start_paused = true)]
    async fn only_a_gitlab_merge_request_pipeline_asks_once_with_its_id_token() {
        use base64::Engine as _;

        // As above, a 10 ms ticker bounds each jump of the paused clock.
        let ticker = tokio::spawn(async {
            for _ in 0..1_000_000 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        for (asks, verdict) in [(true, Verdict::Done), (false, Verdict::Unavailable)] {
            let start = tokio::time::Instant::now();
            // A one-minute credential is renewed while the job waits.
            let (origin, received) = console(
                start,
                Grant::Completes,
                Exchange::Grants(60),
                Outage::default(),
            )
            .await;
            let origin = Origin::parse(&origin).unwrap();
            let encode =
                |part: String| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(part);
            let id_token = format!(
                "{}.{}.signature",
                encode("{}".to_owned()),
                encode(json!({ "aud": origin.join(["ci"]).as_str() }).to_string()),
            );
            let issuer = gitlab_ci::Issuer::new(&id_token, &origin).unwrap();
            let args = CiReviewArgs {
                commit: None,
                sarif: None,
                annotations: false,
                json: false,
                timeout: 3,
                fail_on: None,
                repository: RepositoryArgs {
                    repo: Some("acme/app".to_owned()),
                    source_provider: None,
                    remote: "origin".to_owned(),
                },
            };
            let http = Http::new(origin).unwrap();
            let ended = gitlab_job(http, issuer, asks, None, &args, HEAD, Color::Never)
                .await
                .unwrap();
            assert_eq!(ended, verdict, "asks {asks}");

            let received = received.lock().unwrap().clone();
            let sent = |request: &str| -> Vec<_> {
                received
                    .iter()
                    .filter(|(sent, ..)| sent == request)
                    .cloned()
                    .collect()
            };
            let exchanges = sent("POST /api/v1/ci/gitlab/credentials");
            assert!(exchanges.len() > 1, "asks {asks}: {received:?}");
            for (_, _, bearer, query) in &exchanges {
                assert_eq!(*bearer, format!("Bearer {id_token}"), "asks {asks}");
                assert_eq!(query, "", "asks {asks}");
            }
            let requests = sent("POST /api/v1/ci/gitlab/review");
            if asks {
                let [(_, at, bearer, query)] = requests.as_slice() else {
                    panic!("{received:?}");
                };
                assert!(
                    (REQUEST_AFTER..REQUEST_AFTER + Duration::from_secs(1)).contains(at),
                    "{at:?}"
                );
                // The signed token is the whole request: no head, no query.
                assert_eq!(*bearer, format!("Bearer {id_token}"));
                assert_eq!(query, "");
            } else {
                assert!(requests.is_empty(), "{received:?}");
                let last = received.iter().map(|(_, at, ..)| *at).max().unwrap();
                assert!(last >= Duration::from_secs(180), "{last:?}");
            }
            // Nothing went to the GitHub Actions routes.
            assert!(
                received.iter().all(|(sent, ..)| !sent.contains("github")),
                "{received:?}"
            );
        }
        ticker.abort();
    }

    /// Runs a `pull_request` job on its own identity with a three-minute
    /// timeout against a console that answers its request as `grant` says
    /// and its exchanges as `exchange` says, on a paused clock.
    async fn pull_request_job(
        grant: Grant,
        exchange: Exchange,
    ) -> (anyhow::Result<Verdict>, Vec<Received>) {
        pull_request_job_through(Outage::default(), 3, grant, exchange).await
    }

    /// As [`pull_request_job`], with a timeout of `minutes` against a console
    /// whose reads of reviews fail in the seconds of `outage`.
    async fn pull_request_job_through(
        outage: Outage,
        minutes: u64,
        grant: Grant,
        exchange: Exchange,
    ) -> (anyhow::Result<Verdict>, Vec<Received>) {
        // As in the test above, a 10 ms ticker bounds each jump of the clock.
        let ticker = tokio::spawn(async {
            for _ in 0..1_000_000 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        let start = tokio::time::Instant::now();
        let (origin, received) = console(start, grant, exchange, outage).await;
        let http = Http::new(Origin::parse(&origin).unwrap()).unwrap();
        let issuer = github_actions::Issuer::new(
            format!("{origin}/github/token").parse().unwrap(),
            SecretString::from("runner-secret"),
        );
        let args = CiReviewArgs {
            commit: None,
            sarif: None,
            annotations: false,
            json: false,
            timeout: minutes,
            fail_on: None,
            repository: RepositoryArgs {
                repo: Some("acme/app".to_owned()),
                source_provider: None,
                remote: "origin".to_owned(),
            },
        };
        let verdict = ci_job(
            http,
            None,
            Some(issuer),
            "pull_request",
            None,
            &args,
            HEAD,
            Color::Never,
        )
        .await;
        ticker.abort();
        let received = received.lock().unwrap().clone();
        (verdict, received)
    }

    fn down(seconds: std::ops::Range<u64>) -> Outage {
        Outage {
            seconds,
            retry_after: None,
        }
    }

    fn review_requests(received: &[Received]) -> usize {
        received
            .iter()
            .filter(|(request, ..)| request == "POST /api/v1/ci/github-actions/review")
            .count()
    }

    /// The seconds at which the job made `request`.
    fn sent_at(received: &[Received], request: &str) -> Vec<u64> {
        received
            .iter()
            .filter(|(sent, ..)| sent == request)
            .map(|(_, at, ..)| at.as_secs())
            .collect()
    }

    /// The console is down across the two minutes at which the job may ask
    /// for a review. Only a search that answered shows that the head has
    /// none, so the job asks after the outage, once, and its result stands.
    /// The search due at two minutes failed, and the next one waits its full
    /// pause: a request already due must not turn the retries into a burst.
    #[tokio::test(start_paused = true)]
    async fn an_outage_of_the_search_delays_the_one_request_until_a_search_answers() {
        let searches = format!("GET /api/v1/organizations/{ORG}/reviews");
        let (verdict, received) =
            pull_request_job_through(down(60..130), 5, Grant::Completes, HOURLY).await;
        assert_eq!(verdict.unwrap(), Verdict::Done, "{received:?}");
        assert_eq!(sent_at(&received, &searches), [0, 5, 15, 35, 75, 120, 180]);
        assert_eq!(
            sent_at(&received, "POST /api/v1/ci/github-actions/review"),
            [180]
        );
    }

    /// The time to ask for a review cuts the pause after a failed search
    /// short, from 60 seconds to 45 here, but never below what Proofline asked
    /// for.
    #[tokio::test(start_paused = true)]
    async fn the_time_to_request_never_cuts_the_pause_proofline_asked_for() {
        let searches = format!("GET /api/v1/organizations/{ORG}/reviews");
        for (asked, after_75) in [(10, vec![120, 180]), (60, vec![135]), (90, vec![165])] {
            let outage = Outage {
                seconds: 60..130,
                retry_after: Some(asked),
            };
            let (verdict, received) =
                pull_request_job_through(outage, 5, Grant::Completes, HOURLY).await;
            assert_eq!(verdict.unwrap(), Verdict::Done, "{asked}: {received:?}");
            let sent = sent_at(&received, &searches);
            assert_eq!(sent, [vec![0, 5, 15, 35, 75], after_75].concat(), "{asked}");
            assert_eq!(review_requests(&received), 1, "{asked}: {received:?}");
        }
    }

    /// An outage that never ends is Proofline's failure (exit 4), after five
    /// searches in a row or at the deadline, whichever is first. The job
    /// never asks for a review that may already exist.
    #[tokio::test(start_paused = true)]
    async fn a_lasting_outage_of_the_search_is_unavailable_and_requests_nothing() {
        for (minutes, searches, failure) in [
            (
                3,
                vec![0, 5, 15, 35, 75, 120, 180],
                "3 reads in a row failed",
            ),
            (
                30,
                vec![0, 5, 15, 35, 75, 120, 180, 240, 300],
                "5 reads in a row failed",
            ),
        ] {
            let (verdict, received) =
                pull_request_job_through(down(60..3_600), minutes, Grant::Completes, HOURLY).await;
            let error = verdict.unwrap_err();
            assert_eq!(error.to_string(), failure, "{error:#}");
            assert!(unavailable(&error), "{error:#}");
            let path = format!("GET /api/v1/organizations/{ORG}/reviews");
            assert_eq!(sent_at(&received, &path), searches, "{minutes}");
            assert_eq!(review_requests(&received), 0, "{received:?}");
        }
    }

    /// A review the job found or requested keeps running while Proofline is
    /// unavailable, so the error that gives up on it names its page.
    #[tokio::test(start_paused = true)]
    async fn giving_up_on_a_running_review_names_where_it_continues() {
        let read = format!("GET /api/v1/organizations/{ORG}/reviews/{REQUESTED}");
        let (verdict, received) =
            pull_request_job_through(down(121..150), 30, Grant::StaysRunning, HOURLY).await;
        // Reads at 125 and 135 seconds fail; the review then runs on past
        // the deadline.
        assert_eq!(verdict.unwrap(), Verdict::Unavailable);
        assert_eq!(sent_at(&received, &read)[..5], [120, 125, 135, 155, 195]);
        let (verdict, received) =
            pull_request_job_through(down(121..3_600), 30, Grant::StaysRunning, HOURLY).await;
        let error = verdict.unwrap_err();
        assert_eq!(sent_at(&received, &read).len(), 6);
        assert!(unavailable(&error), "{error:#}");
        let message = format!("{error:#}");
        for part in [
            "the review continues at http://127.0.0.1:",
            REQUESTED,
            "5 reads in a row failed",
            "HTTP 502",
        ] {
            assert!(message.contains(part), "{message}");
        }

        // A server that never answered confirmed no review to point at.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        drop(listener);
        let http = Http::new(Origin::parse(&origin).unwrap()).unwrap();
        let api = Api::new(http, SecretString::from("token"), ORG.parse().unwrap());
        let deadline = Some(tokio::time::Instant::now() + Duration::from_secs(600));
        let review_id = REQUESTED.parse().unwrap();
        let read = read_review(&api, review_id, deadline, FailedReads::default(), false).await;
        let message = format!("{:#}", read.unwrap_err());
        assert!(message.starts_with("could not reach"), "{message}");
    }

    /// A refusal is reported and the job keeps waiting without asking again,
    /// so it ends at its deadline with no review, which is never a pass.
    #[tokio::test(start_paused = true)]
    async fn a_refused_request_is_asked_once_and_the_wait_runs_to_the_deadline() {
        let (verdict, received) = pull_request_job(Grant::Refused, HOURLY).await;
        assert_eq!(verdict.unwrap(), Verdict::Unavailable);
        assert_eq!(review_requests(&received), 1, "{received:?}");
        let last = received.iter().map(|(_, at, ..)| *at).max().unwrap();
        assert!(last >= Duration::from_secs(180), "{last:?}");
    }

    /// The requested review is read until the deadline, and no read starts
    /// at or after it; a review that is still running then has no result,
    /// which is never a pass. A read still pending at the deadline is
    /// dropped, though it is within the HTTP client's 30-second timeout:
    /// with reads that take 20 seconds, the third starts before the deadline
    /// and would answer complete after it, so the second read's running
    /// review decides.
    #[tokio::test(start_paused = true)]
    async fn a_review_still_running_at_the_deadline_is_unavailable() {
        let read = format!("GET /api/v1/organizations/{ORG}/reviews/{REQUESTED}");
        let deadline = Duration::from_secs(180);
        for grant in [Grant::StaysRunning, Grant::AnswersSlowly] {
            let start = tokio::time::Instant::now();
            let (verdict, received) = pull_request_job(grant, HOURLY).await;
            let ended = tokio::time::Instant::now().duration_since(start);
            assert_eq!(verdict.unwrap(), Verdict::Unavailable, "{received:?}");
            assert_eq!(review_requests(&received), 1, "{received:?}");
            let reads: Vec<Duration> = received
                .iter()
                .filter(|(request, ..)| *request == read)
                .map(|(_, at, ..)| *at)
                .collect();
            assert!(reads.iter().all(|at| *at < deadline), "{reads:?}");
            if matches!(grant, Grant::AnswersSlowly) {
                assert_eq!(reads.len(), 3, "{reads:?}");
            }
            assert!(
                ended >= deadline && ended < deadline + Duration::from_secs(1),
                "{ended:?}"
            );
        }
    }

    /// Two reads answer, each with its own run, and the deadline cuts off
    /// the third: the second answer is the one that stands. A hook measures
    /// its findings; CI reports a review that did not finish as unavailable.
    #[tokio::test(start_paused = true)]
    async fn a_read_the_deadline_cuts_off_leaves_the_latest_answer() {
        let ticker = tokio::spawn(async {
            for _ in 0..1_000_000 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        let reads = Arc::new(Mutex::new(0_u64));
        let counted = Arc::clone(&reads);
        let app = Router::new().route(
            &format!("/api/v1/organizations/{ORG}/reviews/{REQUESTED}"),
            get(move || {
                let reads = Arc::clone(&counted);
                async move {
                    let read = {
                        let mut reads = reads.lock().unwrap();
                        *reads += 1;
                        *reads
                    };
                    if read > 2 {
                        tokio::time::sleep(Duration::from_secs(3600)).await;
                    }
                    Json(json!({
                        "id": REQUESTED, "kind": "PULL_REQUEST", "status": "RUNNING",
                        "head_commit_sha": HEAD, "pull_request_number": 12,
                        "run_number": read, "assessment_count": 0, "assessments": [],
                    }))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let http = Http::new(Origin::parse(&origin).unwrap()).unwrap();
        let api = Api::new(http, SecretString::from("token"), ORG.parse().unwrap());
        // Reads start at 0, 5 and 15 seconds; the client's own request
        // timeout is 30 seconds, so the deadline is what ends the third.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(40);
        let read = read_review(
            &api,
            REQUESTED.parse().unwrap(),
            Some(deadline),
            FailedReads::default(),
            false,
        )
        .await;
        ticker.abort();
        let (raw, detail, state) = read.unwrap().expect("an answered read stands");
        assert_eq!(*reads.lock().unwrap(), 3);
        assert_eq!(detail.run_number, Some(2));
        // JSON output prints the raw document, which must be the same read.
        assert_eq!(raw["run_number"], 2);
        assert!(state.is_none());
    }

    /// A credential granted for 100 seconds is renewed at the first read past
    /// half its lifetime, with a newly issued identity, so the wait reads under the first and
    /// completes under the second, and the job still asks for one review. A
    /// renewal the console refuses ends the same wait before it asks, as a
    /// failure (exit 1). One it cannot serve is a failed read: the wait tries
    /// again until its deadline, asks for nothing and ends as unavailable
    /// (exit 4).
    #[tokio::test(start_paused = true)]
    async fn a_wait_renews_its_credential_and_a_refused_renewal_ends_it() {
        let reviews = format!("GET /api/v1/organizations/{ORG}/reviews");
        let requested = format!("GET /api/v1/organizations/{ORG}/reviews/{REQUESTED}");
        let exchanges = "POST /api/v1/ci/github-actions/credentials";
        let (verdict, received) = pull_request_job(Grant::Completes, Exchange::Grants(100)).await;
        assert_eq!(verdict.unwrap(), Verdict::Done);
        let at = |path: &str| -> Vec<(Duration, &str)> {
            received
                .iter()
                .filter(|(request, ..)| request == path)
                .map(|(_, at, bearer, _)| (*at, bearer.as_str()))
                .collect()
        };
        let renewals = at(exchanges);
        assert_eq!(renewals.len(), 2, "{received:?}");
        // Each exchange spends its own runner identity; the review request
        // between them has the third.
        assert_eq!(renewals[0].1, "Bearer job-identity-1");
        assert_eq!(renewals[1].1, "Bearer job-identity-2");
        assert!(renewals[1].0 >= Duration::from_secs(50), "{renewals:?}");
        let listed = at(&reviews);
        assert_eq!(listed[0].1, "Bearer plj_job-1", "{listed:?}");
        assert!(listed.iter().all(|(when, bearer)| {
            *bearer
                == if *when < renewals[1].0 {
                    "Bearer plj_job-1"
                } else {
                    "Bearer plj_job-2"
                }
        }));
        let completed = at(&requested);
        assert_eq!(completed.last().unwrap().1, "Bearer plj_job-2");
        assert_eq!(review_requests(&received), 1, "{received:?}");

        for (status, exit_four) in [(403, false), (503, true)] {
            let (verdict, received) =
                pull_request_job(Grant::Completes, Exchange::ThenAnswers(100, status)).await;
            let error = verdict.unwrap_err();
            assert_eq!(unavailable(&error), exit_four, "{status}: {error:#}");
            assert_eq!(review_requests(&received), 0, "{status}: {received:?}");
            let renewals = sent_at(&received, exchanges);
            if exit_four {
                assert_eq!(renewals, [0, 75, 120, 180], "{status}");
            } else {
                assert_eq!(renewals, [0, 75], "{status}");
            }
        }
    }

    #[test]
    fn the_wait_wakes_for_a_pending_request_and_never_sleeps_past_the_deadline() {
        let now = tokio::time::Instant::now();
        let at = |seconds| now + Duration::from_secs(seconds);
        let seconds = Duration::from_secs;
        // The delay, when the deadline and the request time are both later.
        assert_eq!(next_pause(20, now, at(100), Some(at(50))), seconds(20));
        // The request time, when it is sooner than the delay.
        assert_eq!(next_pause(20, now, at(100), Some(at(5))), seconds(5));
        // The deadline, when it is sooner than the delay and the request time.
        assert_eq!(next_pause(20, now, at(3), Some(at(5))), seconds(3));
        // With no request pending, only the deadline cuts the delay short.
        assert_eq!(next_pause(20, now, at(100), None), seconds(20));
        assert_eq!(next_pause(20, now, at(10), None), seconds(10));
        // A deadline already passed allows no sleep.
        assert_eq!(next_pause(20, at(10), at(3), None), Duration::ZERO);
    }

    #[test]
    fn review_fail_on_measures_pull_requests_by_open_items_and_others_by_findings() {
        let detail = |kind: &str, open_items: serde_json::Value| -> ReviewDetail {
            serde_json::from_value(json!({
                "id": "0190f3a0-0000-7000-8000-000000000033",
                "kind": kind,
                "status": "COMPLETED",
                "assessment_count": 1,
                "assessments": [{
                    "id": "0190f3a0-0000-7000-8000-000000000033",
                    "environment_display_name": "production",
                    "status": "COMPLETED",
                    "findings": [{
                        "id": "0190f3a0-0000-7000-8000-000000000044",
                        "finding_fingerprint": null,
                        "severity": "SERIOUS",
                        "risk_domain": "resource_capacity",
                        "claim": "The pool outgrows the connection limit.",
                        "impact": "Connections are refused during the rollout.",
                        "lifecycle_state": "NEW",
                        "remediation": null,
                        "evidence_refs": [],
                    }],
                    "checks": { "receipt_recorded": true, "status": "READY", "families": [] },
                    "incompleteness_kind": null,
                    "reason_codes": null,
                    "release_evidence_gap": null,
                }],
                "code_assessment": null,
                "base_commit_sha": "b".repeat(40),
                "head_commit_sha": "c".repeat(40),
                "open_items": open_items,
                "pull_request_number": null,
                "repository_full_name": "acme/app",
                "run_number": null,
            }))
            .unwrap()
        };
        let (warning, serious) = (Some(Severity::Warning), Some(Severity::Serious));
        for kind in ["PATCH", "COMMIT", "FILES"] {
            let review = detail(kind, serde_json::Value::Null);
            assert_eq!(
                review_verdict(&review, serious),
                Verdict::ThresholdReached,
                "{kind}"
            );
            assert_eq!(
                review_verdict(&review, warning),
                Verdict::ThresholdReached,
                "{kind}"
            );
            assert_eq!(review_verdict(&review, None), Verdict::Done, "{kind}");
        }
        // The finding was dismissed.
        let dismissed = detail(
            "PULL_REQUEST",
            json!({ "open_findings": 0, "serious_findings": 0 }),
        );
        assert_eq!(review_verdict(&dismissed, serious), Verdict::Done);
        let open = detail(
            "PULL_REQUEST",
            json!({ "open_findings": 1, "serious_findings": 1 }),
        );
        assert_eq!(review_verdict(&open, serious), Verdict::ThresholdReached);
        let unmeasured = detail("PULL_REQUEST", serde_json::Value::Null);
        assert_eq!(review_verdict(&unmeasured, serious), Verdict::Unavailable);
        assert_eq!(review_verdict(&unmeasured, None), Verdict::Done);
    }

    #[test]
    fn ci_measures_only_a_complete_review_against_the_open_finding_counts() {
        let open = |open_findings, serious_findings| OpenItems {
            open_findings,
            serious_findings,
        };
        let (warning, serious) = (Some(Severity::Warning), Some(Severity::Serious));
        let complete = Some(Outcome::Completed);
        for (state, verdict) in [
            (complete, Verdict::ThresholdReached),
            (Some(Outcome::Incomplete), Verdict::NotComplete),
            (Some(Outcome::Failed), Verdict::NotComplete),
            (Some(Outcome::Stopped), Verdict::NotComplete),
            (None, Verdict::Unavailable),
        ] {
            assert_eq!(
                ci_verdict(state, Some(&open(1, 1)), serious),
                verdict,
                "{state:?}"
            );
        }
        for (counts, fail_on, verdict) in [
            (Some(open(1, 1)), warning, Verdict::ThresholdReached),
            (Some(open(1, 0)), warning, Verdict::ThresholdReached),
            (Some(open(1, 0)), serious, Verdict::Done),
            (Some(open(0, 0)), warning, Verdict::Done),
            (Some(open(0, 0)), serious, Verdict::Done),
            // Without the flag, open findings never fail the job.
            (Some(open(1, 1)), None, Verdict::Done),
            (None, None, Verdict::Done),
            // A threshold that cannot be measured is never a pass.
            (None, warning, Verdict::Unavailable),
            (None, serious, Verdict::Unavailable),
        ] {
            assert_eq!(
                ci_verdict(complete, counts.as_ref(), fail_on),
                verdict,
                "{counts:?} {fail_on:?}"
            );
        }
        // A gap decides before the missing counts do.
        assert_eq!(
            ci_verdict(Some(Outcome::Incomplete), None, serious),
            Verdict::NotComplete
        );
    }

    #[test]
    fn audit_text_names_a_whole_repository_review() {
        let url = url::Url::parse("https://app.proofline.sh/reviews/1").unwrap();
        assert_eq!(
            render::audit(&url),
            "Whole-repository review: its findings are in its report, not in this review.\n\
             https://app.proofline.sh/reviews/1\n"
        );
    }

    #[test]
    fn ci_deploy_help_names_exit_four_causes() {
        let help = Cli::try_parse_from(["proofline", "ci", "deploy", "--help"]).unwrap_err();
        assert_eq!(help.kind(), clap::error::ErrorKind::DisplayHelp);
        let help = help.to_string();
        let (_, exit_four) = help.split_once("\n  4  ").unwrap();
        let exit_four = exit_four.split_once("\n\n").unwrap().0;
        let exit_four = exit_four.split_whitespace().collect::<Vec<_>>().join(" ");
        for expected in [
            "Proofline",
            "during credential renewal, GitHub's OIDC issuer",
            "could not be reached or failed transiently",
            "on the first read or on five reads in a row",
        ] {
            assert!(exit_four.contains(expected), "{exit_four}");
        }
    }

    #[test]
    fn parked_knowledge_commands_stay_out_of_help_and_completions() {
        let help = Cli::grouped_command()
            .try_get_matches_from(["proofline", "--help"])
            .unwrap_err();
        assert_eq!(help.kind(), clap::error::ErrorKind::DisplayHelp);
        let help = help.to_string();
        let mut shell = Vec::new();
        completions(clap_complete::Shell::Bash, &mut shell).unwrap();
        let shell = String::from_utf8(shell).unwrap();
        let help_has = |name| {
            help.lines()
                .any(|line| line.split_whitespace().next() == Some(name))
        };
        // A top-level command completes as `proofline__subcmd__NAME`; a
        // nested one such as `config plan` carries its parent's name too.
        let completion_has = |name: &str| {
            let command = format!("proofline__subcmd__{name}");
            shell
                .split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '-' | '_'))
                .any(|word| word == command)
        };
        for name in ["wiki", "plan"] {
            assert!(!help_has(name), "{name} appeared in help");
            assert!(!completion_has(name), "{name} appeared in completions");
        }
        for name in ["ask", "config", "fix"] {
            assert!(help_has(name), "{name} was missing from help");
            assert!(completion_has(name), "{name} was missing from completions");
        }
        // Asked for by name, their help says the hosted service retired them
        // and points a new code question to `proofline ask`.
        for args in [
            &["wiki", "--help"][..],
            &["help", "wiki"],
            &["wiki", "list", "--help"],
            &["wiki", "get", "--help"],
            &["plan", "--help"],
            &["help", "plan"],
            &["plan", "get", "--help"],
            &["plan", "implement", "--help"],
            &["plan", "implementation", "--help"],
        ] {
            let help = Cli::grouped_command()
                .try_get_matches_from(std::iter::once("proofline").chain(args.iter().copied()))
                .unwrap_err();
            assert_eq!(help.kind(), clap::error::ErrorKind::DisplayHelp, "{args:?}");
            let help = help.to_string();
            assert!(help.contains("Retired:"), "{args:?}: {help}");
            assert!(help.contains("hosted"), "{args:?}: {help}");
            assert!(help.contains("proofline ask --repo"), "{args:?}: {help}");
        }
        assert!(Cli::try_parse_from(["proofline", "wiki", "list", "--repo", "owner/name"]).is_ok());
        assert!(
            Cli::try_parse_from([
                "proofline",
                "plan",
                "get",
                "018f5605-5308-79fd-8c99-d6601e941b31",
            ])
            .is_ok()
        );
    }

    /// Each read that prints a table on a terminal takes `--json`.
    #[test]
    fn table_reads_take_json() {
        const REVIEW: &str = "018f5605-5308-79fd-8c99-d6601e941b31";
        for args in [
            &["reviews", "--json"][..],
            &["reviews", "candidates", "--json"],
            &["history", "--pr", "7", "--json"],
            &["rules-applied", REVIEW, "--json"],
            &["config", "get", "--explain", "--json"],
            &["learnings", "list", "--json"],
        ] {
            let parsed =
                Cli::try_parse_from(std::iter::once("proofline").chain(args.iter().copied()));
            assert!(parsed.is_ok(), "{args:?}: {parsed:?}");
        }
    }

    /// A new command cannot drop out of the grouped top-level help, and a
    /// group cannot name a hidden or removed command.
    #[test]
    fn every_visible_command_is_in_exactly_one_help_group() {
        let command = Cli::grouped_command();
        let mut grouped: Vec<&str> = COMMAND_GROUPS
            .iter()
            .flat_map(|(_, names)| names.iter().copied())
            .collect();
        for name in &grouped {
            let subcommand = command.find_subcommand(name);
            assert!(
                subcommand.is_some_and(|subcommand| !subcommand.is_hide_set()),
                "{name} is grouped but is not a visible command"
            );
        }
        let mut visible: Vec<&str> = command
            .get_subcommands()
            .filter(|subcommand| !subcommand.is_hide_set())
            .map(clap::Command::get_name)
            .collect();
        grouped.sort_unstable();
        visible.sort_unstable();
        assert_eq!(grouped, visible);
    }

    /// Every visible long flag says what it takes in `--help`, so a new flag
    /// cannot ship without a description. Clap's own `--help` and
    /// `--version` describe themselves.
    #[test]
    fn every_visible_long_flag_has_help() {
        fn walk(command: &clap::Command, path: &str, missing: &mut Vec<String>) {
            for arg in command.get_arguments() {
                let Some(long) = arg.get_long() else { continue };
                if arg.is_hide_set() || matches!(long, "help" | "version") {
                    continue;
                }
                if arg.get_help().is_none() && arg.get_long_help().is_none() {
                    missing.push(format!("{path} --{long}"));
                }
            }
            for child in command
                .get_subcommands()
                .filter(|child| !child.is_hide_set())
            {
                walk(child, &format!("{path} {}", child.get_name()), missing);
            }
        }
        let mut command = <Cli as clap::CommandFactory>::command();
        command.build();
        let mut missing = Vec::new();
        walk(&command, "proofline", &mut missing);
        assert!(
            missing.is_empty(),
            "flags without help:\n{}",
            missing.join("\n")
        );
    }

    /// Polls `script` against a deadline `seconds` away on a paused clock.
    /// Each read takes its seconds, then answers; "finished" ends the review.
    /// Returns the second each read started at and the answer kept.
    async fn poll_script(
        seconds: u64,
        script: &[(u64, &'static str)],
    ) -> (Vec<u64>, Option<&'static str>) {
        let (started, kept) = poll_failing(seconds, FailedReads::default(), script).await;
        (started, kept.unwrap())
    }

    /// As [`poll_script`], where "dropped" loses the connection, "unreadable"
    /// is an answer this CLI cannot read, "busy" is a 503 that asks for 120
    /// seconds and a number is that HTTP status.
    async fn poll_failing(
        seconds: u64,
        mut failed: FailedReads,
        script: &[(u64, &'static str)],
    ) -> (Vec<u64>, anyhow::Result<Option<&'static str>>) {
        let read = |answer: &'static str| {
            let (origin, reason) = ("https://proofline.test".to_owned(), answer.to_owned());
            Err(anyhow::Error::from(match answer {
                "dropped" => ApiError::Transport { origin, reason },
                "unreadable" => ApiError::Protocol { origin, reason },
                "busy" => ApiError::Problem {
                    origin,
                    status: 503,
                    detail: reason,
                    code: None,
                    problem_type: None,
                    configuration: None,
                    retry_after: Some(120),
                },
                _ => match answer.parse() {
                    Ok(status) => ApiError::Problem {
                        origin,
                        status,
                        detail: reason,
                        code: None,
                        problem_type: None,
                        configuration: None,
                        retry_after: None,
                    },
                    Err(_) => return Ok(answer),
                },
            }))
        };
        let start = tokio::time::Instant::now();
        let started = Mutex::new(Vec::new());
        let reads = std::cell::Cell::new(0);
        let kept = poll_until(
            start + Duration::from_secs(seconds),
            &mut failed,
            || {
                let (takes, answer) = script[reads.get().min(script.len() - 1)];
                reads.set(reads.get() + 1);
                started.lock().unwrap().push(start.elapsed().as_secs());
                async move {
                    tokio::time::sleep(Duration::from_secs(takes)).await;
                    read(answer)
                }
            },
            |answer: &&str| *answer == "finished",
            |answer: &&str| (*answer).to_owned(),
        )
        .await;
        (started.into_inner().unwrap(), kept)
    }

    // One blip in a long wait is not the review's result, and an answer
    // resets the count: eight reads fail in the second wait, never five in a
    // row.
    #[tokio::test(start_paused = true)]
    async fn a_failed_read_is_read_again_and_an_answer_resets_the_count() {
        for failure in ["dropped", "500", "502", "503", "504"] {
            let script = [(0, "running"), (0, failure), (0, "finished")];
            let (started, kept) = poll_failing(600, FailedReads::default(), &script).await;
            assert_eq!(started, [0, 5, 15], "{failure}");
            assert_eq!(kept.unwrap(), Some("finished"), "{failure}");
        }
        let mut script = Vec::new();
        for _ in 0..2 {
            script.push((0, "running"));
            script.extend(std::iter::repeat_n((0, "502"), 4));
        }
        script.push((0, "finished"));
        let (started, kept) = poll_failing(3_600, FailedReads::default(), &script).await;
        assert_eq!(started.len(), 11);
        assert_eq!(kept.unwrap(), Some("finished"));
    }

    // Five in a row are an outage. A refusal or an answer this CLI cannot
    // read would come back the same, so either ends the wait at once.
    #[tokio::test(start_paused = true)]
    async fn five_failed_reads_in_a_row_or_one_refusal_end_the_wait() {
        for (failure, reads, exit_four) in [
            ("dropped", 6, true),
            ("502", 6, true),
            ("401", 2, false),
            ("403", 2, false),
            ("404", 2, false),
            ("429", 2, false),
            ("unreadable", 2, false),
        ] {
            let script = [(0, "running"), (0, failure)];
            let (started, kept) = poll_failing(3_600, FailedReads::default(), &script).await;
            let error = kept.unwrap_err();
            assert_eq!(started.len(), reads, "{failure}: {error:#}");
            assert_eq!(unavailable(&error), exit_four, "{failure}: {error:#}");
            assert_eq!(
                error.to_string() == "5 reads in a row failed",
                exit_four,
                "{failure}: {error:#}"
            );
        }
    }

    // Until Proofline has answered, a failure may be a wrong --base-url, which
    // is reported at once. After it accepted a review request, it is a blip.
    #[tokio::test(start_paused = true)]
    async fn a_first_read_that_fails_ends_the_wait_unless_proofline_already_answered() {
        let script = [(0, "dropped"), (0, "finished")];
        let (started, kept) = poll_failing(600, FailedReads::default(), &script).await;
        assert_eq!(started, [0]);
        assert!(unavailable(&kept.unwrap_err()));
        let (started, kept) = poll_failing(600, FailedReads::after_an_answer(), &script).await;
        assert_eq!(started, [0, 5]);
        assert_eq!(kept.unwrap(), Some("finished"));
    }

    // Reading sooner than Proofline asked would spend all five reads before it
    // is back.
    #[tokio::test(start_paused = true)]
    async fn a_failed_read_waits_as_long_as_proofline_asked() {
        let script = [(0, "busy"), (0, "busy"), (0, "running"), (0, "finished")];
        let (started, kept) = poll_failing(600, FailedReads::after_an_answer(), &script).await;
        assert_eq!(started, [0, 120, 240, 300]);
        assert_eq!(kept.unwrap(), Some("finished"));
        // The time asked for does not move the deadline.
        let start = tokio::time::Instant::now();
        let script = [(0, "finding"), (0, "busy")];
        let (started, kept) = poll_failing(60, FailedReads::default(), &script).await;
        assert_eq!(started, [0, 5]);
        assert_eq!(kept.unwrap(), Some("finding"));
        assert_eq!(start.elapsed().as_secs(), 60);
    }

    // Failed reads never move the deadline or replace an earlier answer.
    #[tokio::test(start_paused = true)]
    async fn the_deadline_ends_a_failing_wait_with_the_last_answer() {
        let start = tokio::time::Instant::now();
        let script = [(0, "finding"), (0, "502")];
        let (started, kept) = poll_failing(20, FailedReads::default(), &script).await;
        assert_eq!(started, [0, 5, 15]);
        assert_eq!(kept.unwrap(), Some("finding"));
        assert_eq!(start.elapsed().as_secs(), 20);
        // Nothing was ever read, so nothing is claimed about the review.
        let (_, kept) = poll_failing(20, FailedReads::after_an_answer(), &[(0, "502")]).await;
        assert_eq!(kept.unwrap(), None);
    }

    // A read the deadline cuts off leaves the earlier one standing, so a
    // finding that read recorded still decides.
    #[tokio::test(start_paused = true)]
    async fn a_read_the_deadline_cuts_off_keeps_the_earlier_answer() {
        let (started, kept) = poll_script(8, &[(0, "finding"), (10, "later")]).await;
        // The deadline cut off the second read, not the pause before it.
        assert_eq!(started, [0, 5]);
        assert_eq!(kept, Some("finding"));
    }

    // A read that answers before the deadline replaces the earlier one, so a
    // finding first recorded there decides.
    #[tokio::test(start_paused = true)]
    async fn the_deadline_keeps_the_latest_answer() {
        let (started, kept) = poll_script(8, &[(0, "running"), (1, "finding")]).await;
        assert_eq!(started, [0, 5]);
        assert_eq!(kept, Some("finding"));
    }

    #[tokio::test(start_paused = true)]
    async fn polling_waits_longer_after_each_read_and_stops_when_finished() {
        let (started, kept) = poll_script(100, &[(0, "running")]).await;
        assert_eq!(started, [0, 5, 15, 35, 75]);
        assert_eq!(kept, Some("running"));
        let (started, kept) =
            poll_script(100, &[(0, "running"), (0, "running"), (2, "finished")]).await;
        assert_eq!(started, [0, 5, 15]);
        assert_eq!(kept, Some("finished"));
        // No read answered before the deadline.
        let (started, kept) = poll_script(8, &[(9, "late")]).await;
        assert_eq!(started, [0]);
        assert_eq!(kept, None);
    }

    #[test]
    fn time_left_reads_as_a_person_counts() {
        for (seconds, expected) in [
            (0, "expired"),
            (59, "< 1 minute"),
            (60, "in 1 minute"),
            (3599, "in 59 minutes"),
            (3600, "in 1 hour"),
            (3 * 3600 + 59, "in 3 hours"),
            (86_400, "in 1 day"),
            (7 * 86_400 - 1, "in 6 days"),
        ] {
            assert_eq!(time_left(seconds), expected, "{seconds}");
        }
    }

    #[test]
    fn access_summary_names_capabilities_instead_of_scopes() {
        assert_eq!(
            access_summary("reviews:read findings:read reviews:request"),
            "reviews, findings and review requests"
        );
        assert_eq!(
            access_summary(
                "reviews:read findings:read guidance:read reviews:request setup:write org:configure"
            ),
            "reviews, findings, review requests, guidance, setup and organization changes"
        );
        assert_eq!(
            access_summary("scans:request"),
            "whole-repository review requests"
        );
        assert_eq!(
            access_summary("reviews:read findings:read scans:request"),
            "reviews, findings and whole-repository review requests"
        );
        assert_eq!(
            access_summary("reviews:read future:thing"),
            "reviews and future:thing"
        );
    }

    fn report(name: Option<&str>, setup_lines: Vec<String>) -> StatusReport {
        StatusReport {
            signed_in: true,
            console: "https://a.example".to_owned(),
            organization: StatusOrganization {
                id: Uuid::from_u128(1),
                name: name.map(str::to_owned),
            },
            credential: StatusCredential {
                source: "keychain",
                kind: "proofline",
            },
            scopes: Some(vec!["reviews:read".to_owned(), "setup:write".to_owned()]),
            expires_at: Some(device::now() + 6 * 86_400 + 600),
            expired: false,
            server: StatusServer {
                probe: "reviews",
                reachable: true,
                accepted: true,
                http_status: None,
                error: None,
            },
            setup: Some(StatusSetup {
                delegation: Some(StatusDelegation {
                    state: "active",
                    scopes: vec!["setup:write".to_owned()],
                }),
                ..StatusSetup::default()
            }),
            login: "proofline --org 00000000-0000-0000-0000-000000000001 login".to_owned(),
            renew_delegation: delegation_repair(
                "proofline --org 00000000-0000-0000-0000-000000000001 init",
                false,
            ),
            setup_lines,
        }
    }

    #[test]
    fn a_pipe_keeps_the_key_value_status_lines() {
        let gaps = vec![
            "setup delegation: active for setup:write".to_owned(),
            "Organization  Install the GitHub App.  proofline --org 00000000-0000-0000-0000-000000000001 init".to_owned(),
        ];
        let mut piped = report(Some("Acme"), gaps.clone());
        piped.expires_at = Some(device::now() + 90 * 60);
        assert_eq!(
            piped_status_lines(&piped),
            [
                "console: https://a.example",
                "organization: 00000000-0000-0000-0000-000000000001",
                "token: OS keychain",
                "scopes: reviews:read setup:write",
                "expires: in 2 hours",
                "server: accepted the token for reviews",
                &gaps[0],
                &gaps[1],
            ]
        );

        // An expired token and a refused probe both name the scope's sign-in.
        let mut refused = report(None, Vec::new());
        refused.expired = true;
        refused.server.accepted = false;
        refused.server.http_status = Some(401);
        refused.server.error = Some("unauthorized".to_owned());
        let lines = piped_status_lines(&refused);
        assert_eq!(
            lines[4],
            "expires: expired; run `proofline --org 00000000-0000-0000-0000-000000000001 login`"
        );
        assert_eq!(
            lines[5],
            "server: the token is expired, revoked or malformed; run `proofline --org 00000000-0000-0000-0000-000000000001 login`"
        );
        refused.server.http_status = Some(503);
        assert_eq!(piped_status_lines(&refused)[5], "server: unauthorized");

        // `--json` serializes the same report and none of the text views.
        let json = serde_json::to_value(&piped).unwrap();
        assert_eq!(
            json["scopes"],
            serde_json::json!(["reviews:read", "setup:write"])
        );
        assert_eq!(json["organization"]["name"], "Acme");
        for text_only in ["login", "renew_delegation", "setup_lines"] {
            assert!(json.get(text_only).is_none(), "{json}");
        }
    }

    #[test]
    fn status_aligns_the_account_and_puts_gaps_under_a_heading() {
        let gaps = vec![
            "Organization  GITHUB_APP_NOT_INSTALLED".to_owned(),
            "  Install the GitHub App.".to_owned(),
            "    proofline init".to_owned(),
            String::new(),
            "acme/web  CODE_REVIEWS_OFF".to_owned(),
        ];
        assert_eq!(
            status_lines(&report(Some("Acme\u{1b}[2J"), gaps)),
            [
                "Console:       https://a.example",
                "Organization:  Acme\u{fffd}[2J (00000000-0000-0000-0000-000000000001)",
                "Token:         OS keychain",
                "Access:        reviews and setup",
                "Expires:       in 6 days",
                "Server:        accepted the token for reviews",
                "Setup:         delegated for setup",
                "",
                "Setup status:",
                "  Organization  GITHUB_APP_NOT_INSTALLED",
                "    Install the GitHub App.",
                "      proofline init",
                "",
                "  acme/web  CODE_REVIEWS_OFF",
            ]
        );
        // Without a recorded name the ID stands alone, and no gaps add no heading.
        let lines = status_lines(&report(None, Vec::new()));
        assert_eq!(
            lines[1],
            "Organization:  00000000-0000-0000-0000-000000000001"
        );
        assert!(!lines.iter().any(|line| line.starts_with("Setup status")));

        let mut scan = report(None, Vec::new());
        scan.scopes = Some(vec!["scans:request".to_owned()]);
        scan.server.probe = "scans";
        scan.setup = None;
        let lines = status_lines(&scan);
        assert_eq!(
            lines[3],
            "Access:        whole-repository review requests; starting a whole-repository review also requires Scheduled scans private beta admission"
        );
        // The scans probe establishes only the repository-name lookup.
        assert_eq!(
            lines[5],
            "Server:        accepted the token for the repository-name lookup"
        );
        assert_eq!(
            piped_status_lines(&scan).last().unwrap(),
            "server: accepted the token for the repository-name lookup"
        );

        // A mixed sign-in probes reviews but still names the admission.
        scan.scopes = Some(vec!["reviews:read".to_owned(), "scans:request".to_owned()]);
        scan.server.probe = "reviews";
        let lines = status_lines(&scan);
        assert_eq!(
            lines[3],
            "Access:        reviews and whole-repository review requests; starting a whole-repository review also requires Scheduled scans private beta admission"
        );
        assert_eq!(lines[5], "Server:        accepted the token for reviews");
        assert!(
            piped_status_lines(&scan).contains(&"scopes: reviews:read scans:request".to_owned())
        );
    }

    #[test]
    fn sign_in_lines_summarize_access_and_signed_out_names_both_commands() {
        let origin = Origin::parse("https://a.example").unwrap();
        let mut credential = Credential {
            token: SecretString::from("t"),
            organization_id: Uuid::from_u128(1),
            scope: Some(
                "reviews:read findings:read guidance:read reviews:request setup:write org:configure"
                    .to_owned(),
            ),
            expires_at: None,
            source: Source::Keychain,
        };
        assert_eq!(
            signed_in_line(&origin, &credential, true),
            "Signed in to https://a.example for organization 00000000-0000-0000-0000-000000000001. It can use reviews, findings, review requests, guidance, setup and organization changes."
        );
        // Redirected standard error keeps the exact scopes.
        assert_eq!(
            signed_in_line(&origin, &credential, false),
            "Signed in to https://a.example for organization 00000000-0000-0000-0000-000000000001 with reviews:read findings:read guidance:read reviews:request setup:write org:configure."
        );
        credential.scope = Some("scans:request".to_owned());
        assert!(signed_in_line(&origin, &credential, true).ends_with(
            "It can use whole-repository review requests. Starting a whole-repository review also requires Scheduled scans private beta admission."
        ));
        credential.scope = Some("reviews:read scans:request".to_owned());
        assert!(signed_in_line(&origin, &credential, true).ends_with(
            "It can use reviews and whole-repository review requests. Starting a whole-repository review also requires Scheduled scans private beta admission."
        ));
        // Redirected standard error keeps the exact mixed scopes.
        assert_eq!(
            signed_in_line(&origin, &credential, false),
            "Signed in to https://a.example for organization 00000000-0000-0000-0000-000000000001 with reviews:read scans:request."
        );
        let [first, second] = signed_out_lines("proofline", &origin, None, None);
        assert_eq!(first, "Not signed in to https://a.example.");
        assert!(
            second.contains("`proofline --base-url https://a.example init`")
                && second.contains("`proofline --base-url https://a.example login`"),
            "{second}"
        );
        // The default service needs no option, and nothing repeats `--org`.
        let default = Origin::parse("https://proofline.sh").unwrap();
        let [_, second] = signed_out_lines("proofline", &default, None, None);
        assert!(
            second.starts_with("Run `proofline init` to sign in")
                && second.contains("or `proofline login` to sign in"),
            "{second}"
        );
        let [_, second] = signed_out_lines(
            "'/opt/my bin/proofline'",
            &origin,
            Some(Uuid::from_u128(1)),
            Some(std::path::Path::new("/etc/corp certs/root.pem")),
        );
        let prefix = "'/opt/my bin/proofline' --base-url https://a.example --org 00000000-0000-0000-0000-000000000001 --ca-cert '/etc/corp certs/root.pem' ";
        assert!(
            second.contains(&format!("`{prefix}init`"))
                && second.contains(&format!("`{prefix}login`")),
            "{second}"
        );
        assert_eq!(second.matches("--org").count(), 2, "{second}");
    }

    #[test]
    fn status_repairs_replace_an_environment_token_before_signing_in() {
        let mut expired = report(None, Vec::new());
        expired.expired = true;
        expired.server.accepted = false;
        expired.server.http_status = Some(401);
        expired.server.error = Some("unauthorized".to_owned());
        expired.credential.source = "environment";
        expired.renew_delegation = delegation_repair(
            "proofline --org 00000000-0000-0000-0000-000000000001 init",
            true,
        );
        expired.setup = Some(StatusSetup {
            delegation: Some(StatusDelegation {
                state: "ended",
                scopes: vec!["setup:write".to_owned()],
            }),
            ..StatusSetup::default()
        });
        let replace = "PROOFLINE_TOKEN takes precedence over a stored sign-in; replace it with a working token, or unset it and run `proofline --org 00000000-0000-0000-0000-000000000001 login`";
        let lines = status_lines(&expired);
        assert_eq!(lines[4], format!("Expires:       expired; {replace}"));
        assert_eq!(
            lines[5],
            format!("Server:        the token is expired, revoked or malformed; {replace}")
        );
        assert_eq!(
            lines[6],
            "Setup:         delegation ended for setup because the approving browser sign-in ended; review access still works. Unset PROOFLINE_TOKEN, then run `proofline --org 00000000-0000-0000-0000-000000000001 init` and approve it in the browser"
        );
        let piped = piped_status_lines(&expired);
        assert_eq!(piped[4], format!("expires: expired; {replace}"));
        assert_eq!(
            piped[5],
            format!("server: the token is expired, revoked or malformed; {replace}")
        );

        // A stored sign-in renews in place.
        expired.credential.source = "keychain";
        expired.renew_delegation = delegation_repair(
            "proofline --org 00000000-0000-0000-0000-000000000001 init",
            false,
        );
        let lines = status_lines(&expired);
        assert!(lines[4].ends_with(
            "expired; run `proofline --org 00000000-0000-0000-0000-000000000001 login`"
        ));
        assert!(lines[6].ends_with(
            "review access still works. Run `proofline --org 00000000-0000-0000-0000-000000000001 init` and approve it in the browser"
        ));
    }

    #[test]
    fn a_clerk_sign_in_names_the_organization_only_at_a_terminal() {
        let origin = Origin::parse("https://a.example").unwrap();
        let id = Uuid::from_u128(1);
        assert_eq!(
            clerk_signed_in_line(&origin, id, Some("Acme"), false, true),
            "Signed in to https://a.example through Clerk for Acme, with your full access."
        );
        assert_eq!(
            clerk_signed_in_line(&origin, id, None, true, true),
            "Signed in to https://a.example through Clerk for organization 00000000-0000-0000-0000-000000000001, with your full access on the shared MCP resource."
        );
        for name in [Some("Acme"), None] {
            assert_eq!(
                clerk_signed_in_line(&origin, id, name, false, false),
                "Signed in to https://a.example through Clerk for organization 00000000-0000-0000-0000-000000000001 with your full access."
            );
        }
    }

    #[test]
    fn logout_names_the_console_control_for_each_removed_sign_in() {
        use credentials::Removed;
        let origin = Origin::parse("https://a.example").unwrap();
        let proofline = Removed {
            proofline: true,
            clerk: false,
        };
        let clerk = Removed {
            proofline: false,
            clerk: true,
        };
        let both = Removed {
            proofline: true,
            clerk: true,
        };

        // A terminal gets one line naming the console and the control that
        // ends each removed token.
        assert_eq!(
            logout_notes(&origin, proofline, false, true),
            [
                "Signed out of https://a.example. The token stays valid until it expires; to end it sooner, revoke it under Personal tokens in the console."
            ]
        );
        let notes = logout_notes(&origin, clerk, false, true);
        assert_eq!(notes.len(), 1);
        assert!(notes[0].starts_with("Signed out of https://a.example. The Clerk token"));
        assert!(notes[0].contains("disconnect the CLI under Connected apps"));
        assert!(!notes[0].contains("Personal tokens"));
        let notes = logout_notes(&origin, both, true, true);
        assert_eq!(notes.len(), 2);
        assert!(notes[0].contains("Personal tokens") && notes[0].contains("Connected apps"));
        assert_eq!(
            notes[1],
            "PROOFLINE_TOKEN is still set in this shell, so commands still use it."
        );

        // Redirected standard error keeps one line for each removed sign-in.
        assert_eq!(
            logout_notes(&origin, both, false, false),
            [
                "Removed the https://a.example token from this computer. It stays valid until it expires unless you revoke it under Personal tokens in the console.",
                "Removed the https://a.example Clerk sign-in from this computer. Its access token stays valid until it expires unless you disconnect the CLI under Connected apps on each organization's API tokens settings page.",
            ]
        );

        // Nothing was revoked, so no note claims a remote change.
        for terminal in [true, false] {
            for removed in [proofline, clerk, both] {
                let notes = logout_notes(&origin, removed, false, terminal);
                assert!(notes.iter().all(|note| note.contains("valid until")));
            }
        }

        assert_eq!(
            logout_notes(&origin, Removed::default(), true, true),
            [
                "No sign-in for https://a.example is stored on this computer.",
                "PROOFLINE_TOKEN is still set in this shell, so commands still use it.",
            ]
        );
        assert_eq!(
            logout_notes(&origin, Removed::default(), false, false),
            ["No https://a.example token is stored on this computer."]
        );
    }
}
