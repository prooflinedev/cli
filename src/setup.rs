//! Setup from a shell: the hosted setup reads, and the setup instructions.

use std::ffi::OsStr;
use std::io::IsTerminal as _;
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use clap::Subcommand;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    Verdict,
    api::Http,
    credentials::Credential,
    mcp,
    origin::{DEFAULT_ORIGIN, Origin},
    render,
    style::Style,
    text::one_line,
    tools,
};

/// The versioned pointer both coding-agent plugins read from this CLI release.
pub(crate) const GUIDE: &str = include_str!("setup_guide.md");
const STATUS_TOOL: &str = "get_setup_status";
const GITLAB_NEXT: &str =
    "Open or update a merge request in a selected GitLab project with code reviews enabled.";

pub(crate) fn browser_url(
    origin: &Origin,
    organization: Option<&str>,
    org: Option<Uuid>,
) -> url::Url {
    match (organization, org) {
        (Some(name), _) => {
            // The console takes the whole group path as one slug, including subgroups.
            let (provider, slug) = name
                .strip_prefix("gitlab/")
                .map_or(("github", name), |group| ("gitlab", group));
            origin.join(["orgs", provider, slug, "setup"])
        }
        (None, Some(id)) => origin.join(["orgs", "by-id", &id.to_string(), "setup"]),
        (None, None) => origin.join(["orgs"]),
    }
}

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// List setup gaps and the commands that close them.
    Status {
        /// Print the complete hosted setup status as JSON.
        #[arg(long)]
        json: bool,
    },
    /// List the repositories and environments a setup answer may name.
    Candidates {
        /// Keep the candidates whose name matches, 1 to 100 characters.
        #[arg(long)]
        query: Option<String>,
        /// Print the JSON tool result instead of the list. Output that is not
        /// a terminal is always JSON.
        #[arg(long)]
        json: bool,
    },
    /// Print this release's setup brief for a coding agent. Needs no sign-in.
    Guide,
}

impl Command {
    /// The hosted tool and arguments of a read, or `None` for the guide.
    pub(crate) fn request(&self) -> Option<(&'static str, Value)> {
        match self {
            Self::Status { .. } => Some((STATUS_TOOL, json!({}))),
            Self::Candidates { query, .. } => {
                let mut arguments = json!({});
                if let Some(query) = query {
                    arguments["query"] = json!(query);
                }
                Some(("list_setup_candidates", arguments))
            }
            Self::Guide => None,
        }
    }

    /// Prints a read's answer using the same CLI and target for status follow-ups.
    pub(crate) fn print_result(
        &self,
        result: &Value,
        verdict: Verdict,
        prefix: &str,
        organization: Uuid,
        style: Style,
    ) -> anyhow::Result<Verdict> {
        let mut stdout = std::io::stdout().lock();
        let mut stderr = std::io::stderr().lock();
        self.write_result(
            result,
            verdict,
            prefix,
            organization,
            style,
            std::io::stdout().is_terminal(),
            &mut stdout,
            &mut stderr,
        )
    }

    fn write_result(
        &self,
        result: &Value,
        verdict: Verdict,
        prefix: &str,
        organization: Uuid,
        style: Style,
        is_terminal: bool,
        stdout: &mut dyn std::io::Write,
        stderr: &mut dyn std::io::Write,
    ) -> anyhow::Result<Verdict> {
        let wants_json = match self {
            Self::Status { json } => *json,
            Self::Candidates { json, .. } => tools::prints_json(*json, is_terminal),
            Self::Guide => false,
        };
        if verdict != Verdict::Done {
            if wants_json {
                serde_json::to_writer_pretty(&mut *stdout, result)?;
                writeln!(stdout)?;
            } else {
                // `config::call_as` already printed `NOT_AUTHENTICATED`, `NOT_AUTHORIZED`,
                // and `PRIVATE_BETA_REQUIRED` guidance to stderr. Surface other tool errors
                // concisely without dumping the raw MCP envelope to stdout.
                let code = result
                    .pointer("/structuredContent/error/code")
                    .and_then(Value::as_str);
                if !matches!(
                    code,
                    Some("NOT_AUTHENTICATED" | "NOT_AUTHORIZED" | "PRIVATE_BETA_REQUIRED")
                ) && let Some(message) = result
                    .pointer("/structuredContent/error/message")
                    .and_then(Value::as_str)
                {
                    writeln!(stderr, "{}", one_line(message))?;
                }
            }
            return Ok(verdict);
        }
        if let Self::Candidates { query, .. } = self
            && !wants_json
        {
            let lines = render::setup_candidates(result, query.as_deref(), style)?;
            for line in lines {
                writeln!(stdout, "{line}")?;
            }
        } else if matches!(self, Self::Status { json: false })
            && let Some(lines) = status_command_lines(
                status_data(result),
                prefix,
                organization,
                if is_terminal {
                    Layout::Blocks
                } else {
                    Layout::Lines
                },
            )?
        {
            for line in lines {
                writeln!(stdout, "{line}")?;
            }
            let rungs = OptionalRungs::read(status_data(result)).map(|rungs| rungs.lines());
            if let Some(rungs) = rungs.filter(|rungs| !rungs.is_empty()) {
                if is_terminal {
                    writeln!(stdout)?;
                }
                for line in rungs {
                    writeln!(stdout, "{line}")?;
                }
            }
        } else {
            // `--json`, piped candidates, or older servers that omit `gaps` on `Verdict::Done`.
            serde_json::to_writer_pretty(&mut *stdout, result)?;
            writeln!(stdout)?;
        }
        Ok(verdict)
    }
}

/// How a gap list is laid out on standard output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Layout {
    /// One line per gap, for scripts and pipes.
    Lines,
    /// A block per gap, for a person at a terminal.
    Blocks,
}

impl Layout {
    pub(crate) fn for_stdout() -> Self {
        if std::io::stdout().is_terminal() {
            Self::Blocks
        } else {
            Self::Lines
        }
    }
}

/// Read the hosted setup status with `credential`, the sign-in whose active
/// setup delegation `proofline status` just read. No stored MCP sign-in is
/// consulted, so a separate one cannot replace that grant or its organization.
/// The hosted tool authorizes the read again, and its refusal is final.
pub(crate) async fn read_status(http: &Http, credential: &Credential) -> anyhow::Result<Value> {
    let result = mcp::call(http, credential, STATUS_TOOL, json!({})).await?;
    if result.get("isError").and_then(Value::as_bool) == Some(true) {
        anyhow::bail!("the server refused setup status");
    }
    anyhow::ensure!(
        result
            .pointer("/structuredContent/ok")
            .and_then(Value::as_bool)
            == Some(true),
        "the server did not confirm setup status"
    );
    anyhow::ensure!(
        status_data(&result).get("gaps").is_some(),
        "the server returned no setup gap list"
    );
    Ok(result)
}

/// The `data` object of a setup status read, or `null` when it has none.
pub(crate) fn status_data(result: &Value) -> &Value {
    result
        .pointer("/structuredContent/data")
        .unwrap_or(&Value::Null)
}

/// The gaps of a status read's data, after the GitHub repository import when
/// one is running or failed. The server emits no gap for either, so an empty
/// gap list then means "wait" or "relay the failure", never "ready". `None`
/// when an older server sends no gap list. `prefix` starts each printed
/// command, from [`command_prefix`].
pub(crate) fn status_lines(
    status: &Value,
    prefix: &str,
    layout: Layout,
) -> anyhow::Result<Option<Vec<String>>> {
    let Some(gaps) = status.get("gaps") else {
        return Ok(None);
    };
    let access_url = status
        .get(ACCESS_URL_FIELD)
        .and_then(Value::as_str)
        .filter(|url| url.starts_with("https://"));
    let blockers = status
        .get("blockers")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let approval = blockers
        .iter()
        .find(|blocker| blocker["code"] == "GITHUB_APPROVAL_PENDING");
    let pending_gaps = approval.map(|blocker| awaiting_approval(gaps, blocker));
    let mut gaps = gap_lines(
        pending_gaps.as_ref().unwrap_or(gaps),
        access_url,
        prefix,
        layout,
    )?;
    let Some(import) = blockers.iter().find(|blocker| {
        matches!(
            blocker["code"].as_str(),
            Some("GITHUB_IMPORT_RUNNING" | "GITHUB_IMPORT_FAILED")
        )
    }) else {
        return Ok(Some(gaps));
    };
    let failed = import["code"] == "GITHUB_IMPORT_FAILED";
    let state = if failed { "failed" } else { "is running" };
    let mut heading = format!("GitHub repository import {state}");
    if let Some(detail) = import["detail"].as_str() {
        heading = format!("{heading}: {}", one_line(detail));
    }
    let mut lines = vec![heading];
    if let Some(label) = import.pointer("/action/label").and_then(Value::as_str) {
        let mut line = format!("Action  {}", one_line(label));
        let url = import
            .pointer("/action/external_url")
            .and_then(Value::as_str);
        match (url, layout) {
            (Some(url), Layout::Lines) => line = format!("{line}  {}", one_line(url)),
            (Some(url), Layout::Blocks) => {
                lines.push(line);
                line = format!("    {}", one_line(url));
            }
            (None, _) => {}
        }
        lines.push(line);
    } else if !failed {
        lines.push("Read setup status again once the import finishes.".to_owned());
    }
    let no_gaps = status
        .get("gaps")
        .and_then(Value::as_array)
        .is_some_and(Vec::is_empty);
    if !no_gaps {
        if layout == Layout::Blocks {
            lines.push(String::new());
        }
        lines.append(&mut gaps);
    }
    Ok(Some(lines))
}

/// What `proofline setup status` and `proofline status` print: the recorded
/// first-review status, or the browser step that confirms a closed pull
/// request's first review in `organization` ([`first_review_step`]), ahead of
/// [`status_lines`]. When the first-review status appears, omit the empty gap
/// message. `None` when an older server sends no gap list.
pub(crate) fn status_command_lines(
    status: &Value,
    prefix: &str,
    organization: Uuid,
    layout: Layout,
) -> anyhow::Result<Option<Vec<String>>> {
    let Some(mut lines) = status_lines(status, prefix, layout)? else {
        return Ok(None);
    };
    let mut review = first_review_lines(status, prefix, layout);
    if review.is_empty()
        && let FirstReviewStep::Browser(page) = first_review_step(status, organization)
    {
        review = match layout {
            Layout::Lines => vec![format!("First review  {CLOSED_FIRST_REVIEW}.  {page}")],
            Layout::Blocks => vec![
                "First review  not done".to_owned(),
                format!("  {CLOSED_FIRST_REVIEW}:"),
                format!("    {page}"),
            ],
        };
    }
    if let Some(connection) = gitlab_connection(status) {
        review.insert(0, connection.to_owned());
    }
    if review.is_empty() {
        return Ok(Some(lines));
    }
    let no_gaps = status
        .get("gaps")
        .and_then(Value::as_array)
        .is_some_and(Vec::is_empty);
    if !(no_gaps && lines == ["Setup has no gaps."]) {
        if layout == Layout::Blocks {
            review.push(String::new());
        }
        review.append(&mut lines);
    }
    Ok(Some(review))
}

/// The state the status read's `rungs` records for one setup rung.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RungState {
    NotStarted,
    InProgress,
    AttentionRequired,
    Complete,
}

impl RungState {
    fn read(rung: &Value) -> Option<Self> {
        Some(match rung["state"].as_str()? {
            "not_started" => Self::NotStarted,
            "in_progress" => Self::InProgress,
            "attention_required" => Self::AttentionRequired,
            "complete" => Self::Complete,
            _ => return None,
        })
    }
}

/// Rungs 2 to 4 from the status read's `rungs`. Each is `None` when the
/// server omits it or sends a state this release does not know.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct OptionalRungs {
    pub(crate) settings_file: Option<RungState>,
    /// The repository whose `.proofline.yaml` needs attention, by full name.
    pub(crate) attention_repository: Option<String>,
    pub(crate) slack: Option<RungState>,
    pub(crate) cloud_evidence: Option<RungState>,
}

impl OptionalRungs {
    /// `None` when an older server omits `rungs`.
    pub(crate) fn read(status: &Value) -> Option<Self> {
        let rungs = status.get("rungs")?.as_array()?;
        let step = |name: &str| rungs.iter().find(|rung| rung["step"] == name);
        let settings_file = step("settings_file");
        Some(Self {
            settings_file: settings_file.and_then(RungState::read),
            attention_repository: settings_file
                .and_then(|rung| rung.pointer("/attention_repository/full_name"))
                .and_then(Value::as_str)
                .map(one_line),
            slack: step("slack").and_then(RungState::read),
            cloud_evidence: step("cloud_evidence").and_then(RungState::read),
        })
    }

    /// The repository Rung 2's commands name while its file needs attention.
    pub(crate) fn settings_attention(&self) -> Option<&str> {
        match self.settings_file? {
            RungState::AttentionRequired => self.attention_repository.as_deref(),
            _ => None,
        }
    }

    /// Rung 2's state after `Repository YAML: `, naming the repository that
    /// needs attention.
    pub(crate) fn settings_file_state(&self) -> Option<String> {
        Some(match self.settings_file? {
            RungState::AttentionRequired => self.attention_repository.as_ref().map_or_else(
                || "needs attention.".to_owned(),
                |repository| format!("needs attention in {repository}."),
            ),
            state => rung_state(state).to_owned(),
        })
    }

    /// The `setup status` lines for the rungs the server reports.
    fn lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if let Some(state) = self.settings_file_state() {
            lines.push(format!("Rung 2  Repository YAML: {state}"));
        }
        if let Some(state) = self.slack {
            lines.push(format!("Rung 3  Slack: {}", rung_state(state)));
        }
        if let Some(state) = self.cloud_evidence {
            lines.push(format!("Rung 4  Cloud evidence: {}", rung_state(state)));
        }
        lines
    }
}

const fn rung_state(state: RungState) -> &'static str {
    match state {
        RungState::NotStarted => "not started.",
        RungState::InProgress => "in progress.",
        RungState::AttentionRequired => "needs attention.",
        RungState::Complete => "done.",
    }
}

/// Only a recorded GitLab status identifies a GitLab organization. Older
/// servers omit it, as do organizations on other providers.
pub(crate) fn gitlab_connection(status: &Value) -> Option<&'static str> {
    Some(match status["gitlab_connection"].as_str()? {
        "CONNECTED" => "GitLab group connected. Projects selected.",
        "NO_PROJECTS" => "Select projects in your connected GitLab group.",
        "DISCONNECTED" => {
            "Connect your GitLab group and select projects in Settings → Connections."
        }
        _ => "GitLab connection status unknown.",
    })
}

/// The first pull request review the status records, in the setup prompt's
/// order: recorded completion, a running review or retry, then the latest
/// review that failed or ended incomplete with the command that opens it.
/// A stopped review promises the next pull request's review only when the
/// status confirms `code_review` is `ON`, no gap or repository import stands
/// in the way and reviews do not run on deployments only. A server that omits
/// the policy gets no promise. Empty when none applies.
pub(crate) fn first_review_lines(status: &Value, prefix: &str, layout: Layout) -> Vec<String> {
    let gitlab = gitlab_connection(status).is_some();
    let change = if gitlab {
        "merge request"
    } else {
        "pull request"
    };
    if status["first_pull_request_review_complete"] == true {
        return vec![format!("First {change} review complete.")];
    }
    let running = status
        .get("blockers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|blocker| blocker["code"] == "FIRST_REVIEW_RUNNING");
    if let Some(running) = running {
        let detail = running["detail"]
            .as_str()
            .map_or_else(|| format!("Proofline is reviewing a {change}."), one_line);
        let wait = "Read setup status again once the review finishes.";
        return match layout {
            Layout::Lines => vec![format!("First review  {detail}  {wait}")],
            Layout::Blocks => vec![
                "First review  FIRST_REVIEW_RUNNING".to_owned(),
                format!("  {detail}"),
                format!("  {wait}"),
            ],
        };
    }
    let gaps_remain = status
        .get("gaps")
        .and_then(Value::as_array)
        .is_none_or(|gaps| !gaps.is_empty());
    let importing = status
        .get("blockers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|blocker| {
            matches!(
                blocker["code"].as_str(),
                Some("GITHUB_IMPORT_RUNNING" | "GITHUB_IMPORT_FAILED")
            )
        });
    let automatic = status["code_review"] == "ON"
        && !gaps_remain
        && !importing
        && status["deployments_only_reviews"] != true;
    let gitlab_ready = status["gitlab_connection"] == "CONNECTED" && automatic;
    let stopped = &status["stopped_first_review"];
    let (Some(review), Some(outcome)) = (
        stopped["review_id"]
            .as_str()
            .and_then(|id| Uuid::parse_str(id).ok()),
        stopped["outcome"].as_str(),
    ) else {
        if gitlab_ready {
            return vec![GITLAB_NEXT.to_owned()];
        }
        if status["gitlab_connection"] == "CONNECTED" && !gaps_remain {
            return vec![
                "Check automatic merge request reviews in Settings → Review policy.".to_owned(),
            ];
        }
        return Vec::new();
    };
    let mut sentence = match outcome {
        "FAILED" => format!("Proofline could not finish reviewing the first {change}."),
        "INCOMPLETE" => format!("Proofline reviewed the first {change} but could not finish."),
        _ => return Vec::new(),
    };
    if gitlab_ready {
        sentence.push(' ');
        sentence.push_str(GITLAB_NEXT);
    } else if !gitlab && automatic {
        sentence
            .push_str(" It reviews the next pull request in a repository the GitHub App can read.");
    }
    let command = format!("{prefix}findings --review {review}");
    match layout {
        Layout::Lines => vec![format!("First review {review}  {sentence}  {command}")],
        Layout::Blocks => vec![
            format!("First review {review}  {outcome}"),
            format!("  {sentence}"),
            format!("    {command}"),
        ],
    }
}

/// Why no open pull request appears for Rung 1 when only a closed one
/// qualifies. The browser previews that pull request and confirms its review
/// with the person's session; the terminal never requests it.
pub(crate) const CLOSED_FIRST_REVIEW: &str = "No open pull request can take the first review. The First review step in the browser shows a recently closed one and asks you to confirm its review";

/// How a person starts the first review once none is recorded.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum FirstReviewStep {
    /// A GitLab connection, missing repository access or an unfinished
    /// repository import comes first; the gaps name it.
    Blocked,
    /// Only a recently closed pull request qualifies: the console's First
    /// review step for the organization confirms its review.
    Browser(String),
    /// Find an open pull request and request its review.
    Candidates,
}

/// The next first-review step from a status read, for the organization the
/// read was made for. A closed-only candidate leads to the browser when the
/// status carries an HTTPS console address; without one, or from an older
/// server without `first_review_closed_only`, the person looks for an open
/// pull request. Callers ask only when no review is complete, running or
/// stopped.
pub(crate) fn first_review_step(status: &Value, organization: Uuid) -> FirstReviewStep {
    let page = (status["first_review_closed_only"] == true)
        .then(|| first_review_page(status, organization))
        .flatten();
    let needs_repository_access = status["gaps"].as_array().is_some_and(|gaps| {
        gaps.iter().any(|gap| match gap["code"].as_str() {
            Some("GITHUB_APP_NOT_INSTALLED" | "GITHUB_APP_SUSPENDED" | "NO_REPOSITORY_ACCESS") => {
                true
            }
            // These gaps also have GitHub actions, but can coexist with an
            // open candidate in a repository the App still reaches.
            Some("GITHUB_PERMISSIONS_PENDING" | "REPOSITORY_ACCESS_LOST") => page.is_some(),
            _ => false,
        })
    });
    let import_unfinished = status["blockers"].as_array().is_some_and(|blockers| {
        blockers.iter().any(|blocker| {
            matches!(
                blocker["code"].as_str(),
                Some("GITHUB_IMPORT_RUNNING" | "GITHUB_IMPORT_FAILED")
            )
        })
    });
    if gitlab_connection(status).is_some() || needs_repository_access || import_unfinished {
        FirstReviewStep::Blocked
    } else if let Some(page) = page {
        FirstReviewStep::Browser(page)
    } else {
        FirstReviewStep::Candidates
    }
}

/// The console's First review step for the organization, on the origin of
/// the status read's console address. None when that address is missing, not
/// HTTPS or not a URL.
fn first_review_page(status: &Value, organization: Uuid) -> Option<String> {
    let console = status["console_url"]
        .as_str()
        .filter(|address| address.starts_with("https://"))
        .and_then(|address| url::Url::parse(address).ok())?;
    Some(format!(
        "{}/orgs/by-id/{organization}/setup?step=review",
        console.origin().ascii_serialization()
    ))
}

/// The gaps with the missing-App gap turned into the owner's step while a
/// GitHub App request waits for approval. The status keeps reporting the
/// missing App until an owner approves, and running `proofline init` again
/// does not replace the request (#64369). The recorded request address, HTTPS
/// only, takes the command's place; without one the gap names the owner's
/// action alone.
fn awaiting_approval(gaps: &Value, approval: &Value) -> Value {
    let request = approval
        .pointer("/action/external_url")
        .and_then(Value::as_str)
        .filter(|address| address.starts_with("https://"));
    let mut gaps = gaps.clone();
    for gap in gaps.as_array_mut().into_iter().flatten() {
        if gap["code"] != "GITHUB_APP_NOT_INSTALLED" {
            continue;
        }
        gap["sentence"] = json!(
            "A GitHub organization owner must approve the existing GitHub App request. Installing it again does not replace that approval."
        );
        gap["command"] = json!(
            request.unwrap_or("Ask a GitHub organization owner to approve the request on GitHub.")
        );
    }
    gaps
}

/// The start of a printed command, `proofline ` with the global options that
/// make it reach the same service and organization when it runs from the same
/// shell: `--base-url` when `origin` is not the default service, and `--org`
/// when `organization` is given. Pass `None` for what the environment or a
/// stored sign-in already selects. The prefix carries no credential.
pub(crate) fn command_prefix(origin: Option<&Origin>, organization: Option<Uuid>) -> String {
    program_prefix("proofline", origin, organization, None)
}

/// The root bundle a printed command names with `--ca-cert`: the one given on
/// the command line, as an absolute path so a command run from a repository
/// checkout still finds it. None when no bundle was given or
/// `PROOFLINE_CA_CERT` selects the same file, which a command run from the
/// same shell reads again.
pub(crate) fn explicit_ca_cert(
    given: Option<&Path>,
    environment: Option<&OsStr>,
) -> Option<PathBuf> {
    let given = given?;
    if environment.is_some_and(|selected| Path::new(selected) == given) {
        return None;
    }
    Some(std::path::absolute(given).unwrap_or_else(|_| given.to_owned()))
}

/// [`command_prefix`] started by `program`, a shell word that runs this CLI,
/// such as its quoted full path when `proofline` on `PATH` is another binary,
/// and ending with `--ca-cert` when `ca_cert` names a root bundle the
/// environment does not already select. The option names the file and
/// carries none of its contents.
pub(crate) fn program_prefix(
    program: &str,
    origin: Option<&Origin>,
    organization: Option<Uuid>,
    ca_cert: Option<&Path>,
) -> String {
    let mut parts = vec![program.to_owned()];
    if let Some(origin) = origin.map(Origin::as_key)
        && origin != DEFAULT_ORIGIN
    {
        // An origin is ASCII; quote one that a shell would not read literally,
        // such as an IPv6 host in brackets.
        let literal = origin
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'/' | b'.' | b'-'));
        parts.push("--base-url".to_owned());
        parts.push(if literal {
            origin
        } else {
            format!("'{}'", origin.replace('\'', r"'\''"))
        });
    }
    if let Some(organization) = organization {
        parts.extend(["--org".to_owned(), organization.to_string()]);
    }
    if let Some(ca_cert) = ca_cert {
        parts.extend(["--ca-cert".to_owned(), path_word(ca_cert)]);
    }
    parts.push(String::new());
    parts.join(" ")
}

/// `path` as one shell word: double-quoted for PowerShell on Windows, and
/// elsewhere bare when every byte is literal to a POSIX shell and otherwise
/// single-quoted, with each single quote closed, escaped and reopened.
pub(crate) fn path_word(path: &Path) -> String {
    let path = path.to_string_lossy();
    if cfg!(windows) {
        format!("\"{path}\"")
    } else if path
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'-' | b'_'))
    {
        path.into_owned()
    } else {
        format!("'{}'", path.replace('\'', r"'\''"))
    }
}

/// Each gap's scope, sentence and closing command, or the empty-set line for
/// a confirmed empty list. [`Layout::Lines`] puts a gap on one line;
/// [`Layout::Blocks`] puts the scope and gap code on the item line, the
/// sentence below it and the command on its own indented line. A command
/// that reads the organization starts with `prefix`, from [`command_prefix`].
pub(crate) fn gap_list_lines(
    gaps: &Value,
    prefix: &str,
    layout: Layout,
) -> anyhow::Result<Vec<String>> {
    gap_lines(gaps, None, prefix, layout)
}

/// The status field that holds the GitHub App installation settings address.
/// The server sentences of the gaps a GitHub organization owner closes name
/// this field where the address belongs.
const ACCESS_URL_FIELD: &str = "github_repository_access_url";

/// A server gap command that reads the organization, so it takes the
/// sign-in's prefix. The server fills a repository gap's `OWNER/REPO` with the
/// repository's full name when that name is one shell word.
fn reads_the_organization(command: &str) -> bool {
    matches!(
        command,
        "proofline init"
            | "proofline setup status --json"
            | "proofline doctor --status"
            | "proofline config get"
            | "proofline config get --repo OWNER/REPO"
    ) || command
        .strip_prefix("proofline config get --repo ")
        .is_some_and(is_shell_word)
}

/// A repository full name that a shell reads as one literal argument.
fn is_shell_word(full_name: &str) -> bool {
    full_name.contains('/')
        && !full_name.starts_with('-')
        && full_name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'_' | b'.'))
}

/// [`gap_list_lines`], with the field name in each sentence replaced by
/// `access_url` when the same read carries the address.
fn gap_lines(
    gaps: &Value,
    access_url: Option<&str>,
    prefix: &str,
    layout: Layout,
) -> anyhow::Result<Vec<String>> {
    let gaps = Vec::<Gap>::deserialize(gaps).context("could not read setup gaps")?;
    if gaps.is_empty() {
        return Ok(vec!["Setup has no gaps.".to_owned()]);
    }
    let mut lines = Vec::new();
    for gap in gaps {
        let mut command = if reads_the_organization(&gap.command) {
            gap.command.replacen("proofline ", prefix, 1)
        } else {
            gap.command
        };
        let scope = match gap.scope {
            Scope::Organization => "Organization".to_owned(),
            Scope::Repository { full_name } => {
                // Only insert a name that will be one literal shell argument.
                if command.contains("OWNER/REPO") && is_shell_word(&full_name) {
                    command = command.replace("OWNER/REPO", &full_name);
                }
                one_line(&full_name)
            }
        };
        let sentence = match access_url {
            Some(url) => gap.sentence.replace(ACCESS_URL_FIELD, url),
            None => gap.sentence,
        };
        let (sentence, command) = (one_line(&sentence), one_line(&command));
        match layout {
            Layout::Lines => lines.push(format!("{scope}  {sentence}  {command}")),
            Layout::Blocks => {
                if !lines.is_empty() {
                    lines.push(String::new());
                }
                lines.push(match &gap.code {
                    Some(code) => format!("{scope}  {}", one_line(code)),
                    None => scope,
                });
                lines.push(format!("  {sentence}"));
                lines.push(format!("    {command}"));
            }
        }
    }
    Ok(lines)
}

#[derive(Deserialize)]
struct Gap {
    code: Option<String>,
    scope: Scope,
    sentence: String,
    command: String,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Scope {
    Organization,
    Repository { full_name: String },
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;

    use serde_json::json;
    use uuid::Uuid;

    use super::{
        CLOSED_FIRST_REVIEW, DEFAULT_ORIGIN, FirstReviewStep, GUIDE, Layout, Origin, browser_url,
        command_prefix, first_review_step, gap_list_lines, status_command_lines, status_data,
        status_lines,
    };
    use crate::Cli;

    const ORG: Uuid = Uuid::from_u128(1);

    #[test]
    fn browser_setup_keeps_the_organization_in_one_path_segment() {
        let origin = Origin::parse("https://console.enterprise.example").unwrap();
        for (name, expected) in [
            ("acme", "/orgs/github/acme/setup"),
            ("gitlab/team", "/orgs/gitlab/team/setup"),
            ("gitlab/team/cloud", "/orgs/gitlab/team%2Fcloud/setup"),
            ("gitlab/team/a?b#c", "/orgs/gitlab/team%2Fa%3Fb%23c/setup"),
        ] {
            assert_eq!(browser_url(&origin, Some(name), None).path(), expected);
        }
        assert_eq!(
            browser_url(&origin, None, Some(ORG)).as_str(),
            format!("https://console.enterprise.example/orgs/by-id/{ORG}/setup")
        );
        assert_eq!(browser_url(&origin, None, None).path(), "/orgs");
    }

    #[test]
    fn gitlab_readiness_requires_a_connection_and_review_policy() {
        let mut status =
            json!({"gaps":[],"blockers":[],"code_review":"ON","gitlab_connection":"DISCONNECTED"});
        let lines = |status: &serde_json::Value| {
            status_command_lines(status, "proofline ", ORG, Layout::Lines)
                .unwrap()
                .unwrap()
                .join(" ")
        };
        assert!(lines(&status).contains("Connect your GitLab group"));
        assert!(!lines(&status).contains("Open or update"));
        status["gitlab_connection"] = json!("CONNECTED");
        assert!(lines(&status).contains("merge request"));
        assert!(!lines(&status).contains("GitHub"));
        status["deployments_only_reviews"] = json!(true);
        assert!(!lines(&status).contains("Open or update"));
        status["first_pull_request_review_complete"] = json!(true);
        assert!(lines(&status).contains("First merge request review complete."));
    }

    /// #82589: a closed-only first review names the organization's browser
    /// step at a terminal and through a pipe, on the console origin's host.
    #[test]
    fn a_closed_first_review_names_the_organizations_browser_step() {
        let other = Uuid::from_u128(2);
        let status = |console: serde_json::Value| {
            json!({"gaps": [], "blockers": [], "first_pull_request_review_complete": false,
                   "first_review_closed_only": true, "console_url": console})
        };
        let custom = status(json!(
            "https://console.enterprise.example:8443/orgs/github/acme?x=1"
        ));
        let page =
            format!("https://console.enterprise.example:8443/orgs/by-id/{other}/setup?step=review");
        assert_eq!(
            status_command_lines(&custom, "proofline ", other, Layout::Blocks)
                .unwrap()
                .unwrap(),
            [
                "First review  not done".to_owned(),
                format!("  {CLOSED_FIRST_REVIEW}:"),
                format!("    {page}"),
            ]
        );
        assert_eq!(
            status_command_lines(&custom, "proofline ", other, Layout::Lines)
                .unwrap()
                .unwrap(),
            [format!("First review  {CLOSED_FIRST_REVIEW}.  {page}")]
        );
        assert_eq!(
            first_review_step(&custom, ORG),
            FirstReviewStep::Browser(format!(
                "https://console.enterprise.example:8443/orgs/by-id/{ORG}/setup?step=review"
            ))
        );
        assert!(!CLOSED_FIRST_REVIEW.contains("proofline "));
        // Without a usable HTTPS console address, or from an older server,
        // the person looks for an open pull request instead.
        for console in [
            json!("http://console.example/orgs/github/acme"),
            json!("https://"),
            json!("not a url"),
            json!(null),
        ] {
            assert_eq!(
                first_review_step(&status(console.clone()), ORG),
                FirstReviewStep::Candidates
            );
            assert_eq!(
                status_command_lines(&status(console), "proofline ", ORG, Layout::Lines)
                    .unwrap()
                    .unwrap(),
                ["Setup has no gaps."]
            );
        }
        let mut old = status(json!("https://console.example"));
        old.as_object_mut()
            .unwrap()
            .remove("first_review_closed_only");
        assert_eq!(first_review_step(&old, ORG), FirstReviewStep::Candidates);
        // Repository access, an unfinished import and GitLab come first.
        for code in [
            "NO_REPOSITORY_ACCESS",
            "GITHUB_PERMISSIONS_PENDING",
            "REPOSITORY_ACCESS_LOST",
        ] {
            let mut blocked = status(json!("https://console.example"));
            blocked["gaps"] = json!([{"code": code, "scope": {"kind": "organization"},
                                      "sentence": "Grant access.", "command": "proofline init"}]);
            assert_eq!(first_review_step(&blocked, ORG), FirstReviewStep::Blocked);
            let lines = status_command_lines(&blocked, "proofline ", ORG, Layout::Lines)
                .unwrap()
                .unwrap();
            assert!(!lines.join(" ").contains("browser"), "{lines:?}");
        }
        let mut importing = status(json!("https://console.example"));
        importing["blockers"] = json!([{"code": "GITHUB_IMPORT_RUNNING"}]);
        assert_eq!(first_review_step(&importing, ORG), FirstReviewStep::Blocked);
        let mut gitlab = status(json!("https://console.example"));
        gitlab["gitlab_connection"] = json!("DISCONNECTED");
        assert_eq!(first_review_step(&gitlab, ORG), FirstReviewStep::Blocked);
        // A recorded review keeps its place.
        let mut complete = status(json!("https://console.example"));
        complete["first_pull_request_review_complete"] = json!(true);
        assert_eq!(
            status_command_lines(&complete, "proofline ", ORG, Layout::Lines)
                .unwrap()
                .unwrap(),
            ["First pull request review complete."]
        );
    }

    #[test]
    fn a_terminal_puts_the_stopped_first_review_in_a_block_above_the_gaps() {
        let review = Uuid::from_u128(9);
        let status = json!({
            "gaps":[{"code":"CODE_REVIEWS_OFF", "scope":{"kind":"organization"},
                     "sentence":"Enable code reviews.", "command":"proofline config get"}],
            "blockers":[], "first_pull_request_review_complete":false,
            "stopped_first_review":{"review_id":review, "outcome":"FAILED"},
        });
        let lines = status_command_lines(&status, "proofline ", ORG, Layout::Blocks)
            .unwrap()
            .unwrap();
        assert_eq!(
            lines,
            [
                format!("First review {review}  FAILED"),
                "  Proofline could not finish reviewing the first pull request.".to_owned(),
                format!("    proofline findings --review {review}"),
                String::new(),
                "Organization  CODE_REVIEWS_OFF".to_owned(),
                "  Enable code reviews.".to_owned(),
                "    proofline config get".to_owned(),
            ]
        );
    }

    #[test]
    fn a_stopped_first_review_promises_the_next_only_while_code_review_is_on() {
        let review = Uuid::from_u128(9);
        let sentence = "Proofline could not finish reviewing the first pull request.";
        let next = " It reviews the next pull request in a repository the GitHub App can read.";
        let command = format!("proofline --org {ORG} findings --review {review}");
        let prefix = command_prefix(None, Some(ORG));
        for (policy, promise) in [(Some("ON"), next), (Some("OFF"), ""), (None, "")] {
            let mut status = json!({
                "gaps":[], "blockers":[], "first_pull_request_review_complete":false,
                "stopped_first_review":{"review_id":review, "outcome":"FAILED"},
            });
            if let Some(policy) = policy {
                status["code_review"] = json!(policy);
            }
            let lines = |layout| {
                status_command_lines(&status, &prefix, ORG, layout)
                    .unwrap()
                    .unwrap()
            };
            assert_eq!(
                lines(Layout::Blocks),
                [
                    format!("First review {review}  FAILED"),
                    format!("  {sentence}{promise}"),
                    format!("    {command}"),
                ],
                "{policy:?}"
            );
            assert_eq!(
                lines(Layout::Lines),
                [format!(
                    "First review {review}  {sentence}{promise}  {command}"
                )],
                "{policy:?}"
            );
        }
    }

    #[test]
    fn copied_commands_name_only_a_service_other_than_the_default() {
        let default = Origin::parse(DEFAULT_ORIGIN).unwrap();
        assert_eq!(
            command_prefix(Some(&default), Some(ORG)),
            format!("proofline --org {ORG} ")
        );
        assert_eq!(command_prefix(Some(&default), None), "proofline ");
        let development = Origin::parse("https://dev.example").unwrap();
        assert_eq!(
            command_prefix(Some(&development), None),
            "proofline --base-url https://dev.example "
        );
    }

    fn gaps() -> serde_json::Value {
        json!([
            {"code":"GITHUB_APP_NOT_INSTALLED", "scope":{"kind":"organization"},
             "sentence":"Install the GitHub App.", "command":"proofline init"},
            {"code":"CODE_REVIEWS_OFF",
             "scope":{"kind":"repository","full_name":"acme/web"},
             "sentence":"Enable code reviews.", "command":"proofline config get --repo OWNER/REPO"}
        ])
    }

    #[test]
    fn a_terminal_gets_a_block_per_gap_and_a_pipe_one_line() {
        assert_eq!(
            gap_list_lines(&gaps(), "proofline ", Layout::Blocks).unwrap(),
            [
                "Organization  GITHUB_APP_NOT_INSTALLED",
                "  Install the GitHub App.",
                "    proofline init",
                "",
                "acme/web  CODE_REVIEWS_OFF",
                "  Enable code reviews.",
                "    proofline config get --repo acme/web",
            ]
        );
        assert_eq!(
            gap_list_lines(&gaps(), "proofline ", Layout::Lines).unwrap(),
            [
                "Organization  Install the GitHub App.  proofline init",
                "acme/web  Enable code reviews.  proofline config get --repo acme/web",
            ]
        );
    }

    #[test]
    fn copied_commands_name_the_organization_only_when_the_sign_in_does_not() {
        let org = ORG.to_string();
        for layout in [Layout::Lines, Layout::Blocks] {
            let named = gap_list_lines(&gaps(), &command_prefix(None, Some(ORG)), layout).unwrap();
            assert!(
                named
                    .iter()
                    .any(|line| line.ends_with(&format!("proofline --org {org} init"))),
                "{named:?}"
            );
            let stored = gap_list_lines(&gaps(), "proofline ", layout).unwrap();
            assert!(
                !stored.iter().any(|line| line.contains("--org")),
                "{stored:?}"
            );
        }
        // A gap without a code still gets its scope line.
        let uncoded = json!([{"scope":{"kind":"organization"},
            "sentence":"Install the GitHub App.", "command":"proofline init"}]);
        assert_eq!(
            gap_list_lines(&uncoded, "proofline ", Layout::Blocks).unwrap()[0],
            "Organization"
        );
    }

    /// A server that fills `OWNER/REPO` itself prints the same lines as one
    /// that sends the placeholder, including the sign-in's prefix. A command
    /// with more than one repository word is not a known command.
    #[test]
    fn a_filled_repository_command_prints_like_the_placeholder() {
        let prefix = command_prefix(None, Some(ORG));
        let mut filled = gaps();
        for (full_name, command) in [
            ("acme/web", "proofline config get --repo acme/web"),
            (
                "group/sub/tools",
                "proofline config get --repo group/sub/tools",
            ),
        ] {
            filled[1]["scope"]["full_name"] = json!(full_name);
            filled[1]["command"] = json!(command);
            let mut placeholder = filled.clone();
            placeholder[1]["command"] = json!("proofline config get --repo OWNER/REPO");
            for layout in [Layout::Lines, Layout::Blocks] {
                let lines = gap_list_lines(&filled, &prefix, layout).unwrap();
                assert_eq!(
                    lines,
                    gap_list_lines(&placeholder, &prefix, layout).unwrap()
                );
                assert!(
                    lines.iter().any(|line| line.ends_with(&format!(
                        "proofline --org {ORG} config get --repo {full_name}"
                    ))),
                    "{lines:?}"
                );
            }
        }
        filled[1]["command"] = json!("proofline config get --repo acme/web --json");
        let lines = gap_list_lines(&filled, &prefix, Layout::Lines).unwrap();
        assert!(!lines[1].contains("--org"), "{lines:?}");
    }

    #[test]
    fn a_block_layout_puts_the_import_link_on_its_own_line() {
        let result = json!({"structuredContent": {"data": {
            "gaps": gaps(),
            "blockers": [{"code":"GITHUB_IMPORT_FAILED", "detail":"GitHub refused.",
                "action":{"label":"Retry the import", "external_url":"https://a.example/retry"}}],
        }}});
        let lines = status_lines(status_data(&result), "proofline ", Layout::Blocks)
            .unwrap()
            .unwrap();
        assert_eq!(
            lines[..4],
            [
                "GitHub repository import failed: GitHub refused.",
                "Action  Retry the import",
                "    https://a.example/retry",
                "",
            ]
        );
        let lines = status_lines(status_data(&result), "proofline ", Layout::Lines)
            .unwrap()
            .unwrap();
        assert_eq!(
            lines[1],
            "Action  Retry the import  https://a.example/retry"
        );
    }

    #[test]
    fn owner_gaps_print_the_installation_settings_address_from_the_same_read() {
        let gaps = json!(["GITHUB_APP_SUSPENDED", "GITHUB_PERMISSIONS_PENDING",
            "NO_REPOSITORY_ACCESS", "REPOSITORY_ACCESS_LOST"].map(|code| json!({
            "code": code, "scope": {"kind": "organization"}, "command": "proofline setup status",
            "sentence": "An owner fixes it in the installation settings at github_repository_access_url.",
        })));
        let url = "https://github.com/organizations/acme/settings/installations/42";
        let read = |address: &str| {
            let data = json!({"gaps": gaps, "github_repository_access_url": address});
            status_lines(&data, "proofline ", Layout::Blocks)
                .unwrap()
                .unwrap()
        };
        let lines = read(url);
        let sentences: Vec<_> = lines
            .iter()
            .filter(|line| line.contains("settings at"))
            .collect();
        assert_eq!(sentences.len(), 4, "{lines:?}");
        for line in sentences {
            assert_eq!(
                line,
                &format!("  An owner fixes it in the installation settings at {url}.")
            );
        }
        // Only an HTTPS address replaces the field name.
        assert!(
            read("javascript:alert(1)")
                .iter()
                .any(|line| line.ends_with("settings at github_repository_access_url.")),
        );
    }

    #[test]
    fn a_pending_app_request_shows_the_owner_step_in_both_layouts() {
        let pending = |action: serde_json::Value| {
            json!({"structuredContent": {"data": {
                "gaps": gaps(),
                "blockers": [{"code":"GITHUB_APPROVAL_PENDING", "action": action}],
            }}})
        };
        let sentence = "A GitHub organization owner must approve the existing GitHub App request. \
                        Installing it again does not replace that approval.";
        let linked = pending(json!({"external_url":"https://github.com/requests/1"}));
        let lines = status_lines(status_data(&linked), "proofline ", Layout::Blocks)
            .unwrap()
            .unwrap();
        assert_eq!(
            lines[..3],
            [
                "Organization  GITHUB_APP_NOT_INSTALLED".to_owned(),
                format!("  {sentence}"),
                "    https://github.com/requests/1".to_owned(),
            ]
        );
        assert_eq!(lines[4], "acme/web  CODE_REVIEWS_OFF");
        // A non-HTTPS address is never printed; the owner's action stands alone.
        let unsafe_link = pending(json!({"external_url":"javascript:alert(1)"}));
        let lines = status_lines(status_data(&unsafe_link), "proofline ", Layout::Lines)
            .unwrap()
            .unwrap();
        assert_eq!(
            lines,
            [
                format!(
                    "Organization  {sentence}  Ask a GitHub organization owner to approve the request on GitHub."
                ),
                "acme/web  Enable code reviews.  proofline config get --repo acme/web".to_owned(),
            ]
        );
    }

    #[test]
    fn setup_brief_commands_are_available_in_this_release() {
        let (_, reference) = GUIDE
            .split_once("| Need | Hosted tool | Command |\n")
            .expect("the pointer maps each hosted tool to its command");
        assert!(GUIDE.lines().any(|line| {
            line.strip_prefix("Brief version ")
                .and_then(|version| version.parse::<u32>().ok())
                .is_some_and(|version| version > 0)
        }));
        let mut rows = reference
            .lines()
            .take_while(|line| line.starts_with('|'))
            .filter_map(|line| line.split_once(" | `").map(|(_, row)| row))
            .peekable();
        assert!(rows.peek().is_some(), "the command reference is empty");
        for row in rows {
            let (tool, example) = row.split_once("` | `").unwrap();
            let example = example.strip_suffix("` |").unwrap();
            assert!(example.starts_with("proofline "), "{example}");
            let args = example.split_ascii_whitespace().map(|arg| match arg {
                "REPOSITORY_ID" | "APPROVAL_ID" | "CHANGE_ID" | "REVIEW_ID" | "ENVIRONMENT_ID" => {
                    "00000000-0000-0000-0000-000000000003"
                }
                other => other,
            });
            let cli =
                Cli::try_parse_from(args).unwrap_or_else(|error| panic!("{example}: {error}"));
            if let crate::Command::Setup {
                command: Some(setup),
                ..
            } = cli.command
            {
                assert_eq!(setup.request().map(|(name, _)| name), Some(tool));
            }
        }
    }

    #[test]
    fn human_mode_error_omits_raw_mcp_json_while_json_and_legacy_done_keep_it() {
        use super::{Command, Value, Verdict};
        let plain = crate::style::Color::Never.stdout();

        let error_envelope = json!({
            "isError": true,
            "content": [{"type": "text", "text": "raw"}],
            "structuredContent": {
                "ok": false,
                "error": {
                    "code": "NOT_AUTHENTICATED",
                    "message": "The browser sign-in ended.",
                    "retryable": false
                }
            }
        });

        // Human `setup status` on NOT_AUTHENTICATED writes no raw MCP JSON to stdout.
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let verdict = Command::Status { json: false }
            .write_result(
                &error_envelope,
                Verdict::Blocked,
                "proofline ",
                ORG,
                plain,
                true,
                &mut out,
                &mut err,
            )
            .unwrap();
        assert_eq!(verdict, Verdict::Blocked);
        assert!(
            out.is_empty(),
            "unexpected stdout: {}",
            String::from_utf8_lossy(&out)
        );
        assert!(
            err.is_empty(),
            "NOT_AUTHENTICATED already printed by call_as"
        );

        // Human `setup status` on other error codes surfaces the one-line message on stderr only.
        let other_error = json!({
            "isError": true,
            "structuredContent": {
                "ok": false,
                "error": {"code": "INTERNAL_ERROR", "message": "Backend\nunavailable."}
            }
        });
        let (mut out, mut err) = (Vec::new(), Vec::new());
        Command::Status { json: false }
            .write_result(
                &other_error,
                Verdict::Blocked,
                "proofline ",
                ORG,
                plain,
                false,
                &mut out,
                &mut err,
            )
            .unwrap();
        assert!(out.is_empty());
        assert_eq!(String::from_utf8_lossy(&err), "Backend unavailable.\n");

        // `--json` still prints the full MCP JSON envelope on error.
        let (mut out, mut err) = (Vec::new(), Vec::new());
        Command::Status { json: true }
            .write_result(
                &error_envelope,
                Verdict::Blocked,
                "proofline ",
                ORG,
                plain,
                true,
                &mut out,
                &mut err,
            )
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&out).unwrap(),
            error_envelope
        );
        assert!(err.is_empty());

        // Older server omitting `gaps` on Verdict::Done still falls back to JSON.
        let legacy_done = json!({"structuredContent": {"ok": true, "data": {"ready": true}}});
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let verdict = Command::Status { json: false }
            .write_result(
                &legacy_done,
                Verdict::Done,
                "proofline ",
                ORG,
                plain,
                true,
                &mut out,
                &mut err,
            )
            .unwrap();
        assert_eq!(verdict, Verdict::Done);
        assert_eq!(serde_json::from_slice::<Value>(&out).unwrap(), legacy_done);
        assert!(err.is_empty());
    }

    /// Snapshots of `setup status` for each reported rung state and for a
    /// server that omits `rungs`, at a terminal and through a pipe.
    #[test]
    fn setup_status_prints_the_optional_rung_states() {
        use super::Command;
        use crate::Verdict;
        use serde_json::Value;

        let print = |rungs: Option<Value>, is_terminal: bool| {
            let mut data = json!({"gaps": [], "blockers": []});
            if let Some(rungs) = rungs {
                data["rungs"] = rungs;
            }
            let result = json!({"structuredContent": {"ok": true, "data": data}});
            let (mut out, mut err) = (Vec::new(), Vec::new());
            Command::Status { json: false }
                .write_result(
                    &result,
                    Verdict::Done,
                    "proofline ",
                    ORG,
                    crate::style::Color::Never.stdout(),
                    is_terminal,
                    &mut out,
                    &mut err,
                )
                .unwrap();
            assert!(err.is_empty());
            String::from_utf8(out).unwrap()
        };
        let rungs = |settings: &str, slack: &str, cloud: &str| {
            let mut settings_file = json!({"rung": 2, "step": "settings_file", "state": settings});
            if settings == "attention_required" {
                settings_file["attention_repository"] = json!({"id": Uuid::from_u128(9),
                    "name": "api", "full_name": "acme/api", "source_provider": "gitlab"});
            }
            json!([
                {"rung": 0, "step": "sign_in", "state": "complete"},
                {"rung": 1, "step": "first_review", "state": "not_started"},
                settings_file,
                {"rung": 3, "step": "slack", "state": slack},
                {"rung": 4, "step": "cloud_evidence", "state": cloud},
            ])
        };

        assert_eq!(print(None, true), "Setup has no gaps.\n");
        assert_eq!(
            print(
                Some(rungs("not_started", "not_started", "not_started")),
                false
            ),
            "Setup has no gaps.\n\
             Rung 2  Repository YAML: not started.\n\
             Rung 3  Slack: not started.\n\
             Rung 4  Cloud evidence: not started.\n"
        );
        assert_eq!(
            print(
                Some(rungs("attention_required", "not_started", "in_progress")),
                true
            ),
            "Setup has no gaps.\n\
             \n\
             Rung 2  Repository YAML: needs attention in acme/api.\n\
             Rung 3  Slack: not started.\n\
             Rung 4  Cloud evidence: in progress.\n"
        );
        assert_eq!(
            print(Some(rungs("complete", "complete", "complete")), false),
            "Setup has no gaps.\n\
             Rung 2  Repository YAML: done.\n\
             Rung 3  Slack: done.\n\
             Rung 4  Cloud evidence: done.\n"
        );
        // A file that needs attention in a repository the read no longer names.
        let mut unnamed = rungs("attention_required", "complete", "complete");
        unnamed[2]
            .as_object_mut()
            .unwrap()
            .remove("attention_repository");
        assert!(
            print(Some(unnamed), false).contains("Rung 2  Repository YAML: needs attention.\n")
        );
    }
}
