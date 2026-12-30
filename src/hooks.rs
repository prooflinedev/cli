//! Git hooks that review a commit or a push as it leaves the checkout.
//! `hooks install` writes one small script per hook. Git runs it, and it calls
//! `hook run`, which reviews exactly what the commit or push adds and applies
//! the developer's exit policy. A review that did not complete is printed as
//! not reviewed, never as clean.

use std::collections::VecDeque;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, bail};
use clap::{Args, Subcommand, ValueEnum};
use secrecy::SecretString;
use tokio::io::AsyncReadExt as _;
use url::Url;
use uuid::Uuid;

use crate::api::{Api, Http};
use crate::git::{self, LocalChanges, LocalSelection};
use crate::model::{
    Assessment, CodeAssessment, Finding, PatchReviewRequest, ReviewDetail, TriggerSource,
};
use crate::origin::Origin;
use crate::outcome::{self, Outcome};
use crate::progress;
use crate::render::location;
use crate::severity::Severity;
use crate::text::one_line;
use crate::{RepositoryArgs, Verdict, connect, connected_repository, preflight, say};

/// Identifies a script this CLI wrote. Uninstall removes a hook only when its
/// whole text is the script this version writes, so an edited hook stays.
const MARKER: &str =
    "# Installed by `proofline hooks install`; `proofline hooks uninstall` removes it.";
/// The most refs one push reviews; the rest print as not reviewed.
const MAX_PUSH_REFS: usize = 3;
const MAX_TIMEOUT_SECONDS: u64 = 1_800;
const FIRST_POLL_SECONDS: u64 = 5;
const LONGEST_POLL_SECONDS: u64 = 60;
const DEADLINE_BEFORE_READ: &str =
    "Proofline did not answer a read of the review before the deadline";
const DEADLINE_BEFORE_UPLOAD: &str = "Proofline hook timed out before uploading this branch";

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum Hook {
    PreCommit,
    PrePush,
}

impl Hook {
    const ALL: [Self; 2] = [Self::PreCommit, Self::PrePush];

    const fn name(self) -> &'static str {
        match self {
            Self::PreCommit => "pre-commit",
            Self::PrePush => "pre-push",
        }
    }

    const fn action(self) -> &'static str {
        match self {
            Self::PreCommit => "commit",
            Self::PrePush => "push",
        }
    }

    const fn trigger_source(self) -> TriggerSource {
        match self {
            Self::PreCommit => TriggerSource::HookPreCommit,
            Self::PrePush => TriggerSource::HookPrePush,
        }
    }

    const fn default_timeout_seconds(self) -> u64 {
        match self {
            Self::PreCommit => 60,
            Self::PrePush => 300,
        }
    }

    /// The line a hook managed by another tool needs.
    fn line(self) -> String {
        format!("proofline hook run {} \"$@\"", self.name())
    }

    fn script(self) -> String {
        let (name, action) = (self.name(), self.action());
        format!(
            "#!/bin/sh\n\
             {MARKER}\n\
             if ! command -v proofline >/dev/null 2>&1; then\n\
             \x20 echo 'proofline is not on PATH, so Proofline did not review this {action}.' >&2\n\
             \x20 [ \"$(git config --get proofline.hook.{name}.onIncomplete)\" = block ] && exit 1\n\
             \x20 exit 0\n\
             fi\n\
             exec {}\n",
            self.line()
        )
    }
}

#[derive(Debug, Args)]
pub(crate) struct HooksArgs {
    #[command(subcommand)]
    action: HooksAction,
}

#[derive(Debug, Subcommand)]
enum HooksAction {
    /// Write hook scripts into this repository's hooks directory.
    Install(Selection),
    /// Remove the hook scripts `hooks install` wrote.
    Uninstall(Selection),
}

/// Which hooks to act on; neither flag means both.
#[derive(Debug, Args)]
struct Selection {
    /// The pre-commit hook.
    #[arg(long)]
    pre_commit: bool,
    /// The pre-push hook.
    #[arg(long)]
    pre_push: bool,
}

impl Selection {
    fn hooks(&self) -> Vec<Hook> {
        Hook::ALL
            .into_iter()
            .filter(|hook| match hook {
                _ if !self.pre_commit && !self.pre_push => true,
                Hook::PreCommit => self.pre_commit,
                Hook::PrePush => self.pre_push,
            })
            .collect()
    }
}

#[derive(Debug, Args)]
pub(crate) struct HookArgs {
    /// Source provider. Hosts starting with `gitlab.` default to GitLab.
    /// Other hosts default to GitHub. Set gitlab for a custom GitLab hostname.
    #[arg(long, env = "PROOFLINE_SOURCE_PROVIDER")]
    source_provider: Option<crate::SourceProvider>,
    #[command(subcommand)]
    action: HookAction,
}

#[derive(Debug, Subcommand)]
enum HookAction {
    /// Review what the commit or push adds and apply the hook's exit policy.
    Run {
        hook: Hook,
        /// The arguments Git passes to the hook.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
}

pub(crate) async fn manage(args: HooksArgs) -> anyhow::Result<()> {
    let here = Path::new(".");
    match args.action {
        HooksAction::Install(selection) => {
            // Husky, lefthook and shared hook directories own their scripts.
            if let Some(path) = git::config(here, "core.hooksPath").await? {
                for hook in selection.hooks() {
                    say(&format!(
                        "core.hooksPath is {}, so nothing was written. Add this line to its {} hook: {}",
                        one_line(&path),
                        hook.name(),
                        hook.line()
                    ));
                }
                return Ok(());
            }
            let dir = git::hooks_dir(here).await?;
            for hook in selection.hooks() {
                install(&dir, hook).await?;
            }
        }
        HooksAction::Uninstall(selection) => {
            let dir = git::hooks_dir(here).await?;
            for hook in selection.hooks() {
                uninstall(&dir, hook).await?;
            }
        }
    }
    Ok(())
}

async fn install(dir: &Path, hook: Hook) -> anyhow::Result<()> {
    let path = dir.join(hook.name());
    let script = hook.script();
    match tokio::fs::read(&path).await {
        Ok(existing) if existing == script.as_bytes() => say(&format!(
            "The {} hook at {} is already installed.",
            hook.name(),
            path.display()
        )),
        Ok(_) => say(&format!(
            "{} already exists, so it was left unchanged. Add this line to it: {}",
            path.display(),
            hook.line()
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            write_executable(&path, &script).await?;
            say(&format!(
                "Installed the {} hook at {}.",
                hook.name(),
                path.display()
            ));
        }
        Err(error) => {
            return Err(error).with_context(|| format!("could not read {}", path.display()));
        }
    }
    Ok(())
}

async fn write_executable(path: &Path, script: &str) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .with_context(|| format!("could not create {}", parent.display()))?;
    }
    let mut options = tokio::fs::OpenOptions::new();
    // Never replace a hook that appeared since it was read.
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o755);
    let mut file = options
        .open(path)
        .await
        .with_context(|| format!("could not create {}", path.display()))?;
    tokio::io::AsyncWriteExt::write_all(&mut file, script.as_bytes())
        .await
        .with_context(|| format!("could not write {}", path.display()))
}

async fn uninstall(dir: &Path, hook: Hook) -> anyhow::Result<()> {
    let path = dir.join(hook.name());
    match tokio::fs::read(&path).await {
        Ok(existing) if existing == hook.script().as_bytes() => {
            tokio::fs::remove_file(&path)
                .await
                .with_context(|| format!("could not remove {}", path.display()))?;
            say(&format!(
                "Removed the {} hook at {}.",
                hook.name(),
                path.display()
            ));
        }
        Ok(_) => say(&format!(
            "{} is not the script `proofline hooks install` writes, so it was left unchanged.",
            path.display()
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => say(&format!(
            "No {} hook is installed at {}.",
            hook.name(),
            path.display()
        )),
        Err(error) => {
            return Err(error).with_context(|| format!("could not read {}", path.display()));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Warn,
    Block,
}

/// The developer's choices for one hook, from `git config`.
#[derive(Debug)]
struct Settings {
    mode: Mode,
    /// The severity at or above which `block` refuses.
    fail_on: Severity,
    on_incomplete: Mode,
    timeout: Duration,
}

async fn settings(dir: &Path, hook: Hook) -> anyhow::Result<Settings> {
    let value = async |name: &str| {
        let key = format!("proofline.hook.{}.{name}", hook.name());
        git::config(dir, &key).await.map(|value| (key, value))
    };
    let mode = |(key, value): (String, Option<String>)| match value.as_deref() {
        None | Some("warn") => Ok(Mode::Warn),
        Some("block") => Ok(Mode::Block),
        Some(other) => bail!("{key} is {:?}; set it to warn or block", one_line(other)),
    };
    let (key_fail_on, fail_on) = value("failOn").await?;
    let fail_on = match fail_on {
        None => Severity::Serious,
        Some(raw) => Severity::parse_threshold(&raw).with_context(|| {
            format!(
                "{key_fail_on} is {:?}; set it to SERIOUS or WARNING",
                one_line(&raw)
            )
        })?,
    };
    let (key_timeout, timeout) = value("timeout").await?;
    let seconds = match timeout {
        None => hook.default_timeout_seconds(),
        Some(raw) => raw
            .parse::<u64>()
            .ok()
            .filter(|seconds| *seconds <= MAX_TIMEOUT_SECONDS)
            .with_context(|| {
                format!(
                    "{key_timeout} is {:?}; set it to a number of seconds up to {MAX_TIMEOUT_SECONDS}",
                    one_line(&raw)
                )
            })?,
    };
    Ok(Settings {
        mode: mode(value("mode").await?)?,
        fail_on,
        on_incomplete: mode(value("onIncomplete").await?)?,
        timeout: Duration::from_secs(seconds),
    })
}

/// One ref line of Git's pre-push input that a push creates or updates.
#[derive(Debug, PartialEq, Eq)]
struct PushedRef {
    remote_ref: String,
    local_sha: String,
    remote_sha: String,
}

fn is_zero(sha: &str) -> bool {
    !sha.is_empty() && sha.bytes().all(|byte| byte == b'0')
}

/// The refs a push creates or updates, from `<local ref> <local sha> <remote
/// ref> <remote sha>` lines, without deletions and pushes to tags, which
/// carry no change to review. The remote ref says what a line updates:
/// `HEAD:refs/tags/v1` pushes a tag, and a tag pushed to `refs/heads/release`
/// creates a branch.
fn pushed_refs(input: &str) -> anyhow::Result<Vec<PushedRef>> {
    let mut refs = Vec::new();
    for line in input.lines().filter(|line| !line.trim().is_empty()) {
        let fields: Vec<&str> = line.split(' ').collect();
        let [_, local_sha, remote_ref, remote_sha] = fields.as_slice() else {
            bail!(
                "Git's pre-push input has a line Proofline cannot read: {:?}",
                one_line(line)
            );
        };
        if is_zero(local_sha) || remote_ref.starts_with("refs/tags/") {
            continue;
        }
        refs.push(PushedRef {
            remote_ref: (*remote_ref).to_owned(),
            local_sha: (*local_sha).to_owned(),
            remote_sha: (*remote_sha).to_owned(),
        });
    }
    Ok(refs)
}

/// What one hook reviews: the staged patch, or one pushed branch.
#[derive(Debug)]
struct Subject {
    label: String,
    changes: Result<LocalChanges, git::GitError>,
}

/// Details of a review the server accepted, when reading it later failed or
/// timed out before a read answered.
#[derive(Debug)]
struct AcceptedUnreadable {
    review_id: Uuid,
    url: Url,
    reason: String,
    last_detail: Option<Box<ReviewDetail>>,
}

/// What one subject came to.
#[derive(Debug)]
enum Report {
    /// The selection matches its base.
    Nothing,
    /// No review was accepted by the server, and why.
    Unreviewed(String),
    /// The server accepted the patch, but reading the review failed or timed
    /// out before a read answered. Any earlier non-terminal read is retained
    /// in `last_detail` so findings already observed still apply.
    AcceptedUnreadable(Box<AcceptedUnreadable>),
    /// The review as last read; `state` is `None` while it runs.
    Read {
        review_id: Uuid,
        url: Url,
        detail: Box<ReviewDetail>,
        state: Option<Outcome>,
    },
}

/// One subject that passed local preflight and is ready to upload.
#[derive(Debug)]
struct PendingUpload {
    slot_index: usize,
    label: String,
    changes: LocalChanges,
}

/// One review accepted by the server and currently being polled.
#[derive(Debug)]
struct InFlightBranch {
    slot_index: usize,
    label: String,
    review_id: Uuid,
    url: Url,
    delay_secs: u64,
    last_detail: Option<Box<ReviewDetail>>,
    last_status: Option<String>,
    next_poll_at: Option<tokio::time::Instant>,
    reading: bool,
}

#[derive(Debug)]
enum UploadOutcome {
    Accepted {
        slot_index: usize,
        label: String,
        review_id: Uuid,
        url: Url,
    },
    Failed {
        slot_index: usize,
        reason: String,
    },
}

#[derive(Debug)]
struct ReadOutcome {
    branch_index: usize,
    result: anyhow::Result<(Box<ReviewDetail>, Option<Outcome>)>,
}

/// The subjects to review, and how many pushed branches were left out.
async fn subjects(hook: Hook, here: &Path, remote: &str) -> anyhow::Result<(Vec<Subject>, usize)> {
    match hook {
        Hook::PreCommit => Ok((
            vec![Subject {
                label: "the staged changes".to_owned(),
                changes: git::local_changes(here, remote, LocalSelection::Staged, None).await,
            }],
            0,
        )),
        Hook::PrePush => {
            let mut input = String::new();
            tokio::io::stdin()
                .read_to_string(&mut input)
                .await
                .context("could not read Git's pre-push input")?;
            let pushed = pushed_refs(&input)?;
            let skipped = pushed.len().saturating_sub(MAX_PUSH_REFS);
            let mut subjects = Vec::new();
            for pushed in pushed.into_iter().take(MAX_PUSH_REFS) {
                let base = if is_zero(&pushed.remote_sha) {
                    git::new_branch_base(here, remote, &pushed.local_sha).await
                } else {
                    Ok(pushed.remote_sha)
                };
                let changes = match base {
                    Ok(base) => git::range_changes(here, &base, &pushed.local_sha).await,
                    Err(error) => Err(error),
                };
                subjects.push(Subject {
                    label: pushed
                        .remote_ref
                        .strip_prefix("refs/heads/")
                        .unwrap_or(&pushed.remote_ref)
                        .to_owned(),
                    changes,
                });
            }
            Ok((subjects, skipped))
        }
    }
}

pub(crate) async fn run(
    args: HookArgs,
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
) -> anyhow::Result<Verdict> {
    let source_provider = args.source_provider;
    let HookAction::Run { hook, args } = args.action;
    let action = hook.action();
    if std::env::var("PROOFLINE_HOOK").is_ok_and(|value| value == "off") {
        say(&format!(
            "PROOFLINE_HOOK=off, so Proofline did not review this {action}."
        ));
        return Ok(Verdict::Done);
    }
    let here = Path::new(".");
    let settings = settings(here, hook).await?;
    let deadline = tokio::time::Instant::now() + settings.timeout;
    // Git passes a pre-push hook the remote's name and URL; the URL names the
    // repository even when the push goes to a URL rather than a remote.
    let remote = args.first().map_or("origin", String::as_str);
    let repository = RepositoryArgs {
        repo: args.get(1).filter(|url| url.contains(':')).cloned(),
        source_provider,
        remote: remote.to_owned(),
    };
    let (subjects, skipped) = subjects(hook, here, remote).await?;
    let mut slots: Vec<(String, Option<Report>)> = Vec::with_capacity(subjects.len());
    let mut pending = Vec::new();
    for (slot_index, subject) in subjects.into_iter().enumerate() {
        match ready(subject.changes) {
            Err(report) => slots.push((subject.label, Some(report))),
            Ok(changes) => {
                pending.push(PendingUpload {
                    slot_index,
                    label: subject.label.clone(),
                    changes,
                });
                slots.push((subject.label, None));
            }
        }
    }

    if !pending.is_empty() {
        // Connect and resolve the repository once per hook invocation, only
        // when at least one subject passed local preflight.
        let resolved = async {
            let http = Http::new(origin.clone())?;
            let api = Arc::new(connect(http, token.clone(), org).await?);
            let (_, repository_id) = connected_repository(&api, &repository).await?;
            anyhow::Ok((api, repository_id))
        }
        .await;

        match resolved {
            Err(error) => {
                let reason = format!("{error:#}");
                for item in pending {
                    if let Some((_, slot)) = slots.get_mut(item.slot_index) {
                        *slot = Some(Report::Unreviewed(reason.clone()));
                    }
                }
            }
            Ok((api, repository_id)) => {
                let upload_api = Arc::clone(&api);
                let read_api = Arc::clone(&api);
                let trigger_source = hook.trigger_source();
                let outcomes = orchestrate_reviews(
                    pending,
                    settings.timeout,
                    deadline,
                    move |changes| {
                        let api = Arc::clone(&upload_api);
                        async move {
                            let request = PatchReviewRequest {
                                base_commit_sha: changes.base_commit_sha,
                                patch: changes.patch,
                                trigger_source: Some(trigger_source),
                                verify_finding_ids: Vec::new(),
                            };
                            let accepted =
                                api.request_patch_review(repository_id, &request).await?;
                            let url = api.review_url(accepted.review_id);
                            Ok((accepted.review_id, url))
                        }
                    },
                    move |review_id| {
                        let api = Arc::clone(&read_api);
                        async move { read_hook_review_once(&api, review_id).await }
                    },
                )
                .await;
                for (slot_index, report) in outcomes {
                    if let Some((_, slot)) = slots.get_mut(slot_index) {
                        *slot = Some(report);
                    }
                }
            }
        }
    }

    let reports: Vec<(String, Report)> = slots
        .into_iter()
        .map(|(label, report)| {
            (
                label,
                report.unwrap_or_else(|| {
                    Report::Unreviewed("Proofline did not produce a review report".to_owned())
                }),
            )
        })
        .collect();
    Ok(conclude(hook, &settings, &reports, skipped))
}

/// The changes, once they are known to need a review and pass the local
/// refusals that run before any upload.
fn ready(changes: Result<LocalChanges, git::GitError>) -> Result<LocalChanges, Report> {
    let changes = changes.map_err(|error| Report::Unreviewed(error.to_string()))?;
    if changes.files() == 0 {
        return Err(Report::Nothing);
    }
    preflight::check(&changes, &[]).map_err(|error| Report::Unreviewed(error.to_string()))?;
    Ok(changes)
}

async fn read_hook_review_once(
    api: &Api,
    review_id: Uuid,
) -> anyhow::Result<(Box<ReviewDetail>, Option<Outcome>)> {
    let (_, detail) = api.review(review_id).await?;
    outcome::same_review(&detail, review_id)?;
    let state = outcome::terminal(&detail);
    Ok((Box::new(detail), state))
}

fn accepted_unreadable(
    review_id: Uuid,
    url: Url,
    reason: String,
    last_detail: Option<Box<ReviewDetail>>,
) -> Report {
    Report::AcceptedUnreadable(Box::new(AcceptedUnreadable {
        review_id,
        url,
        reason,
        last_detail,
    }))
}

/// Builds the single progress-line phase for the reviews currently waiting.
/// Single-subject hooks preserve `"Review is <STATUS>"`; multi-branch pushes
/// name each active branch in push order.
fn format_progress_phase(
    branches: &[Option<InFlightBranch>],
    multi_branch: bool,
) -> Option<String> {
    let parts: Vec<String> = branches
        .iter()
        .flatten()
        .filter_map(|branch| {
            let status = branch.last_status.as_deref()?;
            if multi_branch {
                Some(format!("{}: {}", one_line(&branch.label), one_line(status)))
            } else {
                Some(format!("Review is {}", one_line(status)))
            }
        })
        .collect();
    (!parts.is_empty()).then(|| parts.join(", "))
}

/// Finalizes every still-active branch with its last observed detail, or with
/// `reason` naming the accepted review ID when no read ever answered.
fn finalize_remaining_branches(
    branches: &mut [Option<InFlightBranch>],
    results: &mut Vec<(usize, Report)>,
    reason: &str,
) {
    for slot in branches {
        if let Some(branch) = slot.take() {
            let report = match branch.last_detail {
                Some(detail) => Report::Read {
                    review_id: branch.review_id,
                    url: branch.url,
                    detail,
                    state: None,
                },
                None => accepted_unreadable(branch.review_id, branch.url, reason.to_owned(), None),
            };
            results.push((branch.slot_index, report));
        }
    }
}

/// Uploads queued branches in order without waiting for earlier reviews to
/// finish, and polls every accepted review concurrently under one shared
/// deadline and one `progress::Wait` status line.
///
/// An in-flight upload is never cancelled by the poll deadline so an accepted
/// review ID is never lost.
async fn orchestrate_reviews<U, UFut, R, RFut>(
    pending: Vec<PendingUpload>,
    timeout: Duration,
    deadline: tokio::time::Instant,
    mut upload_one: U,
    mut read_once: R,
) -> Vec<(usize, Report)>
where
    U: FnMut(LocalChanges) -> UFut,
    UFut: Future<Output = anyhow::Result<(Uuid, Url)>> + Send + 'static,
    R: FnMut(Uuid) -> RFut,
    RFut: Future<Output = anyhow::Result<(Box<ReviewDetail>, Option<Outcome>)>> + Send + 'static,
{
    #[derive(Debug)]
    enum LoopEvent {
        Uploaded(Result<UploadOutcome, tokio::task::JoinError>),
        Read(Option<Result<ReadOutcome, tokio::task::JoinError>>),
        Timer,
    }

    let total_pending = pending.len();
    let multi_branch = total_pending > 1;
    let mut queue: VecDeque<PendingUpload> = pending.into();
    let mut results: Vec<(usize, Report)> = Vec::with_capacity(total_pending);
    let mut branches: Vec<Option<InFlightBranch>> = Vec::with_capacity(total_pending);
    let mut reads = tokio::task::JoinSet::<ReadOutcome>::new();
    let mut active_upload: Option<(usize, tokio::task::JoinHandle<UploadOutcome>)> = None;
    let mut wait: Option<progress::Wait> = None;

    loop {
        while active_upload.is_none() {
            let Some(next) = queue.pop_front() else {
                break;
            };
            if !timeout.is_zero() && tokio::time::Instant::now() >= deadline {
                results.push((
                    next.slot_index,
                    Report::Unreviewed(DEADLINE_BEFORE_UPLOAD.to_owned()),
                ));
                continue;
            }
            let slot_index = next.slot_index;
            let label = next.label;
            let fut = upload_one(next.changes);
            let handle = tokio::spawn(async move {
                match fut.await {
                    Ok((review_id, url)) => UploadOutcome::Accepted {
                        slot_index,
                        label,
                        review_id,
                        url,
                    },
                    Err(error) => UploadOutcome::Failed {
                        slot_index,
                        reason: format!("{error:#}"),
                    },
                }
            });
            active_upload = Some((slot_index, handle));
        }

        let has_active_branches = branches.iter().any(Option::is_some);
        if active_upload.is_none() && !has_active_branches {
            break;
        }

        if !timeout.is_zero() && tokio::time::Instant::now() >= deadline {
            reads.abort_all();
            finalize_remaining_branches(&mut branches, &mut results, DEADLINE_BEFORE_READ);
            while let Some(next) = queue.pop_front() {
                results.push((
                    next.slot_index,
                    Report::Unreviewed(DEADLINE_BEFORE_UPLOAD.to_owned()),
                ));
            }
            if let Some((slot_index, handle)) = active_upload.take() {
                match handle.await {
                    Ok(UploadOutcome::Accepted {
                        slot_index,
                        review_id,
                        url,
                        ..
                    }) => results.push((
                        slot_index,
                        accepted_unreadable(review_id, url, DEADLINE_BEFORE_READ.to_owned(), None),
                    )),
                    Ok(UploadOutcome::Failed { slot_index, reason }) => {
                        results.push((slot_index, Report::Unreviewed(reason)));
                    }
                    Err(error) => {
                        results.push((slot_index, Report::Unreviewed(error.to_string())));
                    }
                }
            }
            break;
        }

        let now = tokio::time::Instant::now();
        for (branch_index, slot) in branches.iter_mut().enumerate() {
            if let Some(branch) = slot.as_mut()
                && !branch.reading
                && branch.next_poll_at.is_some_and(|at| at <= now)
            {
                branch.reading = true;
                branch.next_poll_at = None;
                let fut = read_once(branch.review_id);
                reads.spawn(async move {
                    ReadOutcome {
                        branch_index,
                        result: fut.await,
                    }
                });
            }
        }

        let next_wake = (!timeout.is_zero()).then(|| {
            branches
                .iter()
                .flatten()
                .filter_map(|branch| branch.next_poll_at)
                .fold(deadline, tokio::time::Instant::min)
        });

        let has_upload = active_upload.is_some();
        let has_reads = !reads.is_empty();
        if !has_upload && !has_reads && next_wake.is_none() {
            finalize_remaining_branches(&mut branches, &mut results, DEADLINE_BEFORE_READ);
            break;
        }
        let next_event = async {
            tokio::select! {
                uploaded = async {
                    match active_upload.as_mut() {
                        Some((_, handle)) => handle.await,
                        None => std::future::pending().await,
                    }
                }, if has_upload => LoopEvent::Uploaded(uploaded),
                read = reads.join_next(), if has_reads => LoopEvent::Read(read),
                () = async {
                    match next_wake {
                        Some(at) => tokio::time::sleep_until(at).await,
                        None => std::future::pending().await,
                    }
                }, if next_wake.is_some() => LoopEvent::Timer,
            }
        };

        let event = match &wait {
            Some(current) => current.during(next_event).await,
            None => next_event.await,
        };

        match event {
            LoopEvent::Uploaded(joined) => {
                let fallback_slot = active_upload.take().map(|(slot_index, _)| slot_index);
                match joined {
                    Ok(UploadOutcome::Failed { slot_index, reason }) => {
                        results.push((slot_index, Report::Unreviewed(reason)));
                    }
                    Ok(UploadOutcome::Accepted {
                        slot_index,
                        label,
                        review_id,
                        url,
                    }) => {
                        if !timeout.is_zero() && tokio::time::Instant::now() >= deadline {
                            results.push((
                                slot_index,
                                accepted_unreadable(
                                    review_id,
                                    url,
                                    DEADLINE_BEFORE_READ.to_owned(),
                                    None,
                                ),
                            ));
                        } else {
                            let branch_index = branches.len();
                            branches.push(Some(InFlightBranch {
                                slot_index,
                                label,
                                review_id,
                                url,
                                delay_secs: FIRST_POLL_SECONDS,
                                last_detail: None,
                                last_status: None,
                                next_poll_at: None,
                                reading: true,
                            }));
                            let fut = read_once(review_id);
                            reads.spawn(async move {
                                ReadOutcome {
                                    branch_index,
                                    result: fut.await,
                                }
                            });
                        }
                    }
                    Err(error) => {
                        if let Some(slot_index) = fallback_slot {
                            results.push((slot_index, Report::Unreviewed(error.to_string())));
                        }
                    }
                }
            }
            LoopEvent::Read(Some(Ok(ReadOutcome {
                branch_index,
                result,
            }))) => {
                let Some(slot) = branches.get_mut(branch_index) else {
                    continue;
                };
                if let Some(branch) = slot.as_mut() {
                    branch.reading = false;
                } else {
                    continue;
                }
                match result {
                    Ok((detail, Some(state))) => {
                        if let Some(branch) = slot.take() {
                            results.push((
                                branch.slot_index,
                                Report::Read {
                                    review_id: branch.review_id,
                                    url: branch.url,
                                    detail,
                                    state: Some(state),
                                },
                            ));
                        }
                        if wait.is_some()
                            && let Some(phase) = format_progress_phase(&branches, multi_branch)
                        {
                            progress::show(&mut wait, phase);
                        }
                    }
                    Ok((detail, None)) => {
                        let now = tokio::time::Instant::now();
                        if timeout.is_zero() || now >= deadline {
                            if let Some(branch) = slot.take() {
                                results.push((
                                    branch.slot_index,
                                    Report::Read {
                                        review_id: branch.review_id,
                                        url: branch.url,
                                        detail,
                                        state: None,
                                    },
                                ));
                            }
                        } else if let Some(branch) = slot.as_mut() {
                            branch.last_status = Some(one_line(&detail.status));
                            branch.last_detail = Some(detail);
                            branch.next_poll_at =
                                Some(deadline.min(now + Duration::from_secs(branch.delay_secs)));
                            branch.delay_secs = (branch.delay_secs * 2).min(LONGEST_POLL_SECONDS);
                            if let Some(phase) = format_progress_phase(&branches, multi_branch) {
                                progress::show(&mut wait, phase);
                            }
                        }
                    }
                    Err(error) => {
                        if let Some(branch) = slot.take() {
                            results.push((
                                branch.slot_index,
                                accepted_unreadable(
                                    branch.review_id,
                                    branch.url,
                                    format!("{error:#}"),
                                    branch.last_detail,
                                ),
                            ));
                        }
                        if wait.is_some()
                            && let Some(phase) = format_progress_phase(&branches, multi_branch)
                        {
                            progress::show(&mut wait, phase);
                        }
                    }
                }
            }
            LoopEvent::Timer | LoopEvent::Read(Some(Err(_)) | None) => {}
        }
    }

    drop(wait);
    results
}

/// The first sentence of model text, on one line.
fn first_sentence(text: &str) -> String {
    let line = one_line(text);
    line.split_inclusive(". ")
        .next()
        .unwrap_or_default()
        .trim_end()
        .to_owned()
}

fn print_findings(findings: &[Finding]) {
    for finding in findings {
        say(&format!(
            "    {:<8} {}  {}",
            one_line(&finding.severity),
            location(finding).first().map_or("", String::as_str),
            first_sentence(&finding.claim)
        ));
    }
}

/// The `Code-only:` line. "no findings" appears only in a complete review.
fn code_line(code: &CodeAssessment, complete: bool) -> String {
    match outcome::code_gap(code) {
        Some(reasons) => format!(
            "  Code-only: {} (incomplete: {})",
            code.status.as_str(),
            one_line(&reasons.join(", "))
        ),
        None if code.findings.is_empty() && !complete => "  Code-only: COMPLETED".to_owned(),
        None if code.findings.is_empty() => "  Code-only: COMPLETED, no findings".to_owned(),
        None => format!("  Code-only: COMPLETED, {} findings", code.findings.len()),
    }
}

/// One environment assessment's line. One finished environment says nothing
/// about a review that is still running, failed or lacks an assessment, so
/// "no findings" appears only in a complete review.
fn assessment_line(assessment: &Assessment, complete: bool) -> String {
    let name = format!(
        "Environment check {}",
        one_line(&assessment.environment_display_name)
    );
    match outcome::gap(assessment) {
        Some(reasons) => format!(
            "  {name}: {} (incomplete: {})",
            one_line(&assessment.status),
            one_line(&reasons.join(", "))
        ),
        None if assessment.findings.is_empty() && !complete => format!("  {name}: COMPLETED"),
        None if assessment.findings.is_empty() => format!("  {name}: COMPLETED, no findings"),
        None => format!(
            "  {name}: COMPLETED, {} findings",
            assessment.findings.len()
        ),
    }
}

/// Prints a review's CODE lane and environment assessments, each followed by
/// its findings.
fn print_assessments(detail: &ReviewDetail, complete: bool) {
    if let Some(code) = outcome::code_assessment(detail) {
        say(&code_line(code, complete));
        print_findings(&code.findings);
    } else if outcome::code_unavailable(detail) {
        say("  Code-only: incomplete (CODE_ASSESSMENT_UNAVAILABLE)");
    }
    for assessment in &detail.assessments {
        say(&assessment_line(assessment, complete));
        print_findings(&assessment.findings);
    }
}

/// Prints a read review: its status, its CODE result and each environment,
/// each followed by its findings.
fn print_read(
    label: &str,
    review_id: Uuid,
    url: &Url,
    detail: &ReviewDetail,
    state: Option<Outcome>,
    complete: bool,
) {
    match state {
        None => say(&format!(
            "Review of {label} was still running when last read: {url}. Read it later with `proofline findings --review {review_id}`."
        )),
        Some(state) => say(&format!(
            "Proofline reviewed {label}: {} {url}",
            state.as_str()
        )),
    }
    print_assessments(detail, complete);
}

/// Why the hook refuses: `block` refuses a finding at or above `failOn`, and
/// `onIncomplete=block` refuses anything short of a complete review.
fn blocking_reasons(settings: &Settings, failing: bool, gap: bool) -> Vec<String> {
    let mut reasons = Vec::new();
    if settings.mode == Mode::Block && failing {
        reasons.push(format!(
            "a finding at or above {}",
            settings.fail_on.as_str()
        ));
    }
    if settings.on_incomplete == Mode::Block && gap {
        reasons.push("no complete review".to_owned());
    }
    reasons
}

/// Prints each report and applies the exit policy of [`blocking_reasons`].
/// A skipped branch, an unreviewed subject and a review short of complete are
/// each a gap. No answer from a model sets the exit code.
fn conclude(
    hook: Hook,
    settings: &Settings,
    reports: &[(String, Report)],
    skipped: usize,
) -> Verdict {
    let action = hook.action();
    let mut gap = skipped > 0;
    let mut failing = false;
    for (label, report) in reports {
        match report {
            Report::Nothing => say(&format!("Proofline: nothing to review in {label}.")),
            Report::Unreviewed(reason) => {
                gap = true;
                say(&format!(
                    "Proofline could not review {label}: {}",
                    one_line(reason)
                ));
            }
            Report::AcceptedUnreadable(unreadable) => {
                gap = true;
                say(&format!(
                    "Proofline could not read the review of {label}: {}. It continues at {}; read it later with `proofline findings --review {}`.",
                    one_line(&unreadable.reason),
                    unreadable.url,
                    unreadable.review_id
                ));
                if let Some(detail) = &unreadable.last_detail {
                    print_assessments(detail, false);
                    failing |= outcome::findings_reach(detail, settings.fail_on);
                }
            }
            Report::Read {
                review_id,
                url,
                detail,
                state,
            } => {
                let complete = *state == Some(Outcome::Completed);
                gap |= !complete;
                print_read(label, *review_id, url, detail, *state, complete);
                // A hook's review has no finding decisions, so its unresolved
                // findings decide, whether or not the review is complete.
                failing |= outcome::findings_reach(detail, settings.fail_on);
            }
        }
    }
    if skipped > 0 {
        say(&format!(
            "Proofline reviews at most {MAX_PUSH_REFS} branches per push, so {skipped} more were not reviewed."
        ));
    }
    let reasons = blocking_reasons(settings, failing, gap);
    if !reasons.is_empty() {
        say(&format!(
            "Proofline blocked this {action}: {}. Bypass it once with `git {action} --no-verify`.",
            reasons.join(" and ")
        ));
        return Verdict::Blocked;
    }
    if gap {
        say(&format!("The {action} proceeds without a complete review."));
    }
    Verdict::Done
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn finding(severity: &str, lifecycle_state: &str) -> Value {
        json!({
            "id": Uuid::nil(),
            "finding_fingerprint": null,
            "severity": severity,
            "risk_domain": "network",
            "claim": "The port is open.",
            "impact": "Anyone can connect.",
            "lifecycle_state": lifecycle_state,
            "remediation": null,
            "evidence_refs": [],
        })
    }

    fn code(status: &str, incompleteness_kind: Option<&str>, findings: &[Value]) -> Value {
        json!({
            "id": Uuid::nil(),
            "status": status,
            "base_commit_sha": "a".repeat(40),
            "head_commit_sha": "b".repeat(40),
            "findings": findings,
            "incompleteness_kind": incompleteness_kind,
        })
    }

    /// An environment assessment; `reason_codes` empty is a complete one.
    fn environment(status: &str, reason_codes: &[&str], findings: &[Value]) -> Value {
        json!({
            "id": Uuid::nil(),
            "environment_display_name": "production",
            "status": status,
            "findings": findings,
            "checks": {"receipt_recorded": true, "status": "READY", "families": []},
            "incompleteness_kind": null,
            "reason_codes": reason_codes,
            "release_evidence_gap": null,
        })
    }

    fn review(code: Option<Value>, environments: &[Value]) -> ReviewDetail {
        serde_json::from_value(json!({
            "id": Uuid::nil(),
            "kind": "PATCH",
            "status": "COMPLETED",
            "assessment_count": environments.len(),
            "assessments": environments,
            "code_assessment": code,
            "base_commit_sha": null,
            "head_commit_sha": null,
            "open_items": null,
            "pull_request_number": null,
            "repository_full_name": null,
            "run_number": null,
        }))
        .unwrap()
    }

    fn settings(mode: Mode, fail_on: Severity, on_incomplete: Mode) -> Settings {
        Settings {
            mode,
            fail_on,
            on_incomplete,
            timeout: Duration::from_secs(60),
        }
    }

    #[test]
    fn a_mixed_review_labels_the_environment_check_apart_from_the_code_lane() {
        let detail = review(
            Some(code("COMPLETED", Some("TIME_BUDGET_EXHAUSTED"), &[])),
            &[environment("COMPLETED", &[], &[finding("SERIOUS", "OPEN")])],
        );
        let lane = outcome::code_assessment(&detail).unwrap();
        assert_eq!(
            code_line(lane, true),
            "  Code-only: COMPLETED (incomplete: TIME_BUDGET_EXHAUSTED)"
        );
        assert_eq!(
            assessment_line(&detail.assessments[0], true),
            "  Environment check production: COMPLETED, 1 findings"
        );
        let gap = review(
            None,
            &[environment("INCOMPLETE", &["WORLD_UNAVAILABLE"], &[])],
        );
        assert_eq!(
            assessment_line(&gap.assessments[0], false),
            "  Environment check production: INCOMPLETE (incomplete: WORLD_UNAVAILABLE)"
        );
    }

    #[test]
    fn an_open_code_finding_reaches_fail_on_even_when_the_code_lane_is_partial() {
        let open = review(
            Some(code("COMPLETED", None, &[finding("SERIOUS", "OPEN")])),
            &[],
        );
        assert!(outcome::findings_reach(&open, Severity::Serious));
        let warning = review(
            Some(code("COMPLETED", None, &[finding("WARNING", "OPEN")])),
            &[],
        );
        assert!(!outcome::findings_reach(&warning, Severity::Serious));
        let resolved = review(
            Some(code("COMPLETED", None, &[finding("SERIOUS", "RESOLVED")])),
            &[],
        );
        assert!(!outcome::findings_reach(&resolved, Severity::Warning));
        let partial = review(
            Some(code(
                "COMPLETED",
                Some("TIME_BUDGET_EXHAUSTED"),
                &[finding("SERIOUS", "OPEN")],
            )),
            &[],
        );
        assert!(outcome::findings_reach(&partial, Severity::Serious));
        let partial_resolved = review(
            Some(code(
                "COMPLETED",
                Some("TIME_BUDGET_EXHAUSTED"),
                &[finding("SERIOUS", "RESOLVED")],
            )),
            &[],
        );
        assert!(!outcome::findings_reach(
            &partial_resolved,
            Severity::Warning
        ));
    }

    #[test]
    fn an_open_environment_finding_reaches_fail_on_in_any_review() {
        let detail = review(
            None,
            &[environment(
                "INCOMPLETE",
                &["SNAPSHOT_STALE"],
                &[finding("SERIOUS", "OPEN")],
            )],
        );
        assert!(outcome::findings_reach(&detail, Severity::Serious));
        let warning = review(
            None,
            &[environment("COMPLETED", &[], &[finding("WARNING", "OPEN")])],
        );
        assert!(!outcome::findings_reach(&warning, Severity::Serious));
        let resolved = review(
            None,
            &[environment(
                "COMPLETED",
                &[],
                &[finding("SERIOUS", "RESOLVED")],
            )],
        );
        assert!(!outcome::findings_reach(&resolved, Severity::Warning));
    }

    #[test]
    fn warn_mode_never_blocks_a_finding() {
        let warn = settings(Mode::Warn, Severity::Warning, Mode::Warn);
        assert!(blocking_reasons(&warn, true, false).is_empty());
    }

    #[test]
    fn block_mode_blocks_a_finding_at_or_above_fail_on() {
        let block = settings(Mode::Block, Severity::Serious, Mode::Warn);
        assert!(!blocking_reasons(&block, true, true).is_empty());
        assert!(blocking_reasons(&block, false, true).is_empty());
    }

    #[test]
    fn on_incomplete_block_blocks_a_gap() {
        let block = settings(Mode::Warn, Severity::Serious, Mode::Block);
        assert!(!blocking_reasons(&block, true, true).is_empty());
        assert!(blocking_reasons(&block, true, false).is_empty());
    }

    #[test]
    fn skipped_branches_leave_a_push_without_a_complete_review() {
        let block = settings(Mode::Warn, Severity::Serious, Mode::Block);
        assert_eq!(conclude(Hook::PrePush, &block, &[], 1), Verdict::Blocked);
        let warn = settings(Mode::Warn, Severity::Serious, Mode::Warn);
        assert_eq!(conclude(Hook::PrePush, &warn, &[], 1), Verdict::Done);
    }

    #[test]
    fn a_push_reviews_created_and_updated_branches_only() {
        let zero = "0".repeat(40);
        let (a, b) = ("a".repeat(40), "b".repeat(40));
        let input = format!(
            "refs/heads/new {a} refs/heads/new {zero}\n\
             refs/heads/main {b} refs/heads/main {a}\n\
             (delete) {zero} refs/heads/old {b}\n\
             (delete) {zero} refs/tags/v0 {b}\n\
             refs/tags/v1 {a} refs/tags/v1 {zero}\n\
             refs/tags/v1 {b} refs/tags/v1 {a}\n\
             HEAD {a} refs/tags/v2 {zero}\n\
             refs/tags/v1 {b} refs/heads/release {zero}\n"
        );
        assert_eq!(
            pushed_refs(&input).unwrap(),
            vec![
                PushedRef {
                    remote_ref: "refs/heads/new".to_owned(),
                    local_sha: a.clone(),
                    remote_sha: zero.clone(),
                },
                PushedRef {
                    remote_ref: "refs/heads/main".to_owned(),
                    local_sha: b.clone(),
                    remote_sha: a,
                },
                PushedRef {
                    remote_ref: "refs/heads/release".to_owned(),
                    local_sha: b,
                    remote_sha: zero,
                },
            ]
        );
        assert!(pushed_refs("refs/heads/main abc\n").is_err());
    }

    fn review_with_status(
        id: Uuid,
        status: &str,
        code: Option<Value>,
        environments: &[Value],
    ) -> ReviewDetail {
        serde_json::from_value(json!({
            "id": id,
            "kind": "PATCH",
            "status": status,
            "assessment_count": environments.len(),
            "assessments": environments,
            "code_assessment": code,
            "base_commit_sha": null,
            "head_commit_sha": null,
            "open_items": null,
            "pull_request_number": null,
            "repository_full_name": null,
            "run_number": null,
        }))
        .unwrap()
    }

    fn fake_pending(slot_index: usize, label: &str) -> PendingUpload {
        PendingUpload {
            slot_index,
            label: label.to_owned(),
            changes: LocalChanges {
                base_commit_sha: "a".repeat(40),
                patch: format!("diff --git a/{label}.rs b/{label}.rs\n"),
                paths: Vec::new(),
            },
        }
    }

    #[test]
    fn progress_phase_keeps_single_review_format_and_names_stacked_branches() {
        let single = vec![Some(InFlightBranch {
            slot_index: 0,
            label: "the staged changes".to_owned(),
            review_id: Uuid::nil(),
            url: Url::parse("https://app.proofline.sh/reviews/0").unwrap(),
            delay_secs: FIRST_POLL_SECONDS,
            last_detail: None,
            last_status: Some("RUNNING".to_owned()),
            next_poll_at: None,
            reading: false,
        })];
        assert_eq!(
            format_progress_phase(&single, false).as_deref(),
            Some("Review is RUNNING")
        );

        let stacked = vec![
            Some(InFlightBranch {
                slot_index: 0,
                label: "live-a".to_owned(),
                review_id: Uuid::nil(),
                url: Url::parse("https://app.proofline.sh/reviews/1").unwrap(),
                delay_secs: FIRST_POLL_SECONDS,
                last_detail: None,
                last_status: Some("PENDING".to_owned()),
                next_poll_at: None,
                reading: false,
            }),
            None,
            Some(InFlightBranch {
                slot_index: 2,
                label: "live-c".to_owned(),
                review_id: Uuid::nil(),
                url: Url::parse("https://app.proofline.sh/reviews/3").unwrap(),
                delay_secs: FIRST_POLL_SECONDS,
                last_detail: None,
                last_status: Some("RUNNING".to_owned()),
                next_poll_at: None,
                reading: false,
            }),
        ];
        assert_eq!(
            format_progress_phase(&stacked, true).as_deref(),
            Some("live-a: PENDING, live-c: RUNNING")
        );
    }

    #[test]
    fn accepted_unreadable_counts_as_incomplete_and_preserves_observed_findings() {
        let url = Url::parse("https://app.proofline.sh/reviews/0190f3a0").unwrap();
        let unreadable_empty = vec![(
            "main".to_owned(),
            accepted_unreadable(
                Uuid::nil(),
                url.clone(),
                "HTTP 502: bad gateway".to_owned(),
                None,
            ),
        )];
        let warn = settings(Mode::Block, Severity::Serious, Mode::Warn);
        assert_eq!(
            conclude(Hook::PrePush, &warn, &unreadable_empty, 0),
            Verdict::Done
        );
        let block_incomplete = settings(Mode::Warn, Severity::Serious, Mode::Block);
        assert_eq!(
            conclude(Hook::PrePush, &block_incomplete, &unreadable_empty, 0),
            Verdict::Blocked
        );

        let observed = review_with_status(
            Uuid::nil(),
            "RUNNING",
            Some(code("RUNNING", None, &[finding("SERIOUS", "OPEN")])),
            &[],
        );
        let unreadable_with_finding = vec![(
            "main".to_owned(),
            accepted_unreadable(
                Uuid::nil(),
                url,
                "HTTP 502: bad gateway".to_owned(),
                Some(Box::new(observed)),
            ),
        )];
        assert_eq!(
            conclude(Hook::PrePush, &warn, &unreadable_with_finding, 0),
            Verdict::Blocked
        );
    }

    #[tokio::test(start_paused = true)]
    async fn stacked_140s_reviews_finish_concurrently_under_300s_deadline() {
        let start = tokio::time::Instant::now();
        let timeout = Duration::from_secs(300);
        let deadline = start + timeout;
        let ids: [Uuid; 3] = [
            "0190f3a0-0000-7000-8000-000000000101".parse().unwrap(),
            "0190f3a0-0000-7000-8000-000000000102".parse().unwrap(),
            "0190f3a0-0000-7000-8000-000000000103".parse().unwrap(),
        ];
        let next_id = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let upload_order = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));

        let upload_ids = ids;
        let upload_counter = Arc::clone(&next_id);
        let recorded_uploads = Arc::clone(&upload_order);
        let results = orchestrate_reviews(
            vec![
                fake_pending(0, "live-a"),
                fake_pending(1, "live-b"),
                fake_pending(2, "live-c"),
            ],
            timeout,
            deadline,
            move |changes| {
                let idx = upload_counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let id = upload_ids[idx];
                let recorded = Arc::clone(&recorded_uploads);
                async move {
                    recorded.lock().unwrap().push(changes.patch);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    let url =
                        Url::parse(&format!("https://app.proofline.sh/reviews/{id}")).unwrap();
                    Ok((id, url))
                }
            },
            move |review_id| async move {
                let elapsed = tokio::time::Instant::now().saturating_duration_since(start);
                // Branch 2 completes at 140s, branch 0 at 140s, branch 1 at 140s:
                // serially this would exceed 300s; concurrently all three finish
                // on the poll right after 140s (~195s total, well within 300s).
                let ready_at = Duration::from_secs(140);
                if elapsed >= ready_at {
                    let detail = review_with_status(
                        review_id,
                        "COMPLETED",
                        Some(code("COMPLETED", None, &[])),
                        &[],
                    );
                    Ok((Box::new(detail), Some(Outcome::Completed)))
                } else {
                    let detail = review_with_status(review_id, "RUNNING", None, &[]);
                    Ok((Box::new(detail), None))
                }
            },
        )
        .await;

        let elapsed = tokio::time::Instant::now().saturating_duration_since(start);
        assert!(
            elapsed < Duration::from_secs(210),
            "all three 140s reviews should finish concurrently well below 300s, took {elapsed:?}"
        );
        assert_eq!(results.len(), 3);
        for (_, report) in results {
            match report {
                Report::Read { state, .. } => assert_eq!(state, Some(Outcome::Completed)),
                other => panic!("expected completed read, got {other:?}"),
            }
        }
        let uploads = upload_order.lock().unwrap();
        assert_eq!(uploads.len(), 3);
        assert!(uploads[0].contains("live-a"));
        assert!(uploads[1].contains("live-b"));
        assert!(uploads[2].contains("live-c"));
    }

    #[tokio::test(start_paused = true)]
    async fn deadline_during_in_flight_upload_still_preserves_accepted_review_id() {
        let start = tokio::time::Instant::now();
        let timeout = Duration::from_secs(2);
        let deadline = start + timeout;
        let accepted_id: Uuid = "0190f3a0-0000-7000-8000-000000000201".parse().unwrap();

        let results = orchestrate_reviews(
            vec![fake_pending(0, "live-a"), fake_pending(1, "live-b")],
            timeout,
            deadline,
            move |_| async move {
                // Slow POST finishes after the 2s poll deadline.
                tokio::time::sleep(Duration::from_secs(3)).await;
                let url =
                    Url::parse(&format!("https://app.proofline.sh/reviews/{accepted_id}")).unwrap();
                Ok((accepted_id, url))
            },
            |_| async move { panic!("no read should start after the deadline") },
        )
        .await;

        let by_slot: std::collections::HashMap<usize, Report> = results.into_iter().collect();
        match &by_slot[&0] {
            Report::AcceptedUnreadable(unreadable) => {
                assert_eq!(unreadable.review_id, accepted_id);
                assert_eq!(unreadable.reason, DEADLINE_BEFORE_READ);
            }
            other => panic!("expected AcceptedUnreadable for slow in-flight POST, got {other:?}"),
        }
        match &by_slot[&1] {
            Report::Unreviewed(reason) => assert_eq!(reason, DEADLINE_BEFORE_UPLOAD),
            other => panic!("expected Unreviewed for post-deadline queued branch, got {other:?}"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn failed_upload_on_one_branch_does_not_abort_sibling_branches() {
        let start = tokio::time::Instant::now();
        let timeout = Duration::from_secs(60);
        let deadline = start + timeout;
        let sibling_id: Uuid = "0190f3a0-0000-7000-8000-000000000202".parse().unwrap();
        let attempt = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let counter = Arc::clone(&attempt);
        let results = orchestrate_reviews(
            vec![fake_pending(0, "broken-a"), fake_pending(1, "healthy-b")],
            timeout,
            deadline,
            move |_| {
                let idx = counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async move {
                    if idx == 0 {
                        bail!("HTTP 500: internal error");
                    }
                    let url = Url::parse(&format!("https://app.proofline.sh/reviews/{sibling_id}"))
                        .unwrap();
                    Ok((sibling_id, url))
                }
            },
            move |review_id| async move {
                let detail = review_with_status(
                    review_id,
                    "COMPLETED",
                    Some(code("COMPLETED", None, &[])),
                    &[],
                );
                Ok((Box::new(detail), Some(Outcome::Completed)))
            },
        )
        .await;

        let by_slot: std::collections::HashMap<usize, Report> = results.into_iter().collect();
        match &by_slot[&0] {
            Report::Unreviewed(reason) => assert!(reason.contains("500"), "{reason}"),
            other => panic!("expected Unreviewed for failed upload, got {other:?}"),
        }
        match &by_slot[&1] {
            Report::Read {
                review_id, state, ..
            } => {
                assert_eq!(*review_id, sibling_id);
                assert_eq!(*state, Some(Outcome::Completed));
            }
            other => panic!("expected sibling branch to complete, got {other:?}"),
        }
    }
}
