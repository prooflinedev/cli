//! Versioned, read-only checkpoint evidence for one exact GitHub Actions run
//! attempt and one immutable local Git revision.

mod evaluate;
mod evidence;
mod github;
mod manifest;

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use anyhow::{Context as _, bail};
use clap::{Args, Subcommand};

use crate::Verdict;
use crate::git;
use evaluate::{DependencyStatus, Expected, PolicyStatus};
use evidence::{
    DependencyEvidence, Evidence, RepositoryEvidence, RevisionEvidence, RunEvidence,
    SourceEvidence, WorkflowEvidence,
};

const WORKFLOW_LIMIT: usize = 1 << 20;

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Verify one milestone against one exact GitHub workflow run attempt.
    Verify(VerifyArgs),
    /// Render a saved checkpoint without fetching or reevaluating evidence.
    Report(ReportArgs),
}

#[derive(Debug, Args)]
pub(crate) struct VerifyArgs {
    /// Repository-relative manifest path, read from --commit rather than the working tree.
    #[arg(long, value_name = "PATH")]
    manifest: PathBuf,
    /// Milestone ID selected from the committed manifest.
    #[arg(long)]
    milestone: String,
    /// GitHub.com repository in OWNER/NAME form.
    #[arg(long)]
    repo: String,
    /// Exact full SHA-1 or SHA-256 commit tested by the producer run.
    #[arg(long)]
    commit: String,
    /// Exact full ancestor SHA for an explicitly bounded range.
    #[arg(long)]
    base: Option<String>,
    /// GitHub Actions workflow run ID.
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    run: u64,
    /// Positive workflow run attempt number.
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    attempt: u64,
    /// Required prior checkpoint as MILESTONE=PATH; repeat for dependencies.
    #[arg(long, value_name = "MILESTONE=PATH")]
    prior: Vec<PriorArgument>,
    /// New directory in which checkpoint.json, summary.md and checksums are written.
    #[arg(long)]
    out: PathBuf,
    /// Also emit exactly the saved checkpoint JSON to standard output.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct ReportArgs {
    /// Saved checkpoint.json to render without network access.
    checkpoint: PathBuf,
}

#[derive(Debug, Clone)]
struct PriorArgument {
    milestone: String,
    path: PathBuf,
}

impl FromStr for PriorArgument {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (milestone, path) = value
            .split_once('=')
            .filter(|(milestone, path)| !milestone.is_empty() && !path.is_empty())
            .ok_or_else(|| "write a prior checkpoint as MILESTONE=PATH".to_owned())?;
        if milestone.len() > 100
            || !milestone
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            return Err("prior milestone has an invalid ID".to_owned());
        }
        Ok(Self {
            milestone: milestone.to_owned(),
            path: PathBuf::from(path),
        })
    }
}

#[derive(Debug)]
struct LocalContext {
    task: String,
    milestone: manifest::Milestone,
    repository: String,
    revision: RevisionEvidence,
    manifest: SourceEvidence,
    workflow: SourceEvidence,
    dependencies: Vec<DependencyEvidence>,
    dependency_status: DependencyStatus,
}

pub(crate) async fn run(command: Command) -> anyhow::Result<Verdict> {
    match command {
        Command::Verify(args) => verify(args).await,
        Command::Report(args) => report(&args.checkpoint),
    }
}

async fn verify(args: VerifyArgs) -> anyhow::Result<Verdict> {
    manifest::repository_name(&args.repo)?;
    let requested_head = git::commit_sha(&args.commit)?;
    let requested_base = args.base.as_deref().map(git::commit_sha).transpose()?;
    let cwd = std::env::current_dir()?;
    let root = git::root(&cwd).await?;
    let local_repository = git::remote_repository_in(&root, "origin").await?;
    if !local_repository.host.eq_ignore_ascii_case("github.com")
        || !local_repository.full_name.eq_ignore_ascii_case(&args.repo)
    {
        bail!(
            "the checkout's origin is {}/{}, not github.com/{}",
            local_repository.host,
            local_repository.full_name,
            args.repo
        );
    }
    if args.manifest.is_absolute() {
        bail!("--manifest must be repository-relative");
    }
    let manifest_path = args
        .manifest
        .to_str()
        .context("--manifest must be valid UTF-8")?;
    let manifest_blob =
        git::blob_at_commit(&root, &requested_head, manifest_path, manifest::MAX_BYTES).await?;
    let manifest = manifest::Manifest::parse(&manifest_blob.bytes)?;
    if !manifest
        .repository
        .full_name
        .eq_ignore_ascii_case(&args.repo)
    {
        bail!(
            "checkpoint manifest names repository {:?}, not {:?}",
            manifest.repository.full_name,
            args.repo
        );
    }
    let milestone = manifest.milestone(&args.milestone)?.clone();
    let workflow_blob = git::blob_at_commit(
        &root,
        &manifest_blob.commit,
        &milestone.github.workflow_path,
        WORKFLOW_LIMIT,
    )
    .await?;
    let revision = revision(&root, &manifest_blob.commit, requested_base.as_deref()).await?;
    let (dependencies, dependency_status) =
        dependencies(&root, &manifest, &milestone, &revision.head, &args.prior).await?;
    let context = LocalContext {
        task: manifest.task,
        milestone,
        repository: args.repo,
        revision,
        manifest: source(&manifest_blob),
        workflow: source(&workflow_blob),
        dependencies,
        dependency_status,
    };

    let collected = github::Collector::github()?
        .collect(&context.repository, args.run, args.attempt)
        .await;
    let (record, verdict) = match collected {
        Ok(collected) => from_collected(&context, collected, args.run, args.attempt),
        Err(github::CollectError::Rejected(reason)) => {
            let evaluation = evaluate::without_remote(
                &context.milestone,
                context.dependency_status,
                PolicyStatus::Rejected,
                reason,
            );
            (
                record(&context, None, evaluation),
                Verdict::CheckpointRejected,
            )
        }
        Err(github::CollectError::Unavailable(reason)) => {
            let policy = match context.dependency_status {
                DependencyStatus::Rejected => PolicyStatus::Rejected,
                DependencyStatus::Unsatisfied => PolicyStatus::Unsatisfied,
                DependencyStatus::Satisfied | DependencyStatus::Missing => {
                    PolicyStatus::Unavailable
                }
            };
            let evaluation = evaluate::without_remote(
                &context.milestone,
                context.dependency_status,
                policy,
                reason,
            );
            let verdict = verdict(policy);
            (record(&context, None, evaluation), verdict)
        }
    };
    let output = evidence::persist(&args.out, &record)?;
    if args.json {
        record.write_stdout()?;
    }
    crate::say(&format!(
        "checkpoint {} written to {}",
        policy_name(record.evaluation.policy),
        output.display()
    ));
    Ok(verdict)
}

fn from_collected(
    context: &LocalContext,
    collected: github::Collected,
    run_id: u64,
    attempt: u64,
) -> (Evidence, Verdict) {
    let evaluated = if context
        .dependencies
        .iter()
        .all(|dependency| dependency.github_repository_id == collected.run.repository.id)
    {
        evaluate::evaluate(
            &context.milestone,
            &collected,
            Expected {
                repository: &context.repository,
                head: &context.revision.head,
                run_id,
                attempt,
            },
            context.dependency_status,
        )
    } else {
        Err("a dependency record names a different GitHub repository ID".to_owned())
    };
    let evaluation = match evaluated {
        Ok(evaluation) => evaluation,
        Err(reason) => evaluate::without_remote(
            &context.milestone,
            context.dependency_status,
            PolicyStatus::Rejected,
            reason,
        ),
    };
    let result = verdict(evaluation.policy);
    (record(context, Some(&collected), evaluation), result)
}

fn record(
    context: &LocalContext,
    collected: Option<&github::Collected>,
    evaluation: evaluate::Evaluation,
) -> Evidence {
    let repository = RepositoryEvidence {
        host: "github.com".to_owned(),
        requested_full_name: context.repository.clone(),
        canonical_full_name: collected.map(|value| value.run.repository.full_name.clone()),
        github_id: collected.map(|value| value.run.repository.id),
    };
    let workflow = collected.map(|value| WorkflowEvidence {
        id: value.workflow.id,
        path: value.workflow.path.clone(),
        state: value.workflow.state.clone(),
        html_url: github::safe_link(value.workflow.html_url.as_deref()),
        source: context.workflow.clone(),
    });
    let run = collected.map(|value| RunEvidence {
        id: value.run.id,
        attempt: value.run.run_attempt,
        event: value.run.event.clone(),
        head_sha: value.run.head_sha.clone(),
        status: value.run.status.clone(),
        conclusion: value.run.conclusion.clone(),
        html_url: github::safe_link(value.run.html_url.as_deref()),
        created_at: value.run.created_at.clone(),
        updated_at: value.run.updated_at.clone(),
        run_started_at: value.run.run_started_at.clone(),
    });
    Evidence {
        schema: evidence::FORMAT.to_owned(),
        cli_version: env!("CARGO_PKG_VERSION").to_owned(),
        source_class: "github_api".to_owned(),
        task: context.task.clone(),
        milestone: context.milestone.id.clone(),
        purpose: context.milestone.purpose.clone(),
        repository,
        revision: context.revision.clone(),
        manifest: context.manifest.clone(),
        workflow,
        run,
        dependencies: context.dependencies.clone(),
        evaluation,
        verification_scope: "acceptance_checks_only".to_owned(),
        limitations: vec![
            "GitHub associates the run with a commit; this is not cryptographic proof of every command the workflow executed.".to_owned(),
            "The CLI trusts the committed workflow's job names and test semantics and does not read logs or artifacts.".to_owned(),
            "This record does not establish production rollout safety or a hosted Proofline review.".to_owned(),
            "The offline report describes saved observations and does not refresh current GitHub state.".to_owned(),
        ],
        observed_at_unix: Evidence::now(),
    }
}

async fn revision(root: &Path, head: &str, base: Option<&str>) -> anyhow::Result<RevisionEvidence> {
    if let Some(base) = base {
        if base.eq_ignore_ascii_case(head) {
            bail!("--base and --commit must name different commits");
        }
        if !git::is_ancestor(root, base, head).await? {
            bail!("--base {base} is not an ancestor of --commit {head}");
        }
        Ok(RevisionEvidence {
            head: head.to_owned(),
            base: base.to_owned(),
            kind: "range".to_owned(),
            convention: "explicit_ancestor_to_head".to_owned(),
        })
    } else {
        let change = git::pushed_commit(root, head).await?;
        Ok(RevisionEvidence {
            head: change.head_commit_sha,
            base: change.base_commit_sha,
            kind: "commit".to_owned(),
            convention: "first_parent".to_owned(),
        })
    }
}

async fn dependencies(
    root: &Path,
    manifest: &manifest::Manifest,
    milestone: &manifest::Milestone,
    head: &str,
    supplied: &[PriorArgument],
) -> anyhow::Result<(Vec<DependencyEvidence>, DependencyStatus)> {
    let mut priors = BTreeMap::new();
    for prior in supplied {
        if priors
            .insert(prior.milestone.as_str(), &prior.path)
            .is_some()
        {
            bail!(
                "--prior names milestone {:?} more than once",
                prior.milestone
            );
        }
    }
    let expected: BTreeSet<_> = milestone.depends_on.iter().map(String::as_str).collect();
    if let Some(extra) = priors.keys().find(|id| !expected.contains(**id)) {
        bail!(
            "--prior supplies milestone {extra:?}, which {:?} does not depend on",
            milestone.id
        );
    }
    let mut records = Vec::new();
    let mut status = DependencyStatus::Satisfied;
    for id in &milestone.depends_on {
        let Some(path) = priors.get(id.as_str()) else {
            status = combine(status, DependencyStatus::Missing);
            continue;
        };
        let Ok((prior, bytes)) = Evidence::read(path) else {
            status = combine(status, DependencyStatus::Rejected);
            continue;
        };
        let github_repository_id = prior.repository.github_id;
        let identity_matches = prior.source_class == "github_api"
            && prior.task == manifest.task
            && prior.milestone == *id
            && prior.repository.host.eq_ignore_ascii_case("github.com")
            && prior
                .repository
                .requested_full_name
                .eq_ignore_ascii_case(&manifest.repository.full_name)
            && prior
                .repository
                .canonical_full_name
                .as_deref()
                .is_some_and(|name| name.eq_ignore_ascii_case(&manifest.repository.full_name))
            && github_repository_id.is_some();
        let ancestry = git::commit_sha(&prior.revision.head)
            .ok()
            .is_some_and(|prior_head| prior_head != head);
        let ancestry = if identity_matches && ancestry {
            git::is_ancestor(root, &prior.revision.head, head).await?
        } else {
            false
        };
        if !identity_matches || !ancestry {
            status = combine(status, DependencyStatus::Rejected);
        } else if prior.evaluation.policy != PolicyStatus::Satisfied {
            status = combine(status, DependencyStatus::Unsatisfied);
        }
        if let Some(github_repository_id) = github_repository_id {
            records.push(DependencyEvidence {
                milestone: id.clone(),
                sha256: evidence::sha256(&bytes),
                head: prior.revision.head,
                policy: prior.evaluation.policy,
                source_class: prior.source_class,
                github_repository_id,
            });
        }
    }
    Ok((records, status))
}

const fn combine(current: DependencyStatus, candidate: DependencyStatus) -> DependencyStatus {
    use DependencyStatus::{Missing, Rejected, Satisfied, Unsatisfied};
    match (current, candidate) {
        (Rejected, _) | (_, Rejected) => Rejected,
        (Unsatisfied, _) | (_, Unsatisfied) => Unsatisfied,
        (Missing, _) | (_, Missing) => Missing,
        (Satisfied, Satisfied) => Satisfied,
    }
}

fn source(blob: &git::CommitBlob) -> SourceEvidence {
    SourceEvidence {
        commit: blob.commit.clone(),
        path: blob.path.clone(),
        git_object: blob.object_id.clone(),
        sha256: evidence::sha256(&blob.bytes),
    }
}

fn report(path: &Path) -> anyhow::Result<Verdict> {
    let (evidence, _) = Evidence::read(path)?;
    write!(std::io::stdout().lock(), "{}", evidence.summary())?;
    Ok(Verdict::Done)
}

const fn verdict(policy: PolicyStatus) -> Verdict {
    match policy {
        PolicyStatus::Satisfied => Verdict::Done,
        PolicyStatus::Unsatisfied => Verdict::CheckpointFailed,
        PolicyStatus::Incomplete => Verdict::NotComplete,
        PolicyStatus::Rejected => Verdict::CheckpointRejected,
        PolicyStatus::Unavailable => Verdict::Unavailable,
    }
}

const fn policy_name(policy: PolicyStatus) -> &'static str {
    match policy {
        PolicyStatus::Satisfied => "SATISFIED",
        PolicyStatus::Unsatisfied => "UNSATISFIED",
        PolicyStatus::Incomplete => "INCOMPLETE",
        PolicyStatus::Rejected => "REJECTED",
        PolicyStatus::Unavailable => "UNAVAILABLE",
    }
}
