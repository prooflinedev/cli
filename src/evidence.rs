//! Read-only inspection of commit-pinned pull-request source evidence against
//! the local Git checkout.
//!
//! Two independent questions are answered for each eligible primary-repository
//! file reference:
//! 1. Whether the raw immutable Git blob bytes at the reviewed commit match
//!    Proofline's recorded `file_sha256`.
//! 2. Whether the cited path's Git blob object identity at a single immutable
//!    snapshot of local `HEAD` equals or differs from a known regular-file blob
//!    at the reviewed commit (without independently reading both blobs' bytes
//!    or assuming branch ancestry).
//!
//! Neither observation establishes AI reasoning correctness, finding validity,
//! or whether a finding has been resolved.

mod inspect;
mod render;
mod report;

#[cfg(test)]
mod tests;

use std::io::Write as _;
use std::path::Path;

use anyhow::bail;
use clap::{Args, Subcommand};
use uuid::Uuid;

use crate::api::Api;
use crate::git::inspection::{self, InspectionLimits};
use crate::git::{self, GitError};
use crate::outcome;
use crate::text::one_line;
use crate::{RepositoryRead, SourceProvider, Verdict};

use self::report::InspectionReport;

#[derive(Debug, Subcommand)]
pub(crate) enum EvidenceCommand {
    /// Inspect commit-pinned source evidence of a pull-request review against
    /// the local Git checkout.
    Inspect(InspectArgs),
}

#[derive(Debug, Args)]
pub(crate) struct InspectArgs {
    /// Review ID to inspect.
    review_id: Uuid,
    /// Print JSON instead of text.
    #[arg(long)]
    json: bool,
    /// Git remote that names this checkout's repository.
    #[arg(long, default_value = "origin")]
    remote: String,
    /// Source provider. Defaults to GitLab on gitlab.com and GitHub on other hosts.
    #[arg(long, env = "PROOFLINE_SOURCE_PROVIDER")]
    source_provider: Option<SourceProvider>,
}

pub(crate) async fn run(api: &Api, args: &InspectArgs) -> anyhow::Result<Verdict> {
    let report = inspect_checkout(api, Path::new("."), args, InspectionLimits::default()).await?;
    let mut stdout = std::io::stdout().lock();
    if args.json {
        writeln!(stdout, "{}", serde_json::to_string_pretty(&report)?)?;
    } else {
        write!(stdout, "{}", render::render(&report))?;
    }
    Ok(Verdict::Done)
}

async fn inspect_checkout(
    api: &Api,
    dir: &Path,
    args: &InspectArgs,
    limits: InspectionLimits,
) -> anyhow::Result<InspectionReport> {
    let remote = inspection::remote_repository_in(dir, &args.remote, limits)
        .await
        .map_err(|error| match error {
            GitError::UnknownRemote => anyhow::anyhow!(
                "the Git remote {:?} does not name a hosted repository; configure a hosted remote or select one with --remote",
                one_line(&args.remote)
            ),
            other => other.into(),
        })?;
    let provider = match (args.source_provider, remote.host.as_str()) {
        (Some(provider), _) => provider,
        (None, "gitlab.com") => SourceProvider::Gitlab,
        (None, _) => SourceProvider::Github,
    };
    let (local_repo_name, local_repo_id) = api
        .resolve_source(provider.as_str(), &remote, RepositoryRead::History)
        .await?;
    let (_raw, detail) = api.review(args.review_id).await?;
    outcome::same_review(&detail, args.review_id)?;

    let Some(review_repo_id) = detail.repository_id else {
        bail!(
            "review {} records no repository identity; evidence inspection requires a repository-bound review",
            detail.id
        );
    };
    if review_repo_id != local_repo_id {
        let review_repo = detail
            .repository_full_name
            .as_deref()
            .map_or_else(|| review_repo_id.to_string(), one_line);
        bail!(
            "review {} belongs to repository {} ({review_repo_id}), not the local checkout's repository {} ({local_repo_id})",
            detail.id,
            review_repo,
            one_line(&local_repo_name)
        );
    }
    if detail.kind != "PULL_REQUEST" {
        bail!(
            "review {} has kind {}; evidence inspection supports only commit-pinned pull-request reviews",
            detail.id,
            one_line(&detail.kind)
        );
    }
    let Some(reviewed_head_sha) = detail
        .head_commit_sha
        .as_deref()
        .and_then(|raw| git::commit_sha(raw).ok())
    else {
        bail!(
            "review {} does not record a full head commit SHA; evidence inspection requires a commit-pinned pull-request head",
            detail.id
        );
    };

    inspection::ensure_no_partial_clone(dir, limits).await?;
    let local_head_sha = inspection::head_in(dir, limits).await?;
    let repo_name = detail
        .repository_full_name
        .as_deref()
        .filter(|name| !name.trim().is_empty())
        .map_or(local_repo_name, str::to_owned);

    Ok(inspect::inspect_review(
        dir,
        &detail,
        review_repo_id,
        repo_name,
        reviewed_head_sha,
        local_head_sha,
        limits,
    )
    .await)
}
