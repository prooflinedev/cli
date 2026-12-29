//! Requests a whole-repository review of one ref or commit.
//!
//! A whole-repository review spends credits, so the budget has no default, the request carries an
//! identity the caller can reuse, and the CLI never repeats the POST itself.

use std::io::Write as _;

use anyhow::bail;
use clap::Args;
use uuid::Uuid;

use crate::api::{Api, ApiError, PRIVATE_BETA_GUIDANCE};
use crate::model::{ScanRequest, ScanResponse};
use crate::{
    FailedReads, OutputArgs, OutputFormat, RepositoryArgs, Verdict, git, say, show, text, tools,
};

#[derive(Debug, Args)]
pub(crate) struct ScanArgs {
    /// Branch, tag or other ref to resolve once. For GitLab, name the
    /// project's default branch.
    #[arg(
        long = "ref",
        value_name = "REF",
        conflicts_with = "commit",
        required_unless_present = "commit"
    )]
    git_ref: Option<String>,
    /// Exact full SHA to review on GitHub.
    #[arg(long, value_name = "SHA")]
    commit: Option<String>,
    /// Credits the whole review may spend. Required, so a review never spends
    /// without a number you chose. The organization's on-demand limit caps it.
    #[arg(
        long,
        value_name = "CREDITS",
        value_parser = clap::value_parser!(i64).range(1..)
    )]
    budget: i64,
    /// Identity of this request. Repeating it returns the first resolution
    /// instead of starting another review. Omit it to get a fresh one, printed first.
    #[arg(long, value_name = "UUID")]
    request_id: Option<Uuid>,
    /// Return the review's link without waiting for its result.
    #[arg(long)]
    no_wait: bool,
    #[command(flatten)]
    repository: RepositoryArgs,
    #[command(flatten)]
    output: OutputArgs,
}

/// The request body, checked before anything is sent.
pub(crate) fn request(args: &ScanArgs) -> anyhow::Result<ScanRequest> {
    let commit_sha = args.commit.as_deref().map(git::commit_sha).transpose()?;
    let git_ref = args.git_ref.as_deref().map(str::trim).map(str::to_owned);
    if git_ref.as_deref() == Some("") {
        bail!("--ref is empty; name a branch, a tag or another ref");
    }
    Ok(ScanRequest {
        request_id: args.request_id.unwrap_or_else(Uuid::now_v7),
        budget_credits: args.budget,
        git_ref,
        commit_sha,
    })
}

/// A whole-repository review refusal that more scope or repository access fixes, and the fix.
fn scan_sign_in(error: impl Into<anyhow::Error>) -> anyhow::Error {
    crate::hinted(
        error,
        "this sign-in cannot request whole-repository reviews",
        "run `proofline login --add-scope scans:request`, and have the token's repositories include this one",
    )
}

/// The whole-repository review request's 403, explained by the cause its problem `code` names.
/// Signing in again cannot raise the organization's limit or grant a provider role.
fn scan_refused(error: ApiError) -> anyhow::Error {
    // A server that predates `private_beta_required` sends this refusal
    // without a code, and only this detail tells it from a scope failure.
    const LEGACY_PRIVATE_BETA_REASON: &str = "Scans and audits are in private beta. An organization administrator can request access in Settings → Private beta.";
    if error.is_private_beta_required()
        || matches!(&error, ApiError::Problem { detail, .. } if detail == LEGACY_PRIVATE_BETA_REASON)
    {
        return anyhow::anyhow!(
            "Whole-repository reviews are part of the Scheduled scans private beta. {PRIVATE_BETA_GUIDANCE}"
        );
    }
    match error.code() {
        Some("on_demand_scans_off") => anyhow::anyhow!(
            "{error}. Ask an organization administrator to raise the on-demand whole-repository review limit in review settings."
        ),
        Some("repository_write_access_required") => {
            anyhow::anyhow!("{error}. Ask a repository administrator on GitHub for write access.")
        }
        // The GitLab Owner refusal has no problem code. Keep the role
        // requirement visible without suggesting a broader token.
        None if matches!(&error, ApiError::Problem { detail, .. } if detail.contains("GitLab")) => {
            error.into()
        }
        _ => scan_sign_in(error),
    }
}

pub(crate) async fn run(
    api: &Api,
    args: &ScanArgs,
    request: &ScanRequest,
) -> anyhow::Result<Verdict> {
    let (name, repository_id) =
        match crate::resolve_repository(api, &args.repository, crate::RepositoryRead::Scan).await {
            Err(error)
                if error.downcast_ref::<ApiError>().is_some_and(|error| {
                    error.status() == Some(403) && !error.is_private_beta_required()
                }) =>
            {
                return Err(scan_sign_in(error));
            }
            resolved => resolved?,
        };
    let name = text::terminal_safe(&name);
    let target = request
        .commit_sha
        .as_deref()
        .or(request.git_ref.as_deref())
        .map(text::terminal_safe)
        .unwrap_or_default();
    // Said before the request, so a timeout still leaves the caller an
    // identity that cannot start a second review.
    say(&format!(
        "Requesting a whole-repository review of {name} at {target} with a budget of {} credits (request {}).",
        request.budget_credits, request.request_id
    ));
    let response = match api.request_scan(repository_id, request).await {
        Ok(response) => response,
        Err(error) if error.status() == Some(403) => return Err(scan_refused(error)),
        // The review may have started, so the caller gets the one retry that
        // cannot start a second one, and an exit code that says "unknown".
        Err(error) if uncertain(&error) => {
            say(&format!("proofline: {error}"));
            say(&format!(
                "The whole-repository review may have started. Repeat with --request-id {} to read its first resolution instead of starting a second one.",
                request.request_id
            ));
            return Ok(Verdict::Unavailable);
        }
        // A definite refusal created nothing; the server's reason is enough.
        Err(error) => return Err(error.into()),
    };
    if args.output.json && response.review_id.is_none() {
        // Scripts read the resolution from stdout even when no review started.
        tools::json(&serde_json::to_value(&response)?)?;
    }
    let review_id = resolved(&response, request)?;
    say(&format!(
        "{} whole-repository review, resolution {}.",
        if response.outcome == "EXISTING" {
            "Found the existing"
        } else {
            "Started a"
        },
        response.resolution_id
    ));
    if args.no_wait {
        return link(api, args, &response, review_id);
    }
    match show(
        api,
        review_id,
        true,
        FailedReads::after_an_answer(),
        &args.output,
        OutputFormat::from_json(args.output.json),
        None,
    )
    .await
    {
        // A sign-in that may request whole-repository reviews need not read
        // reviews. The review
        // has started, so the caller gets its link instead of an error.
        Err(error) if error.downcast_ref::<ApiError>().and_then(ApiError::status) == Some(403) => {
            say(
                "This sign-in cannot read reviews, so the CLI does not wait for the result; open the whole-repository review's link instead.",
            );
            link(api, args, &response, review_id)
        }
        verdict => verdict,
    }
}

/// The started review's link, as `--no-wait` prints it.
fn link(
    api: &Api,
    args: &ScanArgs,
    response: &ScanResponse,
    review_id: Uuid,
) -> anyhow::Result<Verdict> {
    let url = api.review_url(review_id);
    if args.output.json {
        return tools::json(&serde_json::json!({
            "outcome": response.outcome,
            "resolution_id": response.resolution_id,
            "review_id": review_id,
            "review_url": url.as_str(),
        }));
    }
    writeln!(std::io::stdout().lock(), "{url}")?;
    Ok(Verdict::Done)
}

/// Whether a failed request leaves its outcome unknown: the server may have
/// recorded it before the connection, its body or its answer failed.
const fn uncertain(error: &ApiError) -> bool {
    match error {
        ApiError::Transport { .. } | ApiError::Protocol { .. } => true,
        ApiError::Problem { status, .. } => *status >= 500,
        // A renewal fails before its request is sent.
        ApiError::Renewal { .. } => false,
    }
}

/// The whole-repository review's id, or the reason there is none.
fn resolved(response: &ScanResponse, request: &ScanRequest) -> anyhow::Result<Uuid> {
    match (response.outcome.as_str(), response.review_id) {
        ("CREATED" | "EXISTING", Some(review_id)) => Ok(review_id),
        ("CREATED", None) => bail!(
            "the server reported a whole-repository review but named no review for resolution {}",
            response.resolution_id
        ),
        ("REPOSITORY_UNAVAILABLE", _) | ("EXISTING", None) => {
            let provider = match response.provider.as_deref() {
                Some("gitlab") => "GitLab",
                Some("github") | None => "GitHub",
                Some(_) => "The source provider",
            };
            bail!(
                "{provider} could not resolve the request, so no whole-repository review started and nothing was spent (resolution {}). Repeating request {} returns this same answer. To ask again, omit --request-id",
                response.resolution_id,
                request.request_id
            )
        }
        (other, _) => bail!(
            "the server answered with the unknown whole-repository review outcome {}; update this CLI with `proofline update`",
            text::one_line(other)
        ),
    }
}
