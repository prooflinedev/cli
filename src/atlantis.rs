//! The commit an Atlantis `run` step tests. Atlantis's `merge` checkout
//! strategy checks out a merge commit it makes locally and never pushes, so
//! the checkout's `HEAD` is not a commit Proofline reviewed. Atlantis names
//! the pull request's head in `HEAD_COMMIT` under either strategy.

use anyhow::{anyhow, bail};

use crate::git;

const HEAD_COMMIT: &str = "HEAD_COMMIT";
/// Atlantis sets this for every step of a workflow, and not for pre-workflow
/// or post-workflow hooks. `HEAD_COMMIT` alone could be any tool's variable.
/// `ATLANTIS_COMMIT` is never read: Atlantis does not document it for
/// workflow steps.
const RUN_STEP: &str = "ATLANTIS_TERRAFORM_VERSION";

/// The head of the pull request an Atlantis `run` step plans, or `None`
/// outside one. Inside one, a `HEAD_COMMIT` that names no full SHA is an
/// error, so no other runner's variable is read in its place. Bitbucket Cloud
/// truncates `HEAD_COMMIT` to 12 characters; that is refused, never expanded.
pub fn commit_under_test() -> anyhow::Result<Option<String>> {
    let set = |name| {
        std::env::var_os(name)
            .map(|value| value.to_string_lossy().into_owned())
            .filter(|value| !value.trim().is_empty())
    };
    if set(RUN_STEP).is_none() {
        return Ok(None);
    }
    let Some(head) = set(HEAD_COMMIT) else {
        bail!(
            "{RUN_STEP} is set, so this is an Atlantis workflow step, but {HEAD_COMMIT} names no \
             commit; name the pull request's full head commit SHA with --commit"
        );
    };
    git::commit_sha(&head).map(Some).map_err(|_| {
        let found = head.trim();
        let truncated = if found.len() == 12 && found.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            " (Bitbucket Cloud truncates it to 12 characters)"
        } else {
            ""
        };
        anyhow!(
            "Atlantis set {HEAD_COMMIT} to {head:?}, which is not a full commit SHA{truncated}; \
             name the pull request's full head commit SHA with --commit"
        )
    })
}
