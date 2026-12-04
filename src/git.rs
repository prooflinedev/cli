//! What the current checkout names: its source repository, its commit and its
//! local changes.

use std::path::{Path, PathBuf};
use std::process::Stdio;

use tokio::io::{AsyncRead, AsyncReadExt as _};
use tokio::process::{Child, Command};

/// The largest patch the server reviews.
pub const MAX_PATCH_BYTES: usize = 5 << 20;
const MAX_PATCH_FILES: usize = 3_000;
/// Bounded `--raw -z` metadata limit before `--patch` begins.
///
/// Even in the worst case of 3,000 renamed entries at POSIX `PATH_MAX`
/// (4,096 bytes × 2 paths + ~150 bytes per raw header ≈ 24.9 MiB), 32 MiB
/// accommodates valid metadata while bounding NUL-free or runaway output.
// ponytail: fixed 32 MiB ceiling assumes <= 3,000 entries within POSIX path
// sizes; upgrade to parsing records into `Vec<PatchPaths>` directly without
// retaining raw header bytes if longer path budgets are ever needed.
const MAX_RAW_BYTES: usize = 32 << 20;
const MAX_STDERR_BYTES: usize = 64 << 10;

#[derive(Debug, thiserror::Error)]
pub enum GitError {
    #[error("could not run git: {0}")]
    Unavailable(String),
    #[error("git {command} failed: {stderr}")]
    Failed { command: String, stderr: String },
    #[error(
        "the Git remote does not name a hosted repository; pass --repo with its connected repository name or clone URL"
    )]
    UnknownRemote,
    #[error("{0:?} is not a full commit SHA")]
    NotSha(String),
    #[error(
        "the checkout has no base to review against: set an upstream branch with `git branch --set-upstream-to`, or run `git remote set-head {0} --auto`"
    )]
    NoBase(String),
    #[error("the local changes include text that is not UTF-8, which Proofline cannot review")]
    NotUtf8,
    #[error(
        "the local changes make a patch larger than {0} MiB; Proofline reviews patches up to 5 MiB"
    )]
    TooLarge(usize),
    #[error(
        "the local changes include more than {0} files; Proofline reviews patches up to 3,000 files"
    )]
    TooManyFiles(usize),
    #[error("could not read the local patch's Git path metadata; no review was requested")]
    InvalidDiff,
    #[error("{0:?} names no commit in this checkout")]
    UnknownRevision(String),
    #[error(
        "commit {0} has no parent, so it has no change to compare; name a base with --range BASE..HEAD"
    )]
    NoParent(String),
    #[error("{0:?} is not a range; write it as BASE..HEAD")]
    NotRange(String),
    #[error("the Git refs changed while resolving {0:?}. Retry the review.")]
    RangeChanged(String),
    #[error("Git could not confirm the base of {0:?}. Retry the review.")]
    UnverifiedRange(String),
    #[error("name between 1 and 20 exact repository-relative file paths")]
    FileCount,
    #[error("{0:?} is not one exact repository-relative tracked file; no review was requested")]
    InvalidLocalPath(String),
    #[error("{0:?} is not a regular tracked file at commit {1}; no review was requested")]
    NotTrackedFile(String, String),
}

/// Two exact commits of a pushed change: the head, and the base it is
/// compared with. Pinned from what the person named; the server
/// verifies both on the connected source repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushedChange {
    pub base_commit_sha: String,
    pub head_commit_sha: String,
}

/// The one commit `revision` names in the checkout at `dir`. A revision
/// that starts with `-` would be read as an option, so it is refused.
async fn resolve(dir: &Path, revision: &str) -> Result<String, GitError> {
    if revision.is_empty() || revision.starts_with('-') {
        return Err(GitError::UnknownRevision(revision.to_owned()));
    }
    let spec = format!("{revision}^{{commit}}");
    let output = git_in(dir, None, &["rev-parse", "--verify", "--quiet", &spec])
        .await
        .map_err(|error| match error {
            GitError::Failed { .. } => GitError::UnknownRevision(revision.to_owned()),
            error => error,
        })?;
    commit_sha(String::from_utf8_lossy(&output).trim())
}

/// Resolve a whole-file selection once, using only the named commit's tree.
/// Working-tree and index contents never contribute to this request.
pub async fn named_files(
    dir: &Path,
    revision: &str,
    paths: &[String],
) -> Result<(String, Vec<String>), GitError> {
    if paths.is_empty() || paths.len() > 20 {
        return Err(GitError::FileCount);
    }
    let commit = resolve(dir, revision).await?;
    let mut selected = paths.to_vec();
    selected.sort();
    selected.dedup();
    for path in &selected {
        if path.chars().count() > 1_000
            || path.contains('\0')
            || path.split('/').any(|part| matches!(part, "" | "." | ".."))
        {
            return Err(GitError::NotTrackedFile(path.clone(), commit.clone()));
        }
        let entries = git_in(
            dir,
            None,
            &[
                "--literal-pathspecs",
                "ls-tree",
                "-z",
                "--full-tree",
                &commit,
                "--",
                path,
            ],
        )
        .await?;
        let found = entries.split(|byte| *byte == 0).any(|entry| {
            let Some(separator) = entry.iter().position(|byte| *byte == b'\t') else {
                return false;
            };
            let (metadata, remainder) = entry.split_at(separator);
            let found = &remainder[1..];
            found == path.as_bytes()
                && (metadata.starts_with(b"100644 blob ") || metadata.starts_with(b"100755 blob "))
        });
        if !found {
            return Err(GitError::NotTrackedFile(path.clone(), commit.clone()));
        }
    }
    Ok((commit, selected))
}

/// The change one commit makes: the commit against its first parent.
pub async fn pushed_commit(dir: &Path, revision: &str) -> Result<PushedChange, GitError> {
    let head_commit_sha = resolve(dir, revision).await?;
    let base_commit_sha = resolve(dir, &format!("{head_commit_sha}^1"))
        .await
        .map_err(|error| match error {
            GitError::UnknownRevision(_) => GitError::NoParent(head_commit_sha.clone()),
            error => error,
        })?;
    Ok(PushedChange {
        base_commit_sha,
        head_commit_sha,
    })
}

/// The change from `BASE` to `HEAD` in a `BASE..HEAD` range.
pub async fn pushed_range(dir: &Path, range: &str) -> Result<PushedChange, GitError> {
    let (base, head) = range
        .split_once("..")
        .filter(|(base, head)| !base.is_empty() && !head.is_empty() && !head.starts_with('.'))
        .ok_or_else(|| GitError::NotRange(range.to_owned()))?;
    let base_commit_sha = resolve(dir, base).await?;
    let head_commit_sha = resolve(dir, head).await?;
    // Bracket the head read with the same base. If either input already
    // names its immutable commit, that pair needs no second observation.
    if !base.eq_ignore_ascii_case(&base_commit_sha) && !head.eq_ignore_ascii_case(&head_commit_sha)
    {
        let confirmed = resolve(dir, base).await.map_err(|error| match error {
            GitError::UnknownRevision(_) => GitError::UnverifiedRange(range.to_owned()),
            error => error,
        })?;
        if confirmed != base_commit_sha {
            return Err(GitError::RangeChanged(range.to_owned()));
        }
    }
    Ok(PushedChange {
        base_commit_sha,
        head_commit_sha,
    })
}

async fn git(args: &[&str]) -> Result<String, GitError> {
    let output = Command::new("git")
        .args(args)
        .output()
        .await
        .map_err(|error| GitError::Unavailable(error.to_string()))?;
    if !output.status.success() {
        return Err(GitError::Failed {
            command: args.join(" "),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

/// Runs git in `dir` and returns its standard output untouched.
async fn git_in(dir: &Path, index: Option<&Path>, args: &[&str]) -> Result<Vec<u8>, GitError> {
    let mut command = Command::new("git");
    command.arg("-C").arg(dir).args(args);
    if let Some(index) = index {
        command.env("GIT_INDEX_FILE", index);
    }
    let output = command
        .output()
        .await
        .map_err(|error| GitError::Unavailable(error.to_string()))?;
    if !output.status.success() {
        return Err(GitError::Failed {
            command: args.join(" "),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }
    Ok(output.stdout)
}

async fn line_in(dir: &Path, args: &[&str]) -> Result<String, GitError> {
    let output = git_in(dir, None, args).await?;
    Ok(String::from_utf8_lossy(&output).trim().to_owned())
}

/// The checkout's local changes against the commit they build on.
#[derive(Debug)]
pub struct LocalChanges {
    pub base_commit_sha: String,
    /// `git diff` text, empty when nothing changed.
    pub patch: String,
    pub(crate) paths: Vec<PatchPaths>,
}

#[derive(Debug)]
pub(crate) struct PatchPaths {
    pub old: Option<String>,
    pub new: Option<String>,
}

impl LocalChanges {
    pub fn files(&self) -> usize {
        self.patch
            .lines()
            .filter(|line| line.starts_with("diff --git "))
            .count()
    }
}

/// The merge-base of `commit` with the first of `targets` that exists.
async fn merge_base(
    dir: &Path,
    remote: &str,
    commit: &str,
    targets: &[&str],
) -> Result<String, GitError> {
    for target in targets {
        if line_in(dir, &["rev-parse", "--verify", "--quiet", target])
            .await
            .is_ok()
        {
            return commit_sha(&line_in(dir, &["merge-base", commit, target]).await?);
        }
    }
    Err(GitError::NoBase(remote.to_owned()))
}

/// The merge-base of `HEAD` with its upstream branch, or with `remote`'s
/// default branch when there is no upstream.
async fn base(dir: &Path, remote: &str) -> Result<String, GitError> {
    let default = format!("refs/remotes/{remote}/HEAD");
    merge_base(dir, remote, "HEAD", &["@{upstream}", default.as_str()]).await
}

/// Which local bytes contribute to the patch against its pinned base.
#[derive(Debug, Clone, Copy)]
pub enum LocalSelection {
    /// Tracked working-tree files, including staged additions and deletions.
    Tracked,
    /// The original index, without reading unstaged or untracked file contents.
    Staged,
    /// The working tree, with untracked files that Git does not ignore.
    IncludeUntracked,
}

/// Local changes against one merge-base. A copied index collects the selected
/// bytes, so the person's index is untouched.
pub async fn local_changes(
    dir: &Path,
    remote: &str,
    selection: LocalSelection,
    path: Option<&str>,
) -> Result<LocalChanges, GitError> {
    let root = line_in(dir, &["rev-parse", "--show-toplevel"]).await?;
    let root = Path::new(&root);
    let base_commit_sha = base(root, remote).await?;
    let scratch = tempfile::tempdir()
        .map_err(|error| GitError::Unavailable(format!("no temporary directory: {error}")))?;
    let index = scratch.path().join("index");
    copy_index(root, &index).await?;
    let add = match selection {
        LocalSelection::Tracked => Some("--update"),
        LocalSelection::Staged => None,
        LocalSelection::IncludeUntracked => Some("--all"),
    };
    if let Some(add) = add {
        git_in(
            root,
            Some(&index),
            &["-c", "advice.addEmbeddedRepo=false", "add", add],
        )
        .await?;
    }
    if let Some(path) = path {
        check_one_path(root, &index, &base_commit_sha, path).await?;
    }
    diff(root, Some(&index), base_commit_sha, None, path).await
}

/// Copies the repository's index to `index`. A repository with nothing
/// staged yet has no index, which leaves `index` absent too.
async fn copy_index(root: &Path, index: &Path) -> Result<(), GitError> {
    let current = line_in(
        root,
        &["rev-parse", "--path-format=absolute", "--git-path", "index"],
    )
    .await?;
    match tokio::fs::copy(&current, index).await {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(GitError::Unavailable(format!(
            "could not copy the index: {error}"
        ))),
    }
}

/// Refuses a `--path` that is not one literal file: a malformed segment, a
/// directory in the scratch `index` or the base, or a path in neither.
async fn check_one_path(
    root: &Path,
    index: &Path,
    base_commit_sha: &str,
    path: &str,
) -> Result<(), GitError> {
    if path.contains('\0') || path.split('/').any(|part| matches!(part, "" | "." | "..")) {
        return Err(GitError::InvalidLocalPath(path.to_owned()));
    }
    let indexed = git_in(
        root,
        Some(index),
        &["--literal-pathspecs", "ls-files", "-z", "--", path],
    )
    .await?;
    let base_paths = git_in(
        root,
        None,
        &[
            "--literal-pathspecs",
            "ls-tree",
            "-r",
            "--name-only",
            "-z",
            base_commit_sha,
            "--",
            path,
        ],
    )
    .await?;
    let exact = |entries: &[u8]| {
        entries
            .split(|byte| *byte == 0)
            .any(|entry| entry == path.as_bytes())
    };
    let prefix = format!("{path}/");
    let descendants = indexed
        .split(|byte| *byte == 0)
        .chain(base_paths.split(|byte| *byte == 0))
        .any(|entry| entry.starts_with(prefix.as_bytes()));
    if descendants || (!exact(&indexed) && !exact(&base_paths)) {
        return Err(GitError::InvalidLocalPath(path.to_owned()));
    }
    Ok(())
}

/// The commits a push sends: `head` against `base`, under the same fixed
/// options as a local review. Both are full commit SHAs from Git's pre-push
/// input or a merge-base.
pub async fn range_changes(dir: &Path, base: &str, head: &str) -> Result<LocalChanges, GitError> {
    let root = line_in(dir, &["rev-parse", "--show-toplevel"]).await?;
    let head = commit_sha(head)?;
    diff(Path::new(&root), None, commit_sha(base)?, Some(&head), None).await
}

/// The base of a branch the remote does not have yet: its merge-base with
/// `remote`'s default branch.
pub async fn new_branch_base(dir: &Path, remote: &str, head: &str) -> Result<String, GitError> {
    let default = format!("refs/remotes/{remote}/HEAD");
    merge_base(dir, remote, &commit_sha(head)?, &[default.as_str()]).await
}

/// Bounded diff output caps so oversized diffs abort before buffering full patches.
#[derive(Clone, Copy, Debug)]
struct DiffLimits {
    max_patch_bytes: usize,
    max_patch_files: usize,
    max_raw_bytes: usize,
}

impl DiffLimits {
    const DEFAULT: Self = Self {
        max_patch_bytes: MAX_PATCH_BYTES,
        max_patch_files: MAX_PATCH_FILES,
        max_raw_bytes: MAX_RAW_BYTES,
    };
}

#[derive(Debug)]
enum DiffStreamError {
    Io(std::io::Error),
    TooLarge,
    TooManyFiles,
    InvalidDiff,
}

impl DiffStreamError {
    fn into_git_error(self, limits: DiffLimits) -> GitError {
        match self {
            Self::Io(error) => GitError::Unavailable(error.to_string()),
            Self::TooLarge => GitError::TooLarge(limits.max_patch_bytes >> 20),
            Self::TooManyFiles => GitError::TooManyFiles(limits.max_patch_files),
            Self::InvalidDiff => GitError::InvalidDiff,
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum RawStatus {
    Added,
    Deleted,
    Modified,
    Paired,
}

impl RawStatus {
    const fn path_count(self) -> u8 {
        match self {
            Self::Paired => 2,
            Self::Added | Self::Deleted | Self::Modified => 1,
        }
    }
}

fn parse_raw_status(header: &[u8]) -> Option<RawStatus> {
    if !header.starts_with(b":") {
        return None;
    }
    let status = header
        .split(|byte| *byte == b' ')
        .next_back()
        .and_then(|status| status.first())?;
    match status {
        b'A' => Some(RawStatus::Added),
        b'D' => Some(RawStatus::Deleted),
        b'M' | b'T' => Some(RawStatus::Modified),
        b'R' | b'C' => Some(RawStatus::Paired),
        _ => None,
    }
}

/// Runs `git` with bounded `--raw -z --patch` collection, draining `stderr`
/// concurrently and terminating the child immediately if a limit is exceeded.
async fn diff_output(
    dir: &Path,
    index: Option<&Path>,
    args: &[&str],
    limits: DiffLimits,
) -> Result<(Vec<u8>, Vec<u8>), GitError> {
    let mut command = Command::new("git");
    command.arg("-C").arg(dir).args(args);
    if let Some(index) = index {
        command.env("GIT_INDEX_FILE", index);
    }
    diff_command_output(command, &args.join(" "), limits).await
}

async fn diff_command_output(
    mut command: Command,
    description: &str,
    limits: DiffLimits,
) -> Result<(Vec<u8>, Vec<u8>), GitError> {
    command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = command
        .spawn()
        .map_err(|error| GitError::Unavailable(error.to_string()))?;
    let Some(stdout) = child.stdout.take() else {
        terminate_and_reap(&mut child).await;
        return Err(GitError::Unavailable("missing git stdout pipe".to_owned()));
    };
    let Some(stderr) = child.stderr.take() else {
        drop(stdout);
        terminate_and_reap(&mut child).await;
        return Err(GitError::Unavailable("missing git stderr pipe".to_owned()));
    };

    // Keeps bounded metadata and patch separate so diff parsing and any
    // caller inspection remain within limits without pipe deadlocks.
    let streamed = tokio::try_join!(read_diff_stdout(stdout, limits), drain_stderr(stderr));
    match streamed {
        Ok(((raw, patch), stderr_bytes)) => {
            let status = child
                .wait()
                .await
                .map_err(|error| GitError::Unavailable(error.to_string()))?;
            if !status.success() {
                return Err(GitError::Failed {
                    command: description.to_owned(),
                    stderr: String::from_utf8_lossy(&stderr_bytes).trim().to_owned(),
                });
            }
            Ok((raw, patch))
        }
        Err(error) => {
            terminate_and_reap(&mut child).await;
            Err(error.into_git_error(limits))
        }
    }
}

async fn terminate_and_reap(child: &mut Child) {
    let _ = child.start_kill();
    let _ = child.wait().await;
}

async fn drain_stderr<R: AsyncRead + Unpin>(mut reader: R) -> Result<Vec<u8>, DiffStreamError> {
    let mut kept = Vec::new();
    let mut chunk = [0u8; 8 << 10];
    loop {
        let read = reader.read(&mut chunk).await.map_err(DiffStreamError::Io)?;
        if read == 0 {
            return Ok(kept);
        }
        let remaining = MAX_STDERR_BYTES.saturating_sub(kept.len());
        if remaining > 0 {
            kept.extend_from_slice(&chunk[..read.min(remaining)]);
        }
    }
}

async fn read_diff_stdout<R: AsyncRead + Unpin>(
    mut reader: R,
    limits: DiffLimits,
) -> Result<(Vec<u8>, Vec<u8>), DiffStreamError> {
    let mut raw = Vec::new();
    let mut patch: Option<Vec<u8>> = None;
    let mut scan_pos = 0;
    let mut expecting_paths = 0u8;
    let mut files = 0usize;
    let mut chunk = [0u8; 16 << 10];

    loop {
        let read = reader.read(&mut chunk).await.map_err(DiffStreamError::Io)?;
        if read == 0 {
            return Ok((raw, patch.unwrap_or_default()));
        }
        let bytes = &chunk[..read];
        if let Some(patch_buf) = patch.as_mut() {
            if read > limits.max_patch_bytes.saturating_sub(patch_buf.len()) {
                return Err(DiffStreamError::TooLarge);
            }
            patch_buf.extend_from_slice(bytes);
            continue;
        }

        raw.extend_from_slice(bytes);
        while let Some(rel_nul) = raw[scan_pos..].iter().position(|byte| *byte == 0) {
            let end = scan_pos + rel_nul;
            let field = &raw[scan_pos..end];
            scan_pos = end + 1;
            if expecting_paths > 0 {
                if field.is_empty() {
                    return Err(DiffStreamError::InvalidDiff);
                }
                expecting_paths -= 1;
            } else if field.is_empty() {
                if files == 0 {
                    return Err(DiffStreamError::InvalidDiff);
                }
                let trailing = raw.split_off(scan_pos);
                if trailing.len() > limits.max_patch_bytes {
                    return Err(DiffStreamError::TooLarge);
                }
                patch = Some(trailing);
                break;
            } else {
                let Some(status) = parse_raw_status(field) else {
                    return Err(DiffStreamError::InvalidDiff);
                };
                expecting_paths = status.path_count();
                files += 1;
                if files > limits.max_patch_files {
                    return Err(DiffStreamError::TooManyFiles);
                }
            }
            if scan_pos > limits.max_raw_bytes {
                return Err(DiffStreamError::InvalidDiff);
            }
        }
        if patch.is_none() && raw.len() > limits.max_raw_bytes {
            return Err(DiffStreamError::InvalidDiff);
        }
    }
}

/// The patch from `base_commit_sha` to `head`, or to `index` when `head` is
/// `None`.
async fn diff(
    root: &Path,
    index: Option<&Path>,
    base_commit_sha: String,
    head: Option<&str>,
    path: Option<&str>,
) -> Result<LocalChanges, GitError> {
    let mut args = vec![
        "--literal-pathspecs",
        "-c",
        "core.quotePath=false",
        // The server accepts renames and refuses copies, whatever the
        // person's configuration asks for.
        "-c",
        "diff.renames=true",
        "-c",
        "diff.suppressBlankEmpty=false",
        "diff",
    ];
    if head.is_none() {
        args.push("--cached");
    }
    args.extend([
        // Read exact paths and the patch from one snapshot. Git's text
        // headers quote control characters and can contain spaces.
        "--raw",
        "-z",
        "--patch",
        "--find-renames",
        "--no-relative",
        "--no-ext-diff",
        "--no-textconv",
        "--no-color",
        // A changed gitlink stays in the patch for the server to refuse,
        // rendered as its commit pair whatever the configuration hides or
        // expands.
        "--ignore-submodules=none",
        "--submodule=short",
        "--src-prefix=a/",
        "--dst-prefix=b/",
        &base_commit_sha,
    ]);
    args.extend(head);
    args.push("--");
    args.extend(path);
    let (raw, patch) = diff_output(root, index, &args, DiffLimits::DEFAULT).await?;
    let (paths, remainder) = diff_paths(&raw)?;
    if !remainder.is_empty() {
        return Err(GitError::InvalidDiff);
    }
    if patch.len() > MAX_PATCH_BYTES {
        return Err(GitError::TooLarge(MAX_PATCH_BYTES >> 20));
    }
    if paths.len() > MAX_PATCH_FILES {
        return Err(GitError::TooManyFiles(MAX_PATCH_FILES));
    }
    let patch = String::from_utf8(patch).map_err(|_| GitError::NotUtf8)?;
    if paths.len()
        != patch
            .lines()
            .filter(|line| line.starts_with("diff --git "))
            .count()
    {
        return Err(GitError::InvalidDiff);
    }
    Ok(LocalChanges {
        base_commit_sha,
        patch,
        paths,
    })
}

/// Separates `--raw -z --patch` metadata from the unchanged text patch.
fn diff_paths(mut output: &[u8]) -> Result<(Vec<PatchPaths>, &[u8]), GitError> {
    let mut paths = Vec::new();
    while !output.is_empty() {
        let header = nul_field(&mut output)?;
        if header.is_empty() {
            break;
        }
        let Some(status) = parse_raw_status(header) else {
            return Err(GitError::InvalidDiff);
        };
        let first = diff_path(&mut output)?;
        let file = match status {
            RawStatus::Added => PatchPaths {
                old: None,
                new: Some(first),
            },
            RawStatus::Deleted => PatchPaths {
                old: Some(first),
                new: None,
            },
            RawStatus::Paired => PatchPaths {
                old: Some(first),
                new: Some(diff_path(&mut output)?),
            },
            RawStatus::Modified => PatchPaths {
                old: Some(first.clone()),
                new: Some(first),
            },
        };
        paths.push(file);
    }
    Ok((paths, output))
}

fn nul_field<'a>(output: &mut &'a [u8]) -> Result<&'a [u8], GitError> {
    let bytes = *output;
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .ok_or(GitError::InvalidDiff)?;
    let (field, rest) = bytes.split_at(end);
    *output = rest.get(1..).ok_or(GitError::InvalidDiff)?;
    Ok(field)
}

fn diff_path(output: &mut &[u8]) -> Result<String, GitError> {
    let path = nul_field(output)?;
    if path.is_empty() {
        return Err(GitError::InvalidDiff);
    }
    String::from_utf8(path.to_vec()).map_err(|_| GitError::NotUtf8)
}

/// A Git configuration value as Git reads it in `dir`, or `None` when unset.
pub async fn config(dir: &Path, key: &str) -> Result<Option<String>, GitError> {
    let output = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["config", "--get", key])
        .output()
        .await
        .map_err(|error| GitError::Unavailable(error.to_string()))?;
    match output.status.code() {
        Some(0) => Ok(Some(
            String::from_utf8_lossy(&output.stdout).trim().to_owned(),
        )),
        // `git config --get` exits 1 for a key that is not set.
        Some(1) => Ok(None),
        _ => Err(GitError::Failed {
            command: format!("config --get {key}"),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        }),
    }
}

/// The directory Git runs this repository's hooks from. Linked worktrees
/// share it.
pub async fn hooks_dir(dir: &Path) -> Result<PathBuf, GitError> {
    line_in(
        dir,
        &["rev-parse", "--path-format=absolute", "--git-path", "hooks"],
    )
    .await
    .map(PathBuf::from)
}

/// The full repository path of the remote.
pub async fn repository(remote: &str) -> Result<String, GitError> {
    Ok(remote_repository(remote).await?.full_name)
}

pub(crate) async fn remote_repository(remote: &str) -> Result<RemoteRepository, GitError> {
    let url = git(&["remote", "get-url", "--", remote]).await?;
    RemoteRepository::parse(&url).ok_or(GitError::UnknownRemote)
}

/// The checkout's `HEAD` commit.
pub async fn head() -> Result<String, GitError> {
    let sha = git(&["rev-parse", "--verify", "HEAD^{commit}"]).await?;
    commit_sha(&sha)
}

/// Accepts only a full hexadecimal SHA-1 or SHA-256 object name. A branch
/// name or abbreviation is refused: evidence is read at one exact commit.
pub fn commit_sha(raw: &str) -> Result<String, GitError> {
    let sha = raw.trim().to_ascii_lowercase();
    if matches!(sha.len(), 40 | 64) && sha.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Ok(sha)
    } else {
        Err(GitError::NotSha(raw.to_owned()))
    }
}

/// Coordinates from a clone URL. Only the server can establish whether this
/// host and project belong to the selected organization.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct RemoteRepository {
    pub(crate) host: String,
    pub(crate) full_name: String,
}

impl RemoteRepository {
    pub(crate) fn parse(remote: &str) -> Option<Self> {
        // Parse the authority separately so URL normalization cannot turn a
        // different repository path (for example, one containing "..") into
        // a valid project. Credentials are neither retained nor displayed.
        let (scheme, authority, path) = match remote.split_once("://") {
            Some((scheme @ ("https" | "http" | "ssh" | "git"), rest)) => {
                let (authority, path) = rest.split_once('/')?;
                (scheme, authority, path)
            }
            Some(_) => return None,
            None => {
                let (authority, path) = remote.split_once(':')?;
                ("ssh", authority, path)
            }
        };
        if authority.is_empty()
            || authority.contains(['/', '\\', '?', '#'])
            || remote.chars().any(char::is_control)
        {
            return None;
        }
        let url = url::Url::parse(&format!("{scheme}://{authority}/")).ok()?;
        let hostname = url.host_str()?.to_ascii_lowercase();
        let host = match (scheme, url.port()) {
            ("ssh", Some(22)) | ("git", Some(9418)) | (_, None) => hostname,
            (_, Some(port)) => format!("{hostname}:{port}"),
        };
        let path = path.trim_end_matches('/');
        let full_name = path.strip_suffix(".git").unwrap_or(path);
        if full_name.contains(['?', '#', '\\', '%'])
            || full_name
                .split('/')
                .any(|part| matches!(part, "" | "." | ".."))
        {
            return None;
        }
        Some(Self {
            host,
            full_name: full_name.to_owned(),
        })
    }
}

/// Full repository path from an HTTPS, SSH or scp-style remote URL.
pub fn full_name(url: &str) -> Option<String> {
    Some(RemoteRepository::parse(url)?.full_name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_owner_and_name_from_remote_urls() {
        for url in [
            "https://github.com/acme/web.git",
            "https://github.com/acme/web",
            "https://github.com/acme/web/",
            "git@github.com:acme/web.git",
            "ssh://git@github.com/acme/web.git",
            "ssh://git@github.example.com:2222/acme/web",
        ] {
            assert_eq!(full_name(url).as_deref(), Some("acme/web"), "{url}");
        }
        assert_eq!(
            RemoteRepository::parse("git@gitlab.com:Group/Team/web.git"),
            Some(RemoteRepository {
                host: "gitlab.com".to_owned(),
                full_name: "Group/Team/web".to_owned()
            })
        );
        assert_eq!(
            RemoteRepository::parse("https://git.example:8443/Group/Team/web.git")
                .unwrap()
                .host,
            "git.example:8443"
        );
        assert!(RemoteRepository::parse("https://gitlab.com/group/../web.git").is_none());
        assert_eq!(full_name("https://github.com/"), None);
        assert_eq!(full_name("/srv/repo"), None);
    }

    #[test]
    fn only_full_commit_shas_are_accepted() {
        let sha = "A".repeat(40);
        assert_eq!(commit_sha(&sha).unwrap(), "a".repeat(40));
        assert!(commit_sha(&"b".repeat(64)).is_ok());
        assert!(commit_sha("main").is_err());
        assert!(commit_sha("abc1234").is_err());
        assert!(commit_sha(&"g".repeat(40)).is_err());
    }

    fn run(dir: &Path, args: &[&str]) -> String {
        let output = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "git {args:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    #[tokio::test]
    async fn pushed_changes_pin_exact_commits() {
        let repo = tempfile::tempdir().unwrap();
        let dir = repo.path();
        run(dir, &["init", "-q", "-b", "main"]);
        run(dir, &["config", "user.email", "dev@example.com"]);
        run(dir, &["config", "user.name", "dev"]);
        let commit = |message: &str| {
            run(dir, &["commit", "-q", "--allow-empty", "-m", message]);
            run(dir, &["rev-parse", "HEAD"]).trim().to_owned()
        };
        let (root, middle, tip) = (commit("root"), commit("middle"), commit("tip"));
        run(dir, &["tag", "release", &middle]);

        let change = |base: &str, head: &str| PushedChange {
            base_commit_sha: base.to_owned(),
            head_commit_sha: head.to_owned(),
        };
        assert_eq!(
            pushed_commit(dir, "HEAD").await.unwrap(),
            change(&middle, &tip)
        );
        assert_eq!(
            pushed_commit(dir, "release").await.unwrap(),
            change(&root, &middle)
        );
        assert_eq!(
            pushed_range(dir, "release..main").await.unwrap(),
            change(&middle, &tip)
        );
        assert!(matches!(
            pushed_commit(dir, &root).await,
            Err(GitError::NoParent(sha)) if sha == root
        ));
        for refused in ["main...release", "main..", "..main", "main"] {
            assert!(
                matches!(pushed_range(dir, refused).await, Err(GitError::NotRange(_))),
                "{refused}"
            );
        }
        for unknown in ["no-such-branch", "--all", ""] {
            assert!(
                matches!(
                    pushed_commit(dir, unknown).await,
                    Err(GitError::UnknownRevision(_))
                ),
                "{unknown}"
            );
        }
    }

    #[tokio::test]
    async fn local_changes_cover_the_work_tree_and_leave_the_index_alone() {
        let repo = tempfile::tempdir().unwrap();
        let dir = repo.path();
        run(dir, &["init", "-q", "-b", "main"]);
        for (key, value) in [
            ("user.email", "dev@example.com"),
            ("user.name", "dev"),
            // The server refuses copies and prefix-less paths.
            ("diff.renames", "copies"),
            ("diff.noprefix", "true"),
            // Hidden or expanded gitlinks would slip past the server's
            // submodule refusal.
            ("diff.ignoreSubmodules", "all"),
            ("diff.submodule", "diff"),
        ] {
            run(dir, &["config", key, value]);
        }
        let sub = dir.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        run(&sub, &["init", "-q", "-b", "main"]);
        run(&sub, &["config", "user.email", "dev@example.com"]);
        run(&sub, &["config", "user.name", "dev"]);
        std::fs::write(sub.join("inner.txt"), "pinned\n").unwrap();
        run(&sub, &["add", "."]);
        run(&sub, &["commit", "-qm", "pinned"]);
        let body = "one\ntwo\nthree\nfour\nfive\n";
        std::fs::write(dir.join("kept.txt"), body).unwrap();
        std::fs::write(dir.join("moved.txt"), "alpha\nbeta\ngamma\n").unwrap();
        std::fs::write(dir.join("deleted.txt"), "remove me\n").unwrap();
        std::fs::write(dir.join(".gitignore"), "target/\n").unwrap();
        run(dir, &["add", "."]);
        run(dir, &["commit", "-qm", "base"]);
        let base = run(dir, &["rev-parse", "HEAD"]).trim().to_owned();
        run(dir, &["update-ref", "refs/remotes/origin/main", &base]);
        run(
            dir,
            &[
                "symbolic-ref",
                "refs/remotes/origin/HEAD",
                "refs/remotes/origin/main",
            ],
        );

        let unchanged = local_changes(dir, "origin", LocalSelection::Tracked, None)
            .await
            .unwrap();
        assert_eq!(
            (unchanged.base_commit_sha.as_str(), unchanged.patch.as_str()),
            (base.as_str(), "")
        );

        std::fs::write(sub.join("inner.txt"), "repinned\n").unwrap();
        run(&sub, &["commit", "-qam", "repinned"]);
        run(dir, &["add", "sub"]);
        std::fs::write(sub.join("inner.txt"), "unpinned edit\n").unwrap();
        std::fs::write(dir.join("committed.txt"), "unpushed commit\n").unwrap();
        run(dir, &["add", "committed.txt"]);
        run(dir, &["commit", "-qm", "local commit"]);
        std::fs::write(dir.join("kept.txt"), "one\ntwo\nTHREE\nfour\nfive\n").unwrap();
        std::fs::write(dir.join("staged.txt"), "original index\n").unwrap();
        run(dir, &["add", "kept.txt", "staged.txt"]);
        std::fs::write(dir.join("kept.txt"), "one\ntwo\nTHREE\nFOUR\nfive\n").unwrap();
        std::fs::write(dir.join("staged.txt"), "working tree\n").unwrap();
        std::fs::remove_file(dir.join("deleted.txt")).unwrap();
        std::fs::write(dir.join("copy.txt"), body).unwrap();
        run(dir, &["mv", "moved.txt", "renamed.txt"]);
        std::fs::write(dir.join("new file.txt"), "fresh\n").unwrap();
        std::fs::create_dir_all(dir.join("target")).unwrap();
        std::fs::write(dir.join("target/out"), "build\n").unwrap();
        let staged = run(dir, &["diff", "--cached", "--name-status", "--no-renames"]);
        let index = std::fs::read(dir.join(".git/index")).unwrap();

        for (selection, additional) in [
            (LocalSelection::Staged, vec![]),
            (
                LocalSelection::Tracked,
                vec!["diff --git a/deleted.txt b/deleted.txt"],
            ),
            (
                LocalSelection::IncludeUntracked,
                vec![
                    "diff --git a/copy.txt b/copy.txt",
                    "diff --git a/deleted.txt b/deleted.txt",
                    "diff --git a/new file.txt b/new file.txt",
                ],
            ),
        ] {
            let changes = local_changes(dir, "origin", selection, None).await.unwrap();
            assert_eq!(changes.base_commit_sha, base);
            let mut expected = vec![
                "diff --git a/committed.txt b/committed.txt",
                "diff --git a/kept.txt b/kept.txt",
                "diff --git a/moved.txt b/renamed.txt",
                "diff --git a/staged.txt b/staged.txt",
                "diff --git a/sub b/sub",
                "rename from moved.txt",
                "rename to renamed.txt",
            ];
            expected.extend(additional);
            expected.sort_unstable();
            let mut headers: Vec<&str> = changes
                .patch
                .lines()
                .filter(|line| line.starts_with("diff --git ") || line.starts_with("rename "))
                .collect();
            headers.sort_unstable();
            assert_eq!(headers, expected, "{selection:?}");
            assert!(changes.patch.contains("+unpushed commit\n"));
            assert!(changes.patch.contains("+Subproject commit "));
            assert!(!changes.patch.contains("inner.txt"));
            match selection {
                LocalSelection::Staged => {
                    assert!(changes.patch.contains("+original index\n"));
                    assert!(!changes.patch.contains("+working tree\n"));
                    assert!(!changes.patch.contains("+FOUR\n"));
                }
                LocalSelection::Tracked | LocalSelection::IncludeUntracked => {
                    assert!(changes.patch.contains("+working tree\n"));
                    assert!(changes.patch.contains("+FOUR\n"));
                    assert!(!changes.patch.contains("+original index\n"));
                }
            }
            assert_eq!(std::fs::read(dir.join(".git/index")).unwrap(), index);
        }
        assert_eq!(
            run(dir, &["diff", "--cached", "--name-status", "--no-renames"]),
            staged
        );
    }

    fn init_repo() -> tempfile::TempDir {
        let repo = tempfile::tempdir().unwrap();
        let dir = repo.path();
        run(dir, &["init", "-q", "-b", "main"]);
        run(dir, &["config", "user.email", "dev@example.com"]);
        run(dir, &["config", "user.name", "dev"]);
        run(dir, &["commit", "-q", "--allow-empty", "-m", "base"]);
        let base = run(dir, &["rev-parse", "HEAD"]).trim().to_owned();
        run(dir, &["update-ref", "refs/remotes/origin/main", &base]);
        run(
            dir,
            &[
                "symbolic-ref",
                "refs/remotes/origin/HEAD",
                "refs/remotes/origin/main",
            ],
        );
        repo
    }

    fn run_with(dir: &Path, args: &[&str], input: &[u8]) -> String {
        use std::io::Write as _;

        let mut child = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "git {args:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    }

    fn commit_empty_files(dir: &Path, base: &str, count: usize, path_prefix: &str) -> String {
        use std::fmt::Write as _;

        let empty_blob = run_with(dir, &["hash-object", "-w", "--stdin"], b"");
        let index_file = dir.join(".git/tmp-bulk-index");
        let mut entries = String::new();
        for index in 0..count {
            writeln!(
                entries,
                "100644 blob {empty_blob}\t{path_prefix}{index:04}.txt"
            )
            .unwrap();
        }
        let mut child = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .env("GIT_INDEX_FILE", &index_file)
            .args(["update-index", "--index-info"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        std::io::Write::write_all(&mut child.stdin.take().unwrap(), entries.as_bytes()).unwrap();
        assert!(child.wait().unwrap().success());
        let tree_output = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .env("GIT_INDEX_FILE", &index_file)
            .arg("write-tree")
            .output()
            .unwrap();
        assert!(tree_output.status.success());
        let tree = String::from_utf8(tree_output.stdout).unwrap();
        std::fs::remove_file(&index_file).unwrap();
        run_with(
            dir,
            &["commit-tree", tree.trim(), "-p", base, "-m", "bulk"],
            b"",
        )
    }

    fn stage_single_line_patch_size(dir: &Path, base: &str, file: &str, target_patch_len: usize) {
        let mut payload_len = target_patch_len.saturating_sub(128);
        for _ in 0..4 {
            let mut content = vec![b'a'; payload_len];
            content.push(b'\n');
            std::fs::write(dir.join(file), &content).unwrap();
            run(dir, &["add", file]);
            let output = std::process::Command::new("git")
                .arg("-C")
                .arg(dir)
                .args([
                    "--literal-pathspecs",
                    "-c",
                    "core.quotePath=false",
                    "-c",
                    "diff.renames=true",
                    "-c",
                    "diff.suppressBlankEmpty=false",
                    "diff",
                    "--cached",
                    "--patch",
                    "--find-renames",
                    "--no-relative",
                    "--no-ext-diff",
                    "--no-textconv",
                    "--no-color",
                    "--ignore-submodules=none",
                    "--submodule=short",
                    "--src-prefix=a/",
                    "--dst-prefix=b/",
                    base,
                    "--",
                ])
                .output()
                .unwrap();
            assert!(output.status.success());
            let actual = output.stdout.len();
            if actual == target_patch_len {
                return;
            }
            if actual < target_patch_len {
                payload_len += target_patch_len - actual;
            } else {
                payload_len -= actual - target_patch_len;
            }
        }
        panic!("could not construct patch of {target_patch_len} bytes");
    }

    #[tokio::test]
    async fn local_patch_enforces_exact_five_mib_and_large_patch_bounds() {
        let repo = init_repo();
        let dir = repo.path();
        let base = run(dir, &["rev-parse", "HEAD"]).trim().to_owned();

        // Below 5 MiB.
        std::fs::write(dir.join("payload.txt"), "a".repeat(4 << 20)).unwrap();
        run(dir, &["add", "payload.txt"]);
        let below = local_changes(dir, "origin", LocalSelection::Staged, None)
            .await
            .unwrap();
        assert!(below.patch.len() < MAX_PATCH_BYTES);
        assert_eq!(below.files(), 1);

        // Exactly 5 MiB (raw metadata pushes stdout over 5 MiB while patch equals MAX_PATCH_BYTES).
        stage_single_line_patch_size(dir, &base, "payload.txt", MAX_PATCH_BYTES);
        let exact = local_changes(dir, "origin", LocalSelection::Staged, None)
            .await
            .unwrap();
        assert_eq!(exact.patch.len(), MAX_PATCH_BYTES);
        assert_eq!(exact.files(), 1);

        // Just above 5 MiB (`MAX_PATCH_BYTES + 1`).
        stage_single_line_patch_size(dir, &base, "payload.txt", MAX_PATCH_BYTES + 1);
        let over = local_changes(dir, "origin", LocalSelection::Staged, None)
            .await
            .unwrap_err();
        assert!(
            matches!(over, GitError::TooLarge(5)),
            "unexpected error: {over:?}"
        );
        assert_eq!(
            over.to_string(),
            "the local changes make a patch larger than 5 MiB; Proofline reviews patches up to 5 MiB"
        );

        // Very large patch (12 MiB) stops early cleanly without altering index.
        let before_index = std::fs::read(dir.join(".git/index")).unwrap();
        std::fs::write(
            dir.join("payload.txt"),
            format!("{}\n", "b".repeat(12 << 20)),
        )
        .unwrap();
        let huge = local_changes(dir, "origin", LocalSelection::Tracked, None)
            .await
            .unwrap_err();
        assert!(matches!(huge, GitError::TooLarge(5)), "{huge:?}");
        assert_eq!(std::fs::read(dir.join(".git/index")).unwrap(), before_index);
    }

    #[tokio::test]
    async fn file_limit_and_large_metadata_with_small_patch() {
        let repo = init_repo();
        let dir = repo.path();
        let base = run(dir, &["rev-parse", "HEAD"]).trim().to_owned();

        let exact_head = commit_empty_files(dir, &base, MAX_PATCH_FILES, "f");
        let exact = range_changes(dir, &base, &exact_head).await.unwrap();
        assert_eq!(exact.files(), MAX_PATCH_FILES);

        let too_many_head = commit_empty_files(dir, &base, MAX_PATCH_FILES + 1, "g");
        let err = range_changes(dir, &base, &too_many_head).await.unwrap_err();
        assert!(
            matches!(err, GitError::TooManyFiles(MAX_PATCH_FILES)),
            "{err:?}"
        );
        assert_eq!(
            err.to_string(),
            "the local changes include more than 3000 files; Proofline reviews patches up to 3,000 files"
        );

        // 2,500 long-path files (~550 KiB `--raw -z` metadata and ~1.02 MiB of empty-file
        // diff headers) alongside a ~3.75 MiB file edit stays below MAX_PATCH_FILES and
        // MAX_PATCH_BYTES (~4.77 MiB patch) despite total stdout > 5.2 MiB.
        let long_prefix = format!("{}/", "nested_directory_name_segment".repeat(6));
        let many_head = commit_empty_files(dir, &base, 2_500, &long_prefix);
        run(dir, &["reset", "--hard", "-q", &many_head]);
        std::fs::write(
            dir.join("big.txt"),
            format!("{}\n", "x".repeat((3 << 20) + (768 << 10))),
        )
        .unwrap();
        run(dir, &["add", "big.txt"]);
        let big_meta = local_changes(dir, "origin", LocalSelection::Staged, None)
            .await
            .unwrap();
        assert_eq!(big_meta.files(), 2_501);
        assert!(big_meta.patch.len() < MAX_PATCH_BYTES);
    }

    #[tokio::test]
    async fn oversized_diff_with_renames_copies_and_submodules() {
        let repo = init_repo();
        let dir = repo.path();
        let sub = dir.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        run(&sub, &["init", "-q", "-b", "main"]);
        run(&sub, &["config", "user.email", "dev@example.com"]);
        run(&sub, &["config", "user.name", "dev"]);
        std::fs::write(sub.join("inner.txt"), "v1\n").unwrap();
        run(&sub, &["add", "."]);
        run(&sub, &["commit", "-qm", "sub v1"]);
        std::fs::write(dir.join("moved.txt"), "alpha\nbeta\ngamma\ndelta\n").unwrap();
        run(dir, &["add", "."]);
        run(dir, &["commit", "-qm", "with sub and moved"]);
        let base = run(dir, &["rev-parse", "HEAD"]).trim().to_owned();
        run(dir, &["update-ref", "refs/remotes/origin/main", &base]);
        run(dir, &["config", "diff.renames", "copies"]);
        run(dir, &["config", "diff.ignoreSubmodules", "all"]);

        std::fs::write(sub.join("inner.txt"), "v2\n").unwrap();
        run(&sub, &["commit", "-qam", "sub v2"]);
        run(dir, &["add", "sub"]);
        run(dir, &["mv", "moved.txt", "renamed.txt"]);
        std::fs::write(dir.join("copy.txt"), "alpha\nbeta\ngamma\ndelta\n").unwrap();
        run(dir, &["add", "copy.txt"]);

        let ok = local_changes(dir, "origin", LocalSelection::Staged, None)
            .await
            .unwrap();
        assert!(ok.patch.contains("rename from moved.txt"));
        assert!(!ok.patch.contains("copy from"));
        assert!(ok.patch.contains("+Subproject commit "));

        std::fs::write(dir.join("huge.txt"), format!("{}\n", "z".repeat(6 << 20))).unwrap();
        run(dir, &["add", "huge.txt"]);
        let err = local_changes(dir, "origin", LocalSelection::Staged, None)
            .await
            .unwrap_err();
        assert!(matches!(err, GitError::TooLarge(5)), "{err:?}");
    }

    #[tokio::test]
    async fn streaming_parser_handles_chunked_renames_copies_invalid_and_stderr() {
        struct ChunkedReader<'a> {
            data: &'a [u8],
            step: usize,
        }

        impl AsyncRead for ChunkedReader<'_> {
            fn poll_read(
                mut self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                if self.data.is_empty() {
                    return std::task::Poll::Ready(Ok(()));
                }
                let take = self.step.min(self.data.len()).min(buf.remaining());
                buf.put_slice(&self.data[..take]);
                self.data = &self.data[take..];
                std::task::Poll::Ready(Ok(()))
            }
        }

        // Empty diff.
        let limits = DiffLimits {
            max_patch_bytes: 64,
            max_patch_files: 3,
            max_raw_bytes: 512,
        };
        let (raw, patch) = read_diff_stdout(ChunkedReader { data: b"", step: 1 }, limits)
            .await
            .unwrap();
        assert!(raw.is_empty() && patch.is_empty());

        // Rename + Copy metadata larger than max_patch_bytes, split 3 bytes at a time,
        // with patch exactly at max_patch_bytes (64).
        let stream_ok = [
            b":100644 100644 1111111 1111111 R100\0old_name.txt\0new_name.txt\0".as_slice(),
            b":100644 100644 2222222 2222222 C100\0src.txt\0copied.txt\0\0".as_slice(),
            &[b'p'; 64],
        ]
        .concat();
        assert!(stream_ok.len() > 64 + 64);
        let (raw, patch) = read_diff_stdout(
            ChunkedReader {
                data: &stream_ok,
                step: 3,
            },
            limits,
        )
        .await
        .unwrap();
        assert_eq!(patch.len(), 64);
        let (paths, rem) = diff_paths(&raw).unwrap();
        assert!(rem.is_empty());
        assert_eq!(paths.len(), 2);

        // One more patch byte trips TooLarge.
        let mut stream_over = stream_ok;
        stream_over.push(b'!');
        assert!(matches!(
            read_diff_stdout(
                ChunkedReader {
                    data: &stream_over,
                    step: 5,
                },
                limits,
            )
            .await,
            Err(DiffStreamError::TooLarge)
        ));

        // Corrupt metadata cases -> InvalidDiff.
        for bad in [
            b"\0diff --git a/x b/x\n".as_slice(),
            b"not-a-raw-header\0\0patch".as_slice(),
            b":100644 100644 1111111 2222222 X\0x.txt\0\0".as_slice(),
            b":100644 100644 1111111 2222222 R100\0only_one\0\0".as_slice(),
        ] {
            assert!(
                matches!(
                    read_diff_stdout(ChunkedReader { data: bad, step: 2 }, limits).await,
                    Err(DiffStreamError::InvalidDiff)
                ),
                "{bad:?}"
            );
        }

        // Metadata exceeding max_raw_bytes aborts without waiting for patch.
        let long_meta = [
            b":100644 100644 1111111 2222222 A\0".as_slice(),
            &[b'x'; 600],
            b"\0\0",
        ]
        .concat();
        assert!(matches!(
            read_diff_stdout(
                ChunkedReader {
                    data: &long_meta,
                    step: 7,
                },
                limits,
            )
            .await,
            Err(DiffStreamError::InvalidDiff)
        ));

        // Concurrent stderr flood larger than MAX_STDERR_BYTES does not deadlock or retain excess.
        let flood = vec![b'e'; MAX_STDERR_BYTES + 32_768];
        let drained = drain_stderr(ChunkedReader {
            data: &flood,
            step: 1_024,
        })
        .await
        .unwrap();
        assert_eq!(drained.len(), MAX_STDERR_BYTES);

        // Non-zero Git failure reports GitError::Failed, not InvalidDiff.
        let repo = init_repo();
        let missing = "f".repeat(40);
        let base = run(repo.path(), &["rev-parse", "HEAD"]).trim().to_owned();
        let failed = range_changes(repo.path(), &base, &missing)
            .await
            .unwrap_err();
        assert!(matches!(failed, GitError::Failed { .. }), "{failed:?}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn oversized_stream_kills_and_reaps_child_without_waiting() {
        let tmp = tempfile::tempdir().unwrap();
        let pid_file = tmp.path().join("child.pid");
        let mut command = Command::new("sh");
        command.args([
            "-c",
            "echo $$ > \"$1\"; trap '' PIPE; printf ':000000 100644 0000000 1111111 A\\0f.txt\\0\\0'; \
             dd if=/dev/zero bs=65536 count=96 2>/dev/null | tr '\\0' 'a'; sleep 60",
            "sh",
        ]);
        command.arg(&pid_file);
        let limits = DiffLimits {
            max_patch_bytes: 1 << 20,
            max_patch_files: 10,
            max_raw_bytes: 4_096,
        };
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            diff_command_output(command, "sh test", limits),
        )
        .await
        .expect("timed out waiting for bounded reader to kill child");
        assert!(matches!(result, Err(GitError::TooLarge(1))), "{result:?}");

        let pid = std::fs::read_to_string(&pid_file).unwrap();
        let pid = pid.trim();
        assert!(!pid.is_empty());
        let ps = std::process::Command::new("ps")
            .args(["-o", "stat=", "-p", pid])
            .output()
            .unwrap();
        assert!(
            !ps.status.success() || ps.stdout.is_empty(),
            "child {pid} still alive or zombie: {}",
            String::from_utf8_lossy(&ps.stdout)
        );
    }
}
