//! What the current checkout names: its source repository, its commit and its
//! local changes.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::Stdio;

use tokio::io::AsyncWriteExt as _;
use tokio::process::Command;

/// The largest patch the server reviews.
pub const MAX_PATCH_BYTES: usize = 5 << 20;
const MAX_PATCH_FILES: usize = 3_000;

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
    #[error("the local changes make a {0} MiB patch; Proofline reviews patches up to 5 MiB")]
    TooLarge(usize),
    #[error("the local changes include {0} files; Proofline reviews patches up to 3,000 files")]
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
    #[error(
        "the preview would run the external Git filter configured for {0:?}; stage the intended files and use --staged, or run the normal review knowingly"
    )]
    ExternalFilter(String),
    #[error(
        "the repository configures an external Git filter driver named {0:?}, which Git reports the same way as an absent attribute; stage the intended files and use --staged"
    )]
    AmbiguousFilter(String),
    #[error("could not read the effective Git attributes; no preview was prepared")]
    InvalidAttributes,
    #[error("could not represent the Git object directory {0:?} in the preview environment")]
    AlternatePath(PathBuf),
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

/// A preview must not fetch, run a transport, or start a fsmonitor helper.
fn apply_snapshot_policy(command: &mut Command, policy: SnapshotPolicy) {
    if policy == SnapshotPolicy::Preview {
        command
            .env("GIT_ALLOW_PROTOCOL", "")
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .args(["-c", "core.fsmonitor=false"]);
    }
}

/// Runs git in `dir` and returns its standard output untouched.
async fn git_in(dir: &Path, index: Option<&Path>, args: &[&str]) -> Result<Vec<u8>, GitError> {
    git_in_with_policy(dir, index, args, SnapshotPolicy::Review).await
}

async fn git_in_with_policy(
    dir: &Path,
    index: Option<&Path>,
    args: &[&str],
    policy: SnapshotPolicy,
) -> Result<Vec<u8>, GitError> {
    let mut command = Command::new("git");
    command.arg("-C").arg(dir);
    apply_snapshot_policy(&mut command, policy);
    command.args(args);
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

/// A path Git printed on its own line. Only the delimiter is removed, so a
/// path that itself contains spaces, newlines or non-UTF-8 bytes survives.
async fn path_in(dir: &Path, args: &[&str]) -> Result<PathBuf, GitError> {
    path_in_with_policy(dir, args, SnapshotPolicy::Review).await
}

async fn path_in_with_policy(
    dir: &Path,
    args: &[&str],
    policy: SnapshotPolicy,
) -> Result<PathBuf, GitError> {
    let output = git_in_with_policy(dir, None, args, policy).await?;
    path_output(&output)
}

fn path_output(output: &[u8]) -> Result<PathBuf, GitError> {
    #[cfg(windows)]
    let path = output
        .strip_suffix(b"\r\n")
        .or_else(|| output.strip_suffix(b"\n"))
        .unwrap_or(output);
    #[cfg(unix)]
    let path = output.strip_suffix(b"\n").unwrap_or(output);
    if path.is_empty() {
        return Err(GitError::Unavailable(
            "Git returned an empty path".to_owned(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt as _;
        Ok(PathBuf::from(OsString::from_vec(path.to_vec())))
    }
    #[cfg(windows)]
    {
        Ok(PathBuf::from(String::from_utf8(path.to_vec()).map_err(
            |_| GitError::Unavailable("Git returned a path that is not UTF-8".to_owned()),
        )?))
    }
}

/// Git's alternate-list encoding: one quoted entry per path, joined with the
/// platform separator. Quoting keeps separators and escapes unambiguous.
#[cfg(unix)]
fn alternate_list(primary: &Path, inherited: Option<&OsStr>) -> Result<OsString, GitError> {
    use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};

    let bytes = primary.as_os_str().as_bytes();
    if bytes.contains(&0) {
        return Err(GitError::AlternatePath(primary.to_path_buf()));
    }
    let mut value = Vec::with_capacity(bytes.len() + 2);
    value.push(b'"');
    for byte in bytes {
        match byte {
            b'"' | b'\\' => {
                value.push(b'\\');
                value.push(*byte);
            }
            0x20..=0x7e => value.push(*byte),
            _ => value.extend_from_slice(format!("\\{byte:03o}").as_bytes()),
        }
    }
    value.push(b'"');
    if let Some(inherited) = inherited.filter(|value| !value.is_empty()) {
        value.push(b':');
        value.extend_from_slice(inherited.as_bytes());
    }
    Ok(OsString::from_vec(value))
}

#[cfg(windows)]
fn alternate_list(primary: &Path, inherited: Option<&OsStr>) -> Result<OsString, GitError> {
    let primary = primary
        .to_str()
        .ok_or_else(|| GitError::AlternatePath(primary.to_path_buf()))?;
    let mut value = quote_alternate(primary);
    if let Some(inherited) = inherited.filter(|value| !value.is_empty()) {
        let inherited = inherited
            .to_str()
            .ok_or_else(|| GitError::AlternatePath(PathBuf::from("<non-UTF-8 path>")))?;
        value.push(';');
        value.push_str(inherited);
    }
    Ok(OsString::from(value))
}

#[cfg(windows)]
fn quote_alternate(path: &str) -> String {
    use std::fmt::Write as _;

    let mut value = String::from("\"");
    for character in path.chars() {
        match character {
            '"' | '\\' => {
                value.push('\\');
                value.push(character);
            }
            character if character.is_control() => {
                for byte in character.to_string().bytes() {
                    let _ = write!(value, "\\{byte:03o}");
                }
            }
            character => value.push(character),
        }
    }
    value.push('"');
    value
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
/// default branch when there is no upstream. Snapshot reads use the same
/// scratch object environment as the staging that follows them.
async fn base_with(snapshot: &Snapshot, dir: &Path, remote: &str) -> Result<String, GitError> {
    let default = format!("refs/remotes/{remote}/HEAD");
    for target in ["@{upstream}", default.as_str()] {
        if snapshot
            .line(dir, &["rev-parse", "--verify", "--quiet", target])
            .await
            .is_ok()
        {
            return commit_sha(&snapshot.line(dir, &["merge-base", "HEAD", target]).await?);
        }
    }
    Err(GitError::NoBase(remote.to_owned()))
}

/// Which local bytes contribute to the patch against its pinned base.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalSelection {
    /// Tracked working-tree files, including staged additions and deletions.
    Tracked,
    /// The original index, without reading unstaged or untracked file contents.
    Staged,
    /// The working tree, with untracked files that Git does not ignore.
    IncludeUntracked,
}

/// Whether snapshot preparation is an ordinary review or an offline preview.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SnapshotPolicy {
    Review,
    Preview,
}

/// One isolated snapshot: a copied index, a scratch object store, and the
/// original store as a read-only alternate. The temporary directory lives as
/// long as every Git subprocess that reads or writes the snapshot.
struct Snapshot {
    directory: tempfile::TempDir,
    index: PathBuf,
    objects: PathBuf,
    hooks: PathBuf,
    alternates: OsString,
    policy: SnapshotPolicy,
}

impl Snapshot {
    async fn new(root: &Path, policy: SnapshotPolicy) -> Result<Self, GitError> {
        let directory = tempfile::tempdir()
            .map_err(|error| GitError::Unavailable(format!("no temporary directory: {error}")))?;
        let objects = directory.path().join("objects");
        tokio::fs::create_dir_all(&objects).await.map_err(|error| {
            GitError::Unavailable(format!(
                "could not create the scratch object store: {error}"
            ))
        })?;
        let hooks = directory.path().join("hooks");
        if policy == SnapshotPolicy::Preview {
            tokio::fs::create_dir_all(&hooks).await.map_err(|error| {
                GitError::Unavailable(format!(
                    "could not create the preview hooks directory: {error}"
                ))
            })?;
        }
        let index = directory.path().join("index");
        let original_objects = path_in_with_policy(
            root,
            &[
                "rev-parse",
                "--path-format=absolute",
                "--git-path",
                "objects",
            ],
            policy,
        )
        .await?;
        let inherited = std::env::var_os("GIT_ALTERNATE_OBJECT_DIRECTORIES");
        let alternates = alternate_list(&original_objects, inherited.as_deref())?;
        let snapshot = Self {
            directory,
            index,
            objects,
            hooks,
            alternates,
            policy,
        };
        if let Some(original_index) = copy_index(root, &snapshot.index, policy).await? {
            // A split index's shared file belongs to the original Git
            // directory. Expand the copy inside a scratch Git directory so Git
            // never reads or rewrites the checkout's shared index.
            snapshot
                .expand_split_index(root, &original_index, policy)
                .await?;
        }
        Ok(snapshot)
    }

    fn command(&self, root: &Path) -> Command {
        let mut command = Command::new("git");
        command
            .arg("-C")
            .arg(root)
            .env("GIT_INDEX_FILE", &self.index)
            .env("GIT_OBJECT_DIRECTORY", &self.objects)
            .env("GIT_ALTERNATE_OBJECT_DIRECTORIES", &self.alternates)
            .args([
                "-c",
                "core.splitIndex=false",
                "-c",
                "maintenance.auto=false",
                "-c",
                "gc.auto=0",
            ])
            .kill_on_drop(true);
        apply_snapshot_policy(&mut command, self.policy);
        if self.policy == SnapshotPolicy::Preview {
            let mut hooks = OsString::from("core.hooksPath=");
            hooks.push(&self.hooks);
            command.arg("-c").arg(hooks);
        }
        command
    }

    async fn run(&self, root: &Path, args: &[&str]) -> Result<Vec<u8>, GitError> {
        let output = self
            .command(root)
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
        Ok(output.stdout)
    }

    async fn line(&self, root: &Path, args: &[&str]) -> Result<String, GitError> {
        let output = self.run(root, args).await?;
        Ok(String::from_utf8_lossy(&output).trim().to_owned())
    }

    async fn expand_split_index(
        &self,
        root: &Path,
        original_index: &Path,
        policy: SnapshotPolicy,
    ) -> Result<(), GitError> {
        let git_dir = path_in_with_policy(
            root,
            &["rev-parse", "--path-format=absolute", "--git-dir"],
            policy,
        )
        .await?;
        let scratch_git_dir = self.directory.path().join("git");
        tokio::fs::create_dir_all(scratch_git_dir.join("refs/heads"))
            .await
            .map_err(|error| {
                GitError::Unavailable(format!(
                    "could not create the scratch Git directory: {error}"
                ))
            })?;
        tokio::fs::write(
            scratch_git_dir.join("HEAD"),
            "ref: refs/heads/proofline-preview\n",
        )
        .await
        .map_err(|error| {
            GitError::Unavailable(format!(
                "could not prepare the scratch Git directory: {error}"
            ))
        })?;
        let object_format = self
            .line(root, &["rev-parse", "--show-object-format"])
            .await?;
        let config = if object_format == "sha256" {
            "[core]\n\trepositoryformatversion = 1\n[extensions]\n\tobjectFormat = sha256\n"
        } else if object_format == "sha1" {
            ""
        } else {
            return Err(GitError::Unavailable(
                "Git reported an unsupported object format".to_owned(),
            ));
        };
        tokio::fs::write(scratch_git_dir.join("config"), config)
            .await
            .map_err(|error| {
                GitError::Unavailable(format!(
                    "could not prepare the scratch Git directory: {error}"
                ))
            })?;
        copy_shared_indexes(original_index, &git_dir, &scratch_git_dir).await?;
        let mut command = self.command(root);
        command
            .env_remove("GIT_COMMON_DIR")
            .env("GIT_DIR", &scratch_git_dir)
            .env("GIT_WORK_TREE", root)
            .args(["update-index", "--no-split-index"]);
        let output = command
            .output()
            .await
            .map_err(|error| GitError::Unavailable(error.to_string()))?;
        if !output.status.success() {
            return Err(GitError::Failed {
                command: "update-index --no-split-index".to_owned(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            });
        }
        Ok(())
    }

    async fn run_with_stdin(
        &self,
        root: &Path,
        args: &[&str],
        input: &[u8],
    ) -> Result<Vec<u8>, GitError> {
        let mut child = self
            .command(root)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| GitError::Unavailable(error.to_string()))?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| GitError::Unavailable("could not write to git check-attr".to_owned()))?;
        let input = input.to_vec();
        let writer = tokio::spawn(async move {
            stdin.write_all(&input).await?;
            stdin.shutdown().await
        });
        let output = child
            .wait_with_output()
            .await
            .map_err(|error| GitError::Unavailable(error.to_string()))?;
        let written = writer
            .await
            .map_err(|error| GitError::Unavailable(error.to_string()))?;
        if !output.status.success() {
            return Err(GitError::Failed {
                command: args.join(" "),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            });
        }
        written.map_err(|error| GitError::Unavailable(error.to_string()))?;
        Ok(output.stdout)
    }

    /// Preview refuses a configuration that would let `git add` run an
    /// external clean or process filter. The returned driver names are also
    /// overridden at the staging boundary, so a changed attribute cannot run a
    /// driver discovered here. A driver configured concurrently after this
    /// inspection is outside the guard set; preview assumes stable Git config.
    async fn check_preview_filters(
        &self,
        root: &Path,
        selection: LocalSelection,
    ) -> Result<Vec<String>, GitError> {
        if self.policy != SnapshotPolicy::Preview || selection == LocalSelection::Staged {
            return Ok(Vec::new());
        }
        let drivers = self.filter_drivers(root).await?;
        for marker in ["unspecified", "unset", "set"] {
            if drivers.iter().any(|driver| driver == marker) {
                return Err(GitError::AmbiguousFilter(marker.to_owned()));
            }
        }
        let mut candidates = self.run(root, &["ls-files", "-z", "--cached"]).await?;
        if selection == LocalSelection::IncludeUntracked {
            candidates.extend_from_slice(
                &self
                    .run(root, &["ls-files", "-z", "--others", "--exclude-standard"])
                    .await?,
            );
        }
        if !candidates.is_empty() {
            let output = self
                .run_with_stdin(
                    root,
                    &["check-attr", "-z", "--stdin", "filter"],
                    &candidates,
                )
                .await?;
            let mut fields = output.split(|byte| *byte == 0);
            while let Some(path) = fields.next() {
                if path.is_empty() {
                    break;
                }
                let attribute = fields.next().ok_or(GitError::InvalidAttributes)?;
                let value = fields.next().ok_or(GitError::InvalidAttributes)?;
                if attribute != b"filter" {
                    return Err(GitError::InvalidAttributes);
                }
                if matches!(value, b"unspecified" | b"unset" | b"set") {
                    // A configured driver with this literal name was refused
                    // above; otherwise Git cannot run an external filter here.
                    continue;
                }
                if drivers.iter().any(|driver| driver.as_bytes() == value) {
                    return Err(GitError::ExternalFilter(
                        String::from_utf8_lossy(path).into_owned(),
                    ));
                }
            }
        }
        let mut guards = drivers;
        guards.extend(["unspecified", "unset", "set"].map(str::to_owned));
        guards.sort();
        guards.dedup();
        Ok(guards)
    }

    /// External clean and process filter names configured in this checkout.
    async fn filter_drivers(&self, root: &Path) -> Result<Vec<String>, GitError> {
        let output = self
            .command(root)
            .args([
                "config",
                "--name-only",
                "-z",
                "--get-regexp",
                r"^filter\..*\.(clean|process)$",
            ])
            .output()
            .await
            .map_err(|error| GitError::Unavailable(error.to_string()))?;
        match output.status.code() {
            Some(0) => {}
            Some(1) => return Ok(Vec::new()),
            _ => {
                return Err(GitError::Failed {
                    command: "config --get-regexp filter".to_owned(),
                    stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
                });
            }
        }
        let mut drivers = Vec::new();
        for key in output.stdout.split(|byte| *byte == 0) {
            let Some(key) = key.strip_prefix(b"filter.") else {
                continue;
            };
            let Some(name) = key
                .strip_suffix(b".clean")
                .or_else(|| key.strip_suffix(b".process"))
            else {
                continue;
            };
            let name = String::from_utf8(name.to_vec()).map_err(|_| GitError::InvalidAttributes)?;
            if name.contains(['\0', '\n', '\r', '=']) {
                return Err(GitError::InvalidAttributes);
            }
            drivers.push(name);
        }
        drivers.sort();
        drivers.dedup();
        Ok(drivers)
    }

    /// Runs a snapshot command with the discovered external filters forced to
    /// fail closed. This is the execution-boundary backstop for attribute or
    /// configuration changes to those drivers after inspection. A driver first
    /// configured after inspection is not covered; preview assumes stable Git
    /// configuration.
    async fn run_with_filter_guards(
        &self,
        root: &Path,
        args: &[&str],
        guards: &[String],
    ) -> Result<Vec<u8>, GitError> {
        let mut command = self.command(root);
        for name in guards {
            command
                .arg("-c")
                .arg(format!("filter.{name}.required=true"))
                .arg("-c")
                .arg(format!("filter.{name}.clean=false"))
                .arg("-c")
                .arg(format!("filter.{name}.process=false"));
        }
        let output = command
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
        Ok(output.stdout)
    }
}

/// Local changes against one merge-base. A copied index collects the selected
/// bytes, so the person's index is untouched. New objects are written to a
/// scratch object store; the checkout's object store is only an alternate.
pub async fn local_changes(
    dir: &Path,
    remote: &str,
    selection: LocalSelection,
    path: Option<&str>,
) -> Result<LocalChanges, GitError> {
    local_changes_with_policy(dir, remote, selection, path, SnapshotPolicy::Review).await
}

pub(crate) async fn local_changes_with_policy(
    dir: &Path,
    remote: &str,
    selection: LocalSelection,
    path: Option<&str>,
    policy: SnapshotPolicy,
) -> Result<LocalChanges, GitError> {
    let root = path_in_with_policy(dir, &["rev-parse", "--show-toplevel"], policy).await?;
    let snapshot = Snapshot::new(&root, policy).await?;
    let base_commit_sha = base_with(&snapshot, &root, remote).await?;
    let add = match selection {
        LocalSelection::Tracked => Some("--update"),
        LocalSelection::Staged => None,
        LocalSelection::IncludeUntracked => Some("--all"),
    };
    if let Some(add) = add {
        let guards = snapshot.check_preview_filters(&root, selection).await?;
        snapshot
            .run_with_filter_guards(
                &root,
                &["-c", "advice.addEmbeddedRepo=false", "add", add],
                &guards,
            )
            .await?;
    }
    if let Some(path) = path {
        check_one_path(&root, &snapshot, &base_commit_sha, path).await?;
    }
    diff_with(&root, Some(&snapshot), base_commit_sha, None, path).await
}

/// Copies the repository's index to `index`. A repository with nothing
/// staged yet has no index, which leaves `index` absent too.
async fn copy_index(
    root: &Path,
    index: &Path,
    policy: SnapshotPolicy,
) -> Result<Option<PathBuf>, GitError> {
    let current = path_in_with_policy(
        root,
        &["rev-parse", "--path-format=absolute", "--git-path", "index"],
        policy,
    )
    .await?;
    match tokio::fs::copy(&current, index).await {
        Ok(_) => Ok(Some(current)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(GitError::Unavailable(format!(
            "could not copy the index: {error}"
        ))),
    }
}

/// Copies shared-index files into the scratch Git directory. They are small
/// metadata files, not the object database. Without this copy Git would read
/// or rewrite the checkout's shared index while expanding a split index.
async fn copy_shared_indexes(
    original_index: &Path,
    git_dir: &Path,
    target: &Path,
) -> Result<(), GitError> {
    let mut sources = Vec::new();
    if let Some(parent) = original_index.parent() {
        sources.push(parent.to_path_buf());
    }
    sources.push(git_dir.to_path_buf());
    for source in sources {
        let mut entries = match tokio::fs::read_dir(&source).await {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(GitError::Unavailable(format!(
                    "could not read the shared index directory: {error}"
                )));
            }
        };
        while let Some(entry) = entries
            .next_entry()
            .await
            .map_err(|error| GitError::Unavailable(error.to_string()))?
        {
            if !entry
                .file_name()
                .to_string_lossy()
                .starts_with("sharedindex.")
            {
                continue;
            }
            let metadata = match tokio::fs::metadata(entry.path()).await {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => {
                    return Err(GitError::Unavailable(format!(
                        "could not read a shared index: {error}"
                    )));
                }
            };
            if !metadata.is_file() {
                continue;
            }
            tokio::fs::copy(entry.path(), target.join(entry.file_name()))
                .await
                .map_err(|error| {
                    GitError::Unavailable(format!("could not copy a shared index: {error}"))
                })?;
        }
    }
    Ok(())
}

/// Refuses a `--path` that is not one literal file: a malformed segment, a
/// directory in the scratch `index` or the base, or a path in neither.
async fn check_one_path(
    root: &Path,
    snapshot: &Snapshot,
    base_commit_sha: &str,
    path: &str,
) -> Result<(), GitError> {
    if path.contains('\0') || path.split('/').any(|part| matches!(part, "" | "." | "..")) {
        return Err(GitError::InvalidLocalPath(path.to_owned()));
    }
    let indexed = snapshot
        .run(root, &["--literal-pathspecs", "ls-files", "-z", "--", path])
        .await?;
    let base_paths = snapshot
        .run(
            root,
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
    let root = path_in(dir, &["rev-parse", "--show-toplevel"]).await?;
    let head = commit_sha(head)?;
    diff_with(&root, None, commit_sha(base)?, Some(&head), None).await
}

/// The base of a branch the remote does not have yet: its merge-base with
/// `remote`'s default branch.
pub async fn new_branch_base(dir: &Path, remote: &str, head: &str) -> Result<String, GitError> {
    let default = format!("refs/remotes/{remote}/HEAD");
    merge_base(dir, remote, &commit_sha(head)?, &[default.as_str()]).await
}

/// The patch from `base_commit_sha` to `head`, or to `index` when `head` is
/// `None`. A snapshot reads the index and new objects from its scratch stores;
/// a pushed range reads the checkout's own stores unchanged.
async fn diff_with(
    root: &Path,
    snapshot: Option<&Snapshot>,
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
    let output = match snapshot {
        Some(snapshot) => snapshot.run(root, &args).await?,
        None => git_in(root, None, &args).await?,
    };
    let (paths, patch) = diff_paths(&output)?;
    if patch.len() > MAX_PATCH_BYTES {
        return Err(GitError::TooLarge(patch.len().div_ceil(1 << 20)));
    }
    if paths.len() > MAX_PATCH_FILES {
        return Err(GitError::TooManyFiles(paths.len()));
    }
    let patch = String::from_utf8(patch.to_vec()).map_err(|_| GitError::NotUtf8)?;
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
        if !header.starts_with(b":") {
            return Err(GitError::InvalidDiff);
        }
        let status = header
            .split(|byte| *byte == b' ')
            .next_back()
            .and_then(|status| status.first())
            .ok_or(GitError::InvalidDiff)?;
        let first = diff_path(&mut output)?;
        let file = match status {
            b'A' => PatchPaths {
                old: None,
                new: Some(first),
            },
            b'D' => PatchPaths {
                old: Some(first),
                new: None,
            },
            b'R' | b'C' => PatchPaths {
                old: Some(first),
                new: Some(diff_path(&mut output)?),
            },
            b'M' | b'T' => PatchPaths {
                old: Some(first.clone()),
                new: Some(first),
            },
            _ => return Err(GitError::InvalidDiff),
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

    #[cfg(unix)]
    #[test]
    fn printed_paths_keep_spaces_and_embedded_newlines() {
        use std::os::unix::ffi::OsStrExt as _;

        for (output, expected) in [
            (&b"/tmp/space \n"[..], &b"/tmp/space "[..]),
            (&b"/tmp/new\nline\n"[..], &b"/tmp/new\nline"[..]),
        ] {
            assert_eq!(
                path_output(output).unwrap().as_os_str().as_bytes(),
                expected
            );
        }
        assert!(path_output(b"\n").is_err());
    }

    #[tokio::test]
    async fn sha256_split_indexes_keep_the_repository_object_format() {
        let repo = tempfile::tempdir().unwrap();
        let dir = repo.path();
        run(dir, &["init", "-q", "--object-format=sha256", "-b", "main"]);
        run(dir, &["config", "user.email", "dev@example.com"]);
        run(dir, &["config", "user.name", "dev"]);
        std::fs::write(dir.join("a.txt"), "base\n").unwrap();
        run(dir, &["add", "a.txt"]);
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
        run(dir, &["update-index", "--split-index"]);
        std::fs::write(dir.join("a.txt"), "changed\n").unwrap();
        let changes = local_changes(dir, "origin", LocalSelection::Tracked, None)
            .await
            .unwrap();
        assert!(changes.patch.contains("+changed"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn staging_guards_fail_closed_even_when_attribute_inspection_is_bypassed() {
        use std::os::unix::fs::PermissionsExt as _;

        for kind in ["clean", "process"] {
            let repo = tempfile::tempdir().unwrap();
            let dir = repo.path();
            let sentinel = dir.join(format!("{kind}-ran"));
            let script = dir.join(format!("{kind}.sh"));
            std::fs::write(
                &script,
                format!(
                    "#!/bin/sh\ncat >/dev/null\ntouch '{}'\nexit 1\n",
                    sentinel.display()
                ),
            )
            .unwrap();
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
            run(dir, &["init", "-q", "-b", "main"]);
            run(dir, &["config", "user.email", "dev@example.com"]);
            run(dir, &["config", "user.name", "dev"]);
            std::fs::write(dir.join(".gitattributes"), "*.txt filter=guard\n").unwrap();
            std::fs::write(dir.join("a.txt"), "base\n").unwrap();
            run(dir, &["add", "a.txt"]);
            run(dir, &["commit", "-qm", "base"]);
            run(
                dir,
                &[
                    "config",
                    &format!("filter.guard.{kind}"),
                    script.to_str().unwrap(),
                ],
            );
            std::fs::write(dir.join("a.txt"), "changed\n").unwrap();
            let snapshot = Snapshot::new(dir, SnapshotPolicy::Preview).await.unwrap();
            let output = snapshot
                .run_with_filter_guards(dir, &["add", "-u"], &["guard".to_owned()])
                .await;
            assert!(output.is_err(), "{kind} guard did not fail");
            assert!(!sentinel.exists(), "{kind} filter executed");
        }
    }

    #[cfg(unix)]
    #[test]
    fn alternate_lists_quote_separators_and_preserve_inherited_entries() {
        use std::os::unix::ffi::OsStrExt as _;

        let value = alternate_list(
            Path::new("/tmp/primary:objects"),
            Some(OsStr::new("/tmp/extra:objects")),
        )
        .unwrap();
        assert_eq!(
            value.as_os_str().as_bytes(),
            b"\"/tmp/primary:objects\":/tmp/extra:objects"
        );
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
}
