//! Git hooks that review a commit or a push as it leaves the checkout.
//! `hooks install` writes one small script per hook, or adds Proofline to the
//! configuration of the hook manager that runs the hook. Either calls
//! `hook run`, which reviews exactly what the commit or push adds and applies
//! the developer's exit policy. A review that did not complete is printed as
//! not reviewed, never as clean.

mod managers;

use std::io::IsTerminal as _;
use std::path::{Path, PathBuf};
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
use crate::render::location;
use crate::severity::Severity;
use crate::text::one_line;
use crate::{RepositoryArgs, Verdict, connect, connected_repository, preflight, read_review, say};

/// Identifies a script this CLI wrote. Uninstall removes a hook only when its
/// whole text is the script this version writes, so an edited hook stays.
const MARKER: &str =
    "# Installed by `proofline hooks install`; `proofline hooks uninstall` removes it.";
/// The most refs one push reviews; the rest print as not reviewed.
const MAX_PUSH_REFS: usize = 3;
const MAX_TIMEOUT_SECONDS: u64 = 1_800;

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
    /// Write hook scripts into this repository's hooks directory, or add
    /// Proofline to the configuration of pre-commit, prek or lefthook when
    /// one of them runs the hook.
    Install(InstallArgs),
    /// Remove the hook scripts `hooks install` wrote.
    Uninstall(Selection),
}

#[derive(Debug, Args)]
struct InstallArgs {
    #[command(flatten)]
    selection: Selection,
    /// Write a hook manager's configuration change without asking.
    #[arg(long, conflicts_with = "print")]
    yes: bool,
    /// Show a hook manager's configuration change and write nothing.
    #[arg(long)]
    print: bool,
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
    let (selection, mode) = match &args.action {
        HooksAction::Install(install) => (
            &install.selection,
            Some(if install.print {
                managers::Mode::Print
            } else if install.yes {
                managers::Mode::Yes
            } else {
                managers::Mode::Ask
            }),
        ),
        HooksAction::Uninstall(selection) => (selection, None),
    };
    let hooks = selection.hooks();
    let dir = git::hooks_dir(here).await?;
    if let Some(path) = git::config(here, "core.hooksPath").await? {
        // Husky 9 points Git at `.husky/_`, whose runner `h` runs `.husky/NAME`,
        // a plain script this CLI can write.
        if dir.file_name().is_some_and(|name| name == "_")
            && tokio::fs::try_exists(dir.join("h")).await.unwrap_or(false)
            && let Some(husky) = dir.parent()
        {
            for hook in hooks {
                if mode == Some(managers::Mode::Print) {
                    print_script(husky, hook).await?;
                } else if mode.is_some() {
                    install(husky, hook).await?;
                } else {
                    uninstall(husky, hook).await?;
                }
            }
            return Ok(());
        }
        if mode.is_some() {
            // A shared hooks directory owns its scripts.
            for hook in hooks {
                say(&format!(
                    "core.hooksPath is {}, so nothing was written. Add this line to its {} hook: {}",
                    one_line(&path),
                    hook.name(),
                    hook.line()
                ));
            }
            return Ok(());
        }
    }
    let mut managed: Vec<(managers::Tool, Option<String>, Vec<Hook>)> = Vec::new();
    for hook in hooks {
        match managers::owner(here, &dir, hook).await {
            Some(tool) => {
                let config = managers::installed_config(here, &dir, hook, tool).await;
                match managed
                    .iter_mut()
                    .find(|(owner, file, _)| *owner == tool && *file == config)
                {
                    Some((_, _, owned)) => owned.push(hook),
                    None => managed.push((tool, config, vec![hook])),
                }
            }
            None if mode == Some(managers::Mode::Print) => print_script(&dir, hook).await?,
            None if mode.is_some() => install(&dir, hook).await?,
            None => uninstall(&dir, hook).await?,
        }
    }
    for (tool, config, hooks) in managed {
        let config = config.as_deref();
        if let Some(mode) = mode {
            for hook in managers::configure(here, &dir, tool, config, &hooks, mode).await? {
                remove_beside_manager(&dir, hook, mode == managers::Mode::Print).await?;
            }
            continue;
        }
        for hook in &hooks {
            remove_beside_manager(&dir, *hook, false).await?;
        }
        if let Some(note) = managers::uninstall_note(here, tool, config, &hooks).await {
            say(&note);
        }
    }
    Ok(())
}

/// Removes this CLI's own script where a hook manager still runs it beside
/// its own entry: prek's Git config hooks leave `.git/hooks/NAME` running,
/// and pre-commit runs the script it replaced, kept as `NAME.legacy`. Once
/// the manager runs Proofline, either would review the change a second time.
/// lefthook keeps the replaced script as `NAME.old` and puts it back when it
/// is uninstalled. With `print`, nothing is removed.
async fn remove_beside_manager(dir: &Path, hook: Hook, print: bool) -> anyhow::Result<()> {
    for path in own_scripts_beside(dir, hook).await {
        if print {
            say(&format!(
                "{} is Proofline's own {} hook, and would be removed.",
                path.display(),
                hook.name()
            ));
            continue;
        }
        tokio::fs::remove_file(&path)
            .await
            .with_context(|| format!("could not remove {}", path.display()))?;
        say(&format!(
            "Removed the {} hook at {}.",
            hook.name(),
            path.display()
        ));
    }
    Ok(())
}

/// This CLI's own scripts for `hook` that a hook manager may still run.
async fn own_scripts_beside(dir: &Path, hook: Hook) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for path in [
        dir.join(hook.name()),
        dir.join(format!("{}.legacy", hook.name())),
        dir.join(format!("{}.old", hook.name())),
    ] {
        if tokio::fs::read(&path)
            .await
            .is_ok_and(|existing| existing == hook.script().as_bytes())
        {
            found.push(path);
        }
    }
    found
}

/// `--print` writes nothing: it says what `install` would do.
async fn print_script(dir: &Path, hook: Hook) -> anyhow::Result<()> {
    let path = dir.join(hook.name());
    let script = hook.script();
    match tokio::fs::read(&path).await {
        Ok(existing) if existing == script.as_bytes() => say(&format!(
            "The {} hook at {} is already installed.",
            hook.name(),
            path.display()
        )),
        Ok(_) => say(&format!(
            "{} already exists, so it would be left unchanged. Add this line to it: {}",
            path.display(),
            hook.line()
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => say(&format!(
            "{} was not written. To run Proofline, make it an executable script that contains:\n{}",
            path.display(),
            script.trim_end()
        )),
        Err(error) => {
            return Err(error).with_context(|| format!("could not read {}", path.display()));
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

/// The one push pre-commit and prek describe to a pre-push hook. They keep
/// Git's ref lines from the hook and set these variables instead, for the
/// first branch of the push only.
#[derive(Debug, Default)]
struct PreCommitPush {
    /// Which of the two ran the hook, for the messages.
    tool: &'static str,
    from_ref: Option<String>,
    to_ref: Option<String>,
    local_branch: Option<String>,
    remote_branch: Option<String>,
    remote_name: Option<String>,
    remote_url: Option<String>,
}

impl PreCommitPush {
    fn from_env() -> Option<Self> {
        let var = |name: &str| std::env::var(name).ok().filter(|value| !value.is_empty());
        (var("PRE_COMMIT").as_deref() == Some("1")).then(|| Self {
            tool: if var("PREK_HOOK_STAGE").is_some() {
                "prek"
            } else {
                "pre-commit"
            },
            from_ref: var("PRE_COMMIT_FROM_REF"),
            to_ref: var("PRE_COMMIT_TO_REF"),
            local_branch: var("PRE_COMMIT_LOCAL_BRANCH"),
            remote_branch: var("PRE_COMMIT_REMOTE_BRANCH"),
            remote_name: var("PRE_COMMIT_REMOTE_NAME"),
            remote_url: var("PRE_COMMIT_REMOTE_URL"),
        })
    }
}

/// What a pre-push hook learns about the push.
#[derive(Debug, PartialEq, Eq)]
enum PushInput {
    /// Every ref the push creates or updates, from Git's own lines.
    Refs(Vec<PushedRef>),
    /// The first ref of the push, which is all pre-commit and prek pass on.
    FirstOnly(PushedRef),
    /// The hook manager kept the push from the hook, and how to fix that.
    Hidden(String),
    /// The hook manager named a tag first, which is not reviewed, as with
    /// Git's own lines. Branches pushed with it cannot be seen.
    TagOnly,
}

/// How a pre-push hook was called, from its arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Caller {
    /// Git, which passes a remote's name and the URL it pushes to.
    Git,
    /// Something that passes other arguments.
    Other,
    /// Something that passes none, which Git never does.
    Bare,
}

/// Git's ref lines decide when the hook has them. `stdin` is `None` when it
/// is a terminal, which Git never gives a pre-push hook: reading it would
/// wait for the developer to type. When Git itself ran the hook, empty input
/// is a push with nothing to update, even if a hook manager's variables
/// leaked into the environment. Without Git's arguments it is lefthook
/// keeping the push from the hook.
fn push_input(
    stdin: Option<&str>,
    pre_commit: Option<&PreCommitPush>,
    caller: Caller,
) -> anyhow::Result<PushInput> {
    if let Some(lines) = stdin.filter(|lines| caller == Caller::Git || !lines.trim().is_empty()) {
        return pushed_refs(lines).map(PushInput::Refs);
    }
    if let Some(push) = pre_commit {
        let tool = push.tool;
        let Some(remote_ref) = &push.remote_branch else {
            return Ok(PushInput::Hidden(format!(
                "{tool} ran the hook without the pushed commits. Give the hook `stages: [pre-push]` and let `git push` run it"
            )));
        };
        // Git's own lines skip tags, and a tag pushed alone is not a gap
        // there. A tag named first can hide branches pushed with it, which
        // the note says.
        if remote_ref.starts_with("refs/tags/") {
            return Ok(PushInput::TagOnly);
        }
        let zero = || "0".repeat(40);
        let (local, remote_sha) = match (&push.from_ref, &push.to_ref, &push.local_branch) {
            // For a new branch, pre-commit names the parent of its first new commit.
            (Some(from_ref), Some(to_ref), _) => (to_ref, from_ref.clone()),
            // For a push from a root commit, prek names only the commit pushed
            // and pre-commit only the branches.
            (None, Some(to_ref), _) => (to_ref, zero()),
            (None, None, Some(local_branch)) => (local_branch, zero()),
            _ => {
                return Ok(PushInput::Hidden(format!(
                    "{tool} ran the hook without the pushed commits. Give the hook `stages: [pre-push]` and let `git push` run it"
                )));
            }
        };
        return Ok(PushInput::FirstOnly(PushedRef {
            remote_ref: remote_ref.clone(),
            local_sha: local.clone(),
            remote_sha,
        }));
    }
    if stdin.is_none() || caller == Caller::Bare {
        let mut reason = "Git's push input did not reach the hook. If lefthook runs it, set `use_stdin: true` on the Proofline command".to_owned();
        // lefthook gives the same empty input for a push it hid and, with
        // `use_stdin`, for a push with nothing to send.
        if stdin.is_some() {
            reason.push_str(". If that is already set, this push had nothing to send");
        }
        return Ok(PushInput::Hidden(reason));
    }
    Ok(PushInput::Refs(Vec::new()))
}

/// What one hook reviews: the staged patch, or one pushed branch.
#[derive(Debug)]
struct Subject {
    label: String,
    changes: Result<LocalChanges, String>,
}

/// What one subject came to.
#[derive(Debug)]
enum Report {
    /// The selection matches its base.
    Nothing,
    /// No review result, and why.
    Unreviewed(String),
    /// The review as last read; `state` is `None` while it runs.
    Read {
        review_id: Uuid,
        url: Url,
        detail: Box<ReviewDetail>,
        state: Option<Outcome>,
    },
}

/// What one hook run reviews, and what it knows it left out.
#[derive(Debug, Default)]
struct Push {
    subjects: Vec<Subject>,
    /// Branches over [`MAX_PUSH_REFS`], which are not reviewed.
    skipped: usize,
    /// Local branches the remote lacks commits of, when the hook manager
    /// passed only the first ref: the push may include them.
    unseen: Vec<String>,
    /// The hook manager that passed only the first ref.
    tool: Option<&'static str>,
    /// That first ref was a tag.
    tag_only: bool,
}

async fn subjects(
    hook: Hook,
    here: &Path,
    remote: &str,
    stdin: Option<&str>,
    pre_commit: Option<&PreCommitPush>,
    caller: Caller,
) -> anyhow::Result<Push> {
    match hook {
        Hook::PreCommit => Ok(Push {
            subjects: vec![Subject {
                label: "the staged changes".to_owned(),
                changes: git::local_changes(here, remote, LocalSelection::Staged, None)
                    .await
                    .map_err(|error| error.to_string()),
            }],
            ..Push::default()
        }),
        Hook::PrePush => {
            let (pushed, first_only) = match push_input(stdin, pre_commit, caller)? {
                PushInput::Refs(pushed) => (pushed, false),
                PushInput::FirstOnly(pushed) => (vec![pushed], true),
                PushInput::TagOnly => {
                    return Ok(Push {
                        tool: pre_commit.map(|push| push.tool),
                        tag_only: true,
                        ..Push::default()
                    });
                }
                PushInput::Hidden(reason) => {
                    return Ok(Push {
                        subjects: vec![Subject {
                            label: "this push".to_owned(),
                            changes: Err(reason),
                        }],
                        ..Push::default()
                    });
                }
            };
            let skipped = pushed.len().saturating_sub(MAX_PUSH_REFS);
            let mut subjects = Vec::new();
            let mut reviewed = Vec::new();
            for pushed in pushed.into_iter().take(MAX_PUSH_REFS) {
                let branch = pushed
                    .remote_ref
                    .strip_prefix("refs/heads/")
                    .unwrap_or(&pushed.remote_ref)
                    .to_owned();
                let changes = async {
                    let local = match git::commit_sha(&pushed.local_sha) {
                        Ok(sha) => sha,
                        Err(_) => git::resolve(here, &pushed.local_sha).await?,
                    };
                    reviewed.push(local.clone());
                    // pre-commit's base for a new branch is the parent of its
                    // first new commit; Git's lines leave the base to this CLI,
                    // which uses the merge-base with the default branch. Use
                    // the same base whichever ran the hook. For a branch the
                    // remote has, pre-commit names the remote's commit, which
                    // no tracking branch may hold (a single-branch clone), so
                    // a missing tracking branch alone does not make it new.
                    let new_branch = is_zero(&pushed.remote_sha)
                        || (first_only
                            && !git::has_remote_branch(here, remote, &branch).await
                            && git::on_remote(here, remote, &pushed.remote_sha).await);
                    let base = if new_branch {
                        match git::new_branch_base(here, remote, &local).await {
                            Err(_) if !is_zero(&pushed.remote_sha) => pushed.remote_sha,
                            base => base?,
                        }
                    } else {
                        pushed.remote_sha
                    };
                    git::range_changes(here, &base, &local).await
                }
                .await
                .map_err(|error| error.to_string());
                subjects.push(Subject {
                    label: branch,
                    changes,
                });
            }
            let unseen = if first_only {
                git::unpushed_branches(here, remote, &reviewed).await
            } else {
                Vec::new()
            };
            Ok(Push {
                subjects,
                skipped,
                unseen,
                tool: pre_commit.map(|push| push.tool),
                tag_only: false,
            })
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
    // Git passes a pre-push hook a remote's name and the URL it pushes to,
    // or the URL twice for a push to a URL. A hook manager passes no such
    // pair, and a manager's variables left in the environment of a push that
    // Git itself runs the hook for describe some other push.
    let mut caller = match args.as_slice() {
        [] => Caller::Bare,
        [name, url] if name == url => Caller::Git,
        [name, url] if git::push_urls(here, name).await.contains(url) => Caller::Git,
        _ => Caller::Other,
    };
    let stdin = match hook {
        Hook::PrePush => read_push_input().await?,
        Hook::PreCommit => None,
    };
    // A manager's variables describe the push only when the hook did not get
    // Git's own lines; otherwise they were left from some other push.
    let pre_commit = (hook == Hook::PrePush
        && caller != Caller::Git
        && stdin.as_deref().is_none_or(|lines| lines.trim().is_empty()))
    .then(PreCommitPush::from_env)
    .flatten();
    let pre_commit = pre_commit.as_ref();
    // The URL names the repository even when the push goes to a URL rather
    // than a remote. A hook manager's variables come first: without
    // `pass_filenames: false`, its arguments are file names. lefthook runs
    // its commands through a shell, so the command it is given passes no
    // arguments: a remote's name or URL there could run as shell. Without
    // them, the remote is the one `git push` would use.
    let remote = match pre_commit
        .and_then(|push| push.remote_name.as_ref())
        .or_else(|| args.first())
    {
        Some(remote) => remote.clone(),
        None if hook == Hook::PrePush => git::push_remote(here).await,
        None => "origin".to_owned(),
    };
    let remote = remote.as_str();
    // lefthook passes no arguments, with or without `use_stdin`, and Git runs
    // the hook with no lines when the remote already has everything. Empty
    // input then hides a push only if the remote lacks HEAD. This is a guess: on
    // a branch with unpushed commits, pushing another branch that is up to date
    // still counts as hidden, because the two cannot be told apart.
    if caller == Caller::Bare
        && pre_commit.is_none()
        && stdin
            .as_deref()
            .is_some_and(|lines| lines.trim().is_empty())
        && git::on_remote(here, remote, "HEAD").await
    {
        caller = Caller::Other;
    }
    let repository = RepositoryArgs {
        repo: pre_commit
            .and_then(|push| push.remote_url.as_ref())
            .or_else(|| args.get(1))
            .filter(|url| url.contains(':'))
            .cloned(),
        source_provider,
        remote: remote.to_owned(),
    };
    let push = subjects(hook, here, remote, stdin.as_deref(), pre_commit, caller).await?;
    let mut reports = Vec::new();
    let mut api: Option<Result<Api, String>> = None;
    for subject in push.subjects {
        let report = match ready(subject.changes) {
            Err(report) => report,
            Ok(changes) => {
                // Connect once, and only when something needs a review.
                let connection = match api.take() {
                    Some(connection) => connection,
                    None => match Http::new(origin.clone()) {
                        Ok(http) => connect(http, token.clone(), org)
                            .await
                            .map_err(|error| format!("{error:#}")),
                        Err(error) => Err(error.to_string()),
                    },
                };
                let report = match &connection {
                    Ok(api) => request(api, &repository, hook, changes, deadline).await,
                    Err(error) => Report::Unreviewed(error.clone()),
                };
                api = Some(connection);
                report
            }
        };
        reports.push((subject.label, report));
    }
    let note = unseen_note(push.tool, &push.unseen, push.tag_only);
    Ok(conclude(
        hook,
        &settings,
        &reports,
        push.skipped,
        note.as_deref(),
    ))
}

/// The changes, once they are known to need a review and pass the local
/// refusals that run before any upload.
fn ready(changes: Result<LocalChanges, String>) -> Result<LocalChanges, Report> {
    let changes = changes.map_err(Report::Unreviewed)?;
    if changes.files() == 0 {
        return Err(Report::Nothing);
    }
    preflight::check(&changes, &[]).map_err(|error| Report::Unreviewed(error.to_string()))?;
    Ok(changes)
}

async fn request(
    api: &Api,
    repository: &RepositoryArgs,
    hook: Hook,
    changes: LocalChanges,
    deadline: tokio::time::Instant,
) -> Report {
    let requested = async {
        let (_, repository_id) = connected_repository(api, repository).await?;
        let request = PatchReviewRequest {
            base_commit_sha: changes.base_commit_sha,
            patch: changes.patch,
            trigger_source: Some(hook.trigger_source()),
            verify_finding_ids: Vec::new(),
        };
        let requested = api.request_patch_review(repository_id, &request).await?;
        let (_, detail, state) = read_review(api, requested.review_id, Some(deadline), false)
            .await?
            .context("Proofline did not answer a read of the review before the deadline")?;
        anyhow::Ok((requested.review_id, detail, state))
    };
    match requested.await {
        Ok((review_id, detail, state)) => Report::Read {
            review_id,
            url: api.review_url(review_id),
            detail: Box::new(detail),
            state,
        },
        Err(error) => Report::Unreviewed(format!("{error:#}")),
    }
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

/// Git's pre-push lines, or `None` when stdin is a terminal, which Git never
/// gives a pre-push hook: reading it would wait for the developer to type.
async fn read_push_input() -> anyhow::Result<Option<String>> {
    if std::io::stdin().is_terminal() {
        return Ok(None);
    }
    let mut input = String::new();
    tokio::io::stdin()
        .read_to_string(&mut input)
        .await
        .context("could not read Git's pre-push input")?;
    Ok(Some(input))
}

/// Names the branches a push may include that the hook manager did not pass.
/// They are not a gap: most pushes carry one branch, and treating every such
/// push as incomplete would block it under `onIncomplete=block`.
fn unseen_note(tool: Option<&str>, unseen: &[String], tag_only: bool) -> Option<String> {
    const LISTED: usize = 5;
    let tool = tool?;
    if tag_only {
        return Some(format!(
            "{tool} passed only a tag, which Proofline does not review. If this push also includes branches, Proofline did not review them: push them before the tag."
        ));
    }
    let mut names = unseen
        .iter()
        .take(LISTED)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    if unseen.len() > LISTED {
        names.push_str(" and ");
        names.push_str(&(unseen.len() - LISTED).to_string());
        names.push_str(" more");
    }
    (!unseen.is_empty()).then(|| {
        format!(
            "{tool} passes the hook only the first branch of a push. If this push also includes {names}, Proofline did not review {}.",
            if unseen.len() == 1 { "it" } else { "them" }
        )
    })
}

/// Prints each report and applies the exit policy of [`blocking_reasons`].
/// A skipped branch, an unreviewed subject and a review short of complete are
/// each a gap. No answer from a model sets the exit code.
fn conclude(
    hook: Hook,
    settings: &Settings,
    reports: &[(String, Report)],
    skipped: usize,
    note: Option<&str>,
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
    if let Some(note) = note {
        say(note);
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
        assert_eq!(
            conclude(Hook::PrePush, &block, &[], 1, None),
            Verdict::Blocked
        );
        let warn = settings(Mode::Warn, Severity::Serious, Mode::Warn);
        assert_eq!(conclude(Hook::PrePush, &warn, &[], 1, None), Verdict::Done);
    }

    fn main_ref(local_sha: &str, remote_sha: &str) -> PushedRef {
        PushedRef {
            remote_ref: "refs/heads/main".to_owned(),
            local_sha: local_sha.to_owned(),
            remote_sha: remote_sha.to_owned(),
        }
    }

    /// pre-commit's variables for a push of `main` from `a` to `b`.
    fn pre_commit_push() -> PreCommitPush {
        PreCommitPush {
            tool: "pre-commit",
            from_ref: Some("a".repeat(40)),
            to_ref: Some("b".repeat(40)),
            local_branch: Some("refs/heads/main".to_owned()),
            remote_branch: Some("refs/heads/main".to_owned()),
            ..PreCommitPush::default()
        }
    }

    fn hidden(input: PushInput) -> String {
        match input {
            PushInput::Hidden(reason) => reason,
            other => panic!("expected a hidden push, got {other:?}"),
        }
    }

    #[test]
    fn git_lines_win_over_a_hook_managers_variables() {
        let (a, b) = ("a".repeat(40), "b".repeat(40));
        let lines = format!("refs/heads/main {b} refs/heads/main {a}\n");
        assert_eq!(
            push_input(Some(&lines), Some(&pre_commit_push()), Caller::Other).unwrap(),
            PushInput::Refs(vec![main_ref(&b, &a)])
        );
    }

    #[test]
    fn pre_commit_variables_name_the_first_branch_only() {
        let (a, b) = ("a".repeat(40), "b".repeat(40));
        assert_eq!(
            push_input(Some(""), Some(&pre_commit_push()), Caller::Other).unwrap(),
            PushInput::FirstOnly(main_ref(&b, &a))
        );
        // A terminal on stdin does not stop the variables from being read.
        assert_eq!(
            push_input(None, Some(&pre_commit_push()), Caller::Other).unwrap(),
            PushInput::FirstOnly(main_ref(&b, &a))
        );
    }

    #[test]
    fn a_push_from_a_root_commit_is_read_as_a_new_branch() {
        let (b, zero) = ("b".repeat(40), "0".repeat(40));
        // prek names the commit pushed.
        let prek = PreCommitPush {
            tool: "prek",
            from_ref: None,
            ..pre_commit_push()
        };
        assert_eq!(
            push_input(Some(""), Some(&prek), Caller::Other).unwrap(),
            PushInput::FirstOnly(main_ref(&b, &zero))
        );
        // pre-commit names only the branches.
        let pre_commit = PreCommitPush {
            from_ref: None,
            to_ref: None,
            ..pre_commit_push()
        };
        assert_eq!(
            push_input(Some(""), Some(&pre_commit), Caller::Other).unwrap(),
            PushInput::FirstOnly(main_ref("refs/heads/main", &zero))
        );
    }

    #[test]
    fn a_tag_named_first_is_not_reviewed_like_gits_own_lines() {
        let tag = PreCommitPush {
            tool: "prek",
            remote_branch: Some("refs/tags/v1".to_owned()),
            ..pre_commit_push()
        };
        assert_eq!(
            push_input(Some(""), Some(&tag), Caller::Other).unwrap(),
            PushInput::TagOnly
        );
        let note = unseen_note(Some("prek"), &[], true).unwrap();
        assert!(note.starts_with("prek passed only a tag"), "{note}");
    }

    #[test]
    fn pre_commit_without_a_push_leaves_it_unreviewed() {
        // Run by hand, or at a stage other than pre-push.
        let manual = PreCommitPush {
            tool: "pre-commit",
            ..PreCommitPush::default()
        };
        let reason = hidden(push_input(Some(""), Some(&manual), Caller::Other).unwrap());
        assert!(reason.contains("stages: [pre-push]"), "{reason}");
    }

    #[test]
    fn git_with_nothing_to_push_is_never_a_gap() {
        let leaked = PreCommitPush {
            remote_branch: None,
            ..pre_commit_push()
        };
        assert_eq!(
            push_input(Some(""), Some(&leaked), Caller::Git).unwrap(),
            PushInput::Refs(Vec::new())
        );
    }

    #[test]
    fn a_terminal_on_stdin_is_never_read() {
        // lefthook without use_stdin leaves the developer's terminal as input.
        let reason = hidden(push_input(None, None, Caller::Bare).unwrap());
        assert!(reason.contains("use_stdin: true"), "{reason}");
    }

    #[test]
    fn empty_input_without_gits_arguments_is_a_gap() {
        // lefthook without use_stdin and without a terminal gives the hook an
        // empty pipe and no arguments.
        let reason = hidden(push_input(Some(""), None, Caller::Bare).unwrap());
        assert!(reason.contains("use_stdin: true"), "{reason}");
    }

    #[test]
    fn an_up_to_date_push_has_nothing_to_review() {
        // Git runs the hook with no lines when the remote already has everything.
        assert_eq!(
            push_input(Some(""), None, Caller::Other).unwrap(),
            PushInput::Refs(Vec::new())
        );
    }

    #[test]
    fn branches_a_hook_manager_did_not_pass_are_named() {
        assert_eq!(unseen_note(Some("pre-commit"), &[], false), None);
        assert_eq!(unseen_note(None, &["topic".to_owned()], false), None);
        let note =
            unseen_note(Some("prek"), &["topic".to_owned(), "fix".to_owned()], false).unwrap();
        assert!(
            note.starts_with("prek passes the hook only the first branch"),
            "{note}"
        );
        assert!(note.contains("also includes topic, fix,"), "{note}");
        let many: Vec<String> = (1..=7).map(|n| format!("b{n}")).collect();
        let note = unseen_note(Some("pre-commit"), &many, false).unwrap();
        assert!(note.contains("b1, b2, b3, b4, b5 and 2 more,"), "{note}");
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
}
