//! Rebuilds a landed change as two local branches and prints the commands that open it as a pull request.

use std::io::Write as _;
use std::path::Path;

use anyhow::bail;
use clap::Args;

use crate::{SourceProvider, Verdict, git, say, text};

#[derive(Debug, Args)]
#[command(group = clap::ArgGroup::new("change").required(true).args(["commit", "range"]))]
pub(crate) struct ReplayArgs {
    /// Rebuild the change this landed commit makes against its first parent.
    #[arg(long, value_name = "REVISION")]
    commit: Option<String>,
    /// Rebuild the change from BASE to HEAD, BASE an ancestor of HEAD.
    #[arg(long, value_name = "BASE..HEAD")]
    range: Option<String>,
    /// Include secret-shaped content from this exact path. Repeat for more.
    #[arg(long, value_name = "PATH")]
    allow_path: Vec<String>,
    /// Git remote that names the repository.
    #[arg(long, default_value = "origin")]
    remote: String,
}

pub(crate) async fn run(args: &ReplayArgs, proofline: &str) -> anyhow::Result<Verdict> {
    let checkout = Path::new(".");
    let remote = &args.remote;
    if remote.starts_with('-') {
        bail!("{remote} is not a remote name; choose another --remote");
    }
    let fetch = git::fetch_url(remote).await?;
    // An SSH host can be an alias, but ssh.github.com is GitHub's.
    let github = |mut repository: git::RemoteRepository| {
        if repository.host.split(':').next() == Some("ssh.github.com") {
            repository.host = "github.com".to_owned();
        }
        format!("{}/{}", repository.host, repository.full_name)
    };
    let part = |p: &str| {
        p.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    };
    let web = |name: &String| {
        let parts: Vec<_> = name.split('/').collect();
        let named = matches!(parts[..], [_, owner, name] if part(owner) && part(name));
        named && (fetch.starts_with("https://") || name.starts_with("github.com/"))
    };
    let Some(fetches) = git::RemoteRepository::parse(&fetch).map(github).filter(web) else {
        bail!(
            "the remote {remote} names no GitHub repository by its web address; use an https remote URL or choose another --remote"
        );
    };
    let (host, _) = fetches.split_once('/').unwrap_or_default();
    let provider = SourceProvider::for_host(None, host).as_str();
    if provider != "github" {
        bail!("`proofline replay` opens a GitHub pull request; {host} is a {provider} host");
    }
    for key in ["receivepack", "vcs"] {
        let set = git::config(checkout, &format!("remote.{remote}.{key}")).await?;
        if set.is_some() {
            bail!(
                "remote.{remote}.{key} is set, so a push may not reach {fetches}; choose another --remote"
            );
        }
    }
    for push in git::push_repositories(remote).await? {
        let pushes = github(push);
        if !pushes.eq_ignore_ascii_case(&fetches) {
            bail!(
                "{remote} fetches from {fetches} but pushes to {pushes}; choose another --remote"
            );
        }
    }
    let change = match (&args.commit, &args.range) {
        (Some(revision), _) => git::pushed_commit(checkout, revision).await?,
        (None, range) => git::pushed_range(checkout, range.as_deref().unwrap_or_default()).await?,
    };
    if !git::is_landed(checkout, remote, &change).await? {
        return Err(crate::hint_only(
            format!("no remote-tracking branch of {remote} has this change in its history"),
            format!("if it has landed, run `git fetch {remote}` and try again"),
        ));
    }
    let (rebuilt, left_out) = git::rebuild(checkout, &change).await?;
    if !left_out.is_empty() {
        let files = text::one_line(&left_out.replace('\n', ", "));
        say(&format!("Left out of the rebuilt change: {files}."));
    }
    let (base_sha, head_sha) = (&rebuilt.base_commit_sha, &rebuilt.head_commit_sha);
    let changes = git::range_changes(checkout, base_sha, head_sha).await?;
    if changes.files() == 0 {
        bail!("the change has no files to review outside .github/workflows and CODEOWNERS");
    }
    crate::preflight::check(&changes, &args.allow_path)?;

    let head = format!("change-{head_sha:.12}");
    let base = format!("{head}-base");
    git::create_branch(checkout, &head, head_sha).await?;
    git::create_branch(checkout, &base, base_sha).await?;
    say(&format!(
        "Created the local branches {base} and {head}. Nothing was pushed: run these commands yourself, with the pull request's number for NUMBER."
    ));
    let title = title(&git::describe(checkout, &change.head_commit_sha, "%s%n%b").await?);
    let [title, remote, url] = [&title, remote, &format!("https://{fetches}")]
        .map(|value| format!("'{}'", value.replace('\'', r"'\''")));
    writeln!(
        std::io::stdout().lock(),
        "git push --no-follow-tags --recurse-submodules=no {remote} refs/heads/{base}:refs/heads/{base} refs/heads/{head}:refs/heads/{head}
gh pr create --repo {url} --draft --base {base} --head {head} --title {title} --body ''
{proofline}review --pr NUMBER --repo {url}
gh pr close NUMBER --repo {url}
git push --no-follow-tags {remote} --delete refs/heads/{base} refs/heads/{head}
git branch -D {base} {head}"
    )?;
    Ok(Verdict::Done)
}

/// The subject of `message` without `#N`, `GH-N` or links.
fn title(message: &str) -> String {
    // GitHub puts the pull request's title below its own merge subject.
    let mut words: Vec<&str> = message
        .lines()
        .find(|line| !line.is_empty() && !line.starts_with("Merge pull request #"))
        .unwrap_or_default()
        .split_whitespace()
        .collect();
    words.retain(|word| {
        let word = word.to_ascii_lowercase().replace('#', " gh-");
        let mut parts = word.split(|next: char| !next.is_alphanumeric() && next != '-');
        let number = |part: &str| matches!(part.as_bytes(), [b'g', b'h', b'-', b'0'..=b'9', ..]);
        !word.contains("://") && !parts.any(number)
    });
    words.pop_if(|word| word.starts_with('(') && !word.ends_with(')'));
    if words.is_empty() {
        words.push("Change");
    }
    text::one_line(&words.join(" "))
}
