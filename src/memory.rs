//! The organization's versioned Git memory, read through the public API.
//!
//! Reads go to the `memory list` and `memory show` bindings with the caller's
//! own sign-in. Writing a policy and retiring one need a repository
//! administrator in the browser, so those commands print the console page
//! that does it.

use std::io::Write as _;

use anyhow::{Context as _, bail};
use clap::{Args, Subcommand};
use secrecy::SecretString;
use serde::Deserialize;
use uuid::Uuid;

use crate::{
    Verdict,
    api::ApiError,
    config,
    origin::Origin,
    style::{Sgr, Style},
    text::{one_line, terminal_safe},
    tools,
};

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// List one page of the memory entries you can read, by group.
    ///
    /// Needs an `org:read` grant and the Memory private beta. Each entry is a
    /// policy, decision, Kian runtime or observation file of a repository or
    /// environment you can read now. Pass the cursor a page ends with to
    /// --cursor to continue the same snapshot.
    List(ListArgs),
    /// Show one memory file, the commits that changed it and a selected change.
    ///
    /// Needs an `org:read` grant and the Memory private beta.
    Show {
        /// The file's memory path, such as `repos/<repository-id>/policy/retries.md`.
        path: String,
        /// Show the change this commit made to the file, from its history.
        #[arg(long, value_name = "SHA")]
        change: Option<String>,
        /// The history position or next history cursor a previous page printed.
        #[arg(long, value_name = "CURSOR")]
        history_cursor: Option<String>,
        /// Print the service's JSON document instead of the text view.
        #[arg(long)]
        json: bool,
    },
    /// List policy entries, and print the console page that adds a policy rule.
    ///
    /// Adding a rule needs a repository administrator in the browser.
    Policy(ListArgs),
    /// List decision entries recorded from pull request feedback.
    Decisions(ListArgs),
    /// List observation entries Proofline recorded from reviews and investigations.
    Observations(ListArgs),
    /// Print the console page that retires a policy file.
    ///
    /// Checks that the policy is yours to retire, then prints the console URL on
    /// stdout. Retirement needs a repository administrator in the browser.
    Retire {
        /// The policy's memory path, such as `repos/<repository-id>/policy/retries.md`.
        path: String,
    },
}

#[derive(Debug, Args)]
pub(crate) struct ListArgs {
    /// List only this repository's entries.
    #[arg(long = "repo", value_name = "REPOSITORY_ID")]
    repository: Option<Uuid>,
    /// The cursor the preceding page ended with.
    #[arg(long)]
    cursor: Option<String>,
    /// Print the service's JSON page instead of the table.
    #[arg(long)]
    json: bool,
}

/// The groups of the service's tree page, in display order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Group {
    Policy,
    Decisions,
    Runtime,
    Observations,
}

impl Group {
    const ALL: [Self; 4] = [
        Self::Policy,
        Self::Decisions,
        Self::Runtime,
        Self::Observations,
    ];

    const fn key(self) -> &'static str {
        match self {
            Self::Policy => "policy",
            Self::Decisions => "decisions",
            Self::Runtime => "kian_runtime",
            Self::Observations => "observations",
        }
    }

    const fn heading(self) -> &'static str {
        match self {
            Self::Policy => "Policy",
            Self::Decisions => "Decisions",
            Self::Runtime => "Kian runtime",
            Self::Observations => "Observations",
        }
    }
}

#[derive(Debug, Deserialize)]
struct Entry {
    path: String,
    scope_name: Option<String>,
    bytes: u64,
}

#[derive(Debug, Deserialize)]
struct Revision {
    sha: String,
    committed_at: String,
}

#[derive(Debug, Deserialize)]
struct Change {
    sha: String,
    before: Option<String>,
    after: Option<String>,
}

#[derive(Debug, Deserialize)]
struct File {
    content: Option<String>,
    #[serde(default)]
    retired: bool,
    #[serde(default)]
    can_retire: bool,
    #[serde(default)]
    history: Vec<Revision>,
    history_position: Option<String>,
    next_history_cursor: Option<String>,
    change: Option<Change>,
}

pub(crate) async fn run(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    command: Command,
    style: Style,
) -> anyhow::Result<Verdict> {
    match command {
        Command::List(args) => list(origin, token, org, args, None, style).await,
        Command::Policy(args) => list(origin, token, org, args, Some(Group::Policy), style).await,
        Command::Decisions(args) => {
            list(origin, token, org, args, Some(Group::Decisions), style).await
        }
        Command::Observations(args) => {
            list(origin, token, org, args, Some(Group::Observations), style).await
        }
        Command::Show {
            path,
            change,
            history_cursor,
            json,
        } => {
            let (_, document) = show(
                origin,
                token,
                org,
                &path,
                change.as_deref(),
                history_cursor.as_deref(),
            )
            .await?;
            if tools::prints_json(json, std::io::IsTerminal::is_terminal(&std::io::stdout())) {
                return tools::json(&document);
            }
            let file: File = serde_json::from_value(document)
                .context("the service's memory file is not the published document")?;
            print(&file_view(&path, &file, style))
        }
        Command::Retire { path } => {
            let page = origin.clone();
            let (organization, document) = show(origin, token, org, &path, None, None).await?;
            let file: File = serde_json::from_value(document)
                .context("the service's memory file is not the published document")?;
            let url = retire_url(&page, organization, &path, &file)?;
            writeln!(std::io::stdout().lock(), "{url}")?;
            writeln!(
                std::io::stderr().lock(),
                "Open this page to retire the policy. Reviews stop reading it once it is retired."
            )?;
            Ok(Verdict::Done)
        }
    }
}

async fn list(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    args: ListArgs,
    only: Option<Group>,
    style: Style,
) -> anyhow::Result<Verdict> {
    let page = origin.clone();
    let repository = args.repository.map(|id| id.to_string());
    let mut query: Vec<(&str, &str)> = Vec::new();
    if let Some(repository) = &repository {
        query.push(("repository_id", repository));
    }
    if let Some(cursor) = &args.cursor {
        query.push(("cursor", cursor));
    }
    let (organization, answer) = config::organization_request(
        origin,
        token,
        org,
        "memory list",
        "organization",
        &[],
        &query,
        None,
        None,
    )
    .await?;
    let document = answer.map_err(|error| refusal(error, "memory list", None))?;
    if tools::prints_json(
        args.json,
        std::io::IsTerminal::is_terminal(&std::io::stdout()),
    ) {
        return tools::json(&document);
    }
    print(&tree_view(&document, only, style)?)?;
    if only == Some(Group::Policy) {
        writeln!(
            std::io::stderr().lock(),
            "Add a policy rule in the console: {}",
            memory_page(&page, organization, None)
        )?;
    }
    Ok(Verdict::Done)
}

async fn show(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    path: &str,
    change: Option<&str>,
    history_cursor: Option<&str>,
) -> anyhow::Result<(Uuid, serde_json::Value)> {
    let mut query = vec![("path", path)];
    if let Some(change) = change {
        query.push(("change_sha", change));
    }
    if let Some(cursor) = history_cursor {
        query.push(("history_cursor", cursor));
    }
    let (organization, answer) = config::organization_request(
        origin,
        token,
        org,
        "memory show",
        "organization",
        &[],
        &query,
        None,
        None,
    )
    .await?;
    let document = answer.map_err(|error| refusal(error, "memory show", Some(path)))?;
    Ok((organization, document))
}

/// The service's refusal of a memory read, worded for the terminal. A missing
/// beta admission keeps the service's private beta guidance.
fn refusal(error: ApiError, command: &str, path: Option<&str>) -> anyhow::Error {
    if error.is_private_beta_required() {
        return error.into();
    }
    match (error.status(), path) {
        (Some(404), Some(path)) => anyhow::anyhow!(
            "no memory file or revision at `{}` that you can read",
            one_line(path)
        ),
        (Some(404), None) => anyhow::anyhow!(
            "this Proofline service does not serve `{command}`; update the service or read Memory in the console"
        ),
        (Some(403), _) => anyhow::Error::new(error).context(format!(
            "`{command}` was refused: your sign-in cannot read this memory scope"
        )),
        _ => config::refused(error, &format!("`{command}`")),
    }
}

/// The console's Memory page of the organization, at a policy file when one is named.
fn memory_page(origin: &Origin, organization: Uuid, policy: Option<&str>) -> url::Url {
    let organization = organization.to_string();
    let mut segments = vec!["orgs", "by-id", organization.as_str(), "memory"];
    if let Some(path) = policy {
        segments.push("policy");
        segments.extend(path.split('/').filter(|segment| !segment.is_empty()));
    }
    origin.join(segments)
}

/// The console page that retires `path`, when the file is a live policy the
/// caller may retire.
fn retire_url(
    origin: &Origin,
    organization: Uuid,
    path: &str,
    file: &File,
) -> anyhow::Result<url::Url> {
    if file.retired {
        bail!("`{}` is already retired", one_line(path));
    }
    if !file.can_retire {
        bail!(
            "you cannot retire `{}`: only a policy can be retired, by an administrator of its repository",
            one_line(path)
        );
    }
    Ok(memory_page(origin, organization, Some(path)))
}

fn print(lines: &[String]) -> anyhow::Result<Verdict> {
    let mut out = std::io::stdout().lock();
    for line in lines {
        writeln!(out, "{line}")?;
    }
    Ok(Verdict::Done)
}

/// The page's groups as aligned rows under their headings, then the cursor of
/// the next page. `only` keeps one group. An empty page says only that it is
/// empty: a later page of the same snapshot may still hold entries.
fn tree_view(
    document: &serde_json::Value,
    only: Option<Group>,
    style: Style,
) -> anyhow::Result<Vec<String>> {
    let groups = Group::ALL
        .into_iter()
        .filter(|group| only.is_none_or(|only| only == *group))
        .map(|group| {
            let entries: Vec<Entry> =
                serde_json::from_value(document["groups"][group.key()].clone())
                    .context("the service's memory list is not the published document")?;
            Ok((group, entries))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    let rows: Vec<(String, String, u64)> = groups
        .iter()
        .flat_map(|(_, entries)| entries)
        .map(|entry| {
            (
                one_line(&entry.path),
                entry
                    .scope_name
                    .as_deref()
                    .map(one_line)
                    .unwrap_or_default(),
                entry.bytes,
            )
        })
        .collect();
    let width = rows
        .iter()
        .map(|(path, _, _)| path.chars().count())
        .max()
        .unwrap_or_default();
    let scope_width = rows
        .iter()
        .map(|(_, scope, _)| scope.chars().count())
        .max()
        .unwrap_or_default();
    let mut out = Vec::new();
    let mut rows = rows.into_iter();
    for (group, entries) in &groups {
        if entries.is_empty() {
            continue;
        }
        out.push(style.paint(Sgr::Bold, group.heading()).to_string());
        for (path, scope, bytes) in rows.by_ref().take(entries.len()) {
            out.push(
                format!("  {path:<width$}  {scope:<scope_width$}  {bytes} B")
                    .trim_end()
                    .to_owned(),
            );
        }
    }
    if out.is_empty() {
        let what = only.map_or("memory entries", |group| match group {
            Group::Policy => "policy entries",
            Group::Decisions => "decision entries",
            Group::Runtime => "Kian runtime entries",
            Group::Observations => "observation entries",
        });
        out.push(format!("No {what} on this page."));
    }
    if let Some(cursor) = document["next_cursor"].as_str() {
        out.push(format!(
            "{} {} {}",
            style.paint(Sgr::Dim, "More:"),
            style.paint(Sgr::Bold, "--cursor"),
            one_line(cursor)
        ));
    }
    Ok(out)
}

/// The file's text, then its history and the selected change.
fn file_view(path: &str, file: &File, style: Style) -> Vec<String> {
    let mut out = vec![style.paint(Sgr::Bold, &one_line(path)).to_string()];
    if file.retired {
        out.push(
            style
                .paint(Sgr::Yellow, "Retired policy: reviews do not read it.")
                .to_string(),
        );
    }
    out.push(String::new());
    match &file.content {
        Some(content) => out.extend(terminal_safe(content).lines().map(str::to_owned)),
        None => out.push(
            style
                .paint(Sgr::Dim, "(deleted at this snapshot)")
                .to_string(),
        ),
    }
    if let Some(change) = &file.change {
        out.push(String::new());
        out.push(
            style
                .paint(Sgr::Bold, &format!("Change {}", one_line(&change.sha)))
                .to_string(),
        );
        for (mark, side) in [("-", &change.before), ("+", &change.after)] {
            if let Some(side) = side {
                out.extend(
                    terminal_safe(side)
                        .lines()
                        .map(|line| format!("{mark} {line}").trim_end().to_owned()),
                );
            }
        }
    }
    if !file.history.is_empty() {
        out.push(String::new());
        out.push(style.paint(Sgr::Bold, "History").to_string());
        for revision in &file.history {
            out.push(format!(
                "  {}  {}",
                one_line(&revision.sha),
                one_line(&revision.committed_at)
            ));
        }
        if let Some(position) = &file.history_position {
            out.push(format!(
                "{} --change SHA {} {}",
                style.paint(Sgr::Dim, "Diff:"),
                style.paint(Sgr::Bold, "--history-cursor"),
                one_line(position)
            ));
        }
    }
    if let Some(cursor) = &file.next_history_cursor {
        out.push(format!(
            "{} {} {}",
            style.paint(Sgr::Dim, "Older:"),
            style.paint(Sgr::Bold, "--history-cursor"),
            one_line(cursor)
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;
    use serde_json::json;

    use super::*;

    const ORG: Uuid = Uuid::from_u128(0x0190_f3a0_0000_7000_8000_0000_0000_0001);

    fn tree() -> serde_json::Value {
        json!({
            "head_sha": "abc",
            "can_add_policy": true,
            "groups": {
                "policy": [{"path": "org/policy/refunds.md", "name": "refunds.md", "scope_name": "Organization", "bytes": 412}],
                "decisions": [{"path": "repos/r/decisions/pr-7-s.md", "name": "pr-7-s.md", "scope_name": "acme/api", "bytes": 90}],
                "kian_runtime": [],
                "observations": [{"path": "repos/r/observations/x\u{1b}[2J.md", "name": "x", "scope_name": null, "bytes": 5}]
            },
            "next_cursor": "next"
        })
    }

    #[test]
    fn the_list_groups_aligned_rows_and_neutralizes_terminal_controls() {
        assert_eq!(
            tree_view(&tree(), None, Style::default()).unwrap(),
            [
                "Policy",
                "  org/policy/refunds.md          Organization  412 B",
                "Decisions",
                "  repos/r/decisions/pr-7-s.md    acme/api      90 B",
                "Observations",
                "  repos/r/observations/x\u{FFFD}[2J.md                5 B",
                "More: --cursor next",
            ]
        );
    }

    #[test]
    fn a_group_command_keeps_its_group_and_says_when_the_page_has_none() {
        assert_eq!(
            tree_view(&tree(), Some(Group::Decisions), Style::default()).unwrap(),
            [
                "Decisions",
                "  repos/r/decisions/pr-7-s.md  acme/api  90 B",
                "More: --cursor next",
            ]
        );
        let empty = json!({"groups": {"policy": [], "decisions": [], "kian_runtime": [], "observations": []}, "next_cursor": null});
        assert_eq!(
            tree_view(&empty, Some(Group::Observations), Style::default()).unwrap(),
            ["No observation entries on this page."]
        );
        assert!(tree_view(&json!({"groups": {}}), None, Style::default()).is_err());
    }

    #[test]
    fn the_file_view_shows_content_change_and_history_cursors() {
        let file: File = serde_json::from_value(json!({
            "head_sha": "h",
            "content": "Retry twice.\n\u{1b}]8;;x\u{7}",
            "retired": true,
            "can_retire": false,
            "history": [{"sha": "c1", "committed_at": "2026-12-01T00:00:00Z"}],
            "history_truncated": false,
            "history_position": "pos",
            "next_history_cursor": "older",
            "change": {"sha": "c1", "before": "Retry once.", "after": "Retry twice."}
        }))
        .unwrap();
        let view = file_view("org/policy/retries.md", &file, Style::default());
        assert_eq!(
            view,
            [
                "org/policy/retries.md",
                "Retired policy: reviews do not read it.",
                "",
                "Retry twice.",
                "\u{FFFD}]8;;x\u{FFFD}",
                "",
                "Change c1",
                "- Retry once.",
                "+ Retry twice.",
                "",
                "History",
                "  c1  2026-12-01T00:00:00Z",
                "Diff: --change SHA --history-cursor pos",
                "Older: --history-cursor older",
            ]
        );
    }

    #[test]
    fn retire_hands_off_only_a_live_policy_the_caller_may_retire() {
        let origin = Origin::parse("https://console.enterprise.example:8443").unwrap();
        let file = |retired, can_retire| File {
            content: Some(String::new()),
            retired,
            can_retire,
            history: Vec::new(),
            history_position: None,
            next_history_cursor: None,
            change: None,
        };
        let path = "repos/0190f3a0-0000-7000-8000-0000000000aa/policy/retries.md";
        assert_eq!(
            retire_url(&origin, ORG, path, &file(false, true))
                .unwrap()
                .as_str(),
            format!(
                "https://console.enterprise.example:8443/orgs/by-id/{ORG}/memory/policy/{path}"
            )
        );
        assert!(
            retire_url(&origin, ORG, path, &file(true, false))
                .unwrap_err()
                .to_string()
                .contains("already retired")
        );
        assert!(
            retire_url(&origin, ORG, path, &file(false, false))
                .unwrap_err()
                .to_string()
                .contains("administrator of its repository")
        );
        assert_eq!(
            memory_page(&origin, ORG, None).as_str(),
            format!("https://console.enterprise.example:8443/orgs/by-id/{ORG}/memory")
        );
    }

    #[test]
    fn every_memory_command_parses() {
        for args in [
            &["memory", "list", "--json"][..],
            &[
                "memory",
                "list",
                "--repo",
                "0190f3a0-0000-7000-8000-0000000000aa",
                "--cursor",
                "c",
            ],
            &[
                "memory",
                "show",
                "org/policy/a.md",
                "--change",
                "abc",
                "--history-cursor",
                "p",
            ],
            &["memory", "policy"],
            &["memory", "decisions", "--json"],
            &["memory", "observations"],
            &["memory", "retire", "org/policy/a.md"],
        ] {
            let mut argv = vec!["proofline"];
            argv.extend_from_slice(args);
            crate::Cli::try_parse_from(&argv).unwrap_or_else(|error| panic!("{args:?}: {error}"));
        }
        assert!(
            crate::Cli::try_parse_from(["proofline", "memory", "list", "--repo", "acme/api"])
                .is_err()
        );
        assert!(crate::Cli::try_parse_from(["proofline", "memory", "show"]).is_err());
    }
}
