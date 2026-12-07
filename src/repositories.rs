//! The organization's linked repositories, read through the public API.

use std::io::Write as _;

use anyhow::Context as _;
use clap::Subcommand;
use secrecy::SecretString;
use serde::Deserialize;
use uuid::Uuid;

use crate::{Verdict, config, origin::Origin, text::one_line, tools};

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// List one page of the organization's repositories with an org:read grant.
    ///
    /// Each row names a linked repository this caller can read, its
    /// repository ID and whether reviews are enabled. A page that has more
    /// after it ends with the cursor to pass to --cursor. Select the
    /// organization with --org or the stored sign-in.
    List {
        /// Match this substring of the repository's full name, ignoring case.
        /// Keep it when continuing with a cursor.
        #[arg(long, value_name = "TEXT")]
        search: Option<String>,
        /// List only repositories whose reviews are enabled (true) or
        /// disabled (false). Keep it when continuing with a cursor.
        #[arg(long, value_name = "BOOL")]
        reviewed: Option<bool>,
        /// Repositories per page, from 1 to 100. The service defaults to 50.
        #[arg(long, value_parser = clap::value_parser!(u16).range(1..=100))]
        limit: Option<u16>,
        /// The cursor the preceding page ended with.
        #[arg(long)]
        cursor: Option<String>,
        /// Print the service's JSON page instead of the table.
        #[arg(long)]
        json: bool,
    },
}

/// One repository in the service's page. Unknown fields stay in `--json`.
#[derive(Debug, Deserialize)]
struct Row {
    repository_id: Uuid,
    full_name: String,
    enabled: bool,
}

#[derive(Debug, Deserialize)]
struct Page {
    items: Vec<Row>,
    next_cursor: Option<String>,
}

pub(crate) async fn run(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    command: Command,
) -> anyhow::Result<Verdict> {
    let Command::List {
        search,
        reviewed,
        limit,
        cursor,
        json,
    } = command;
    let limit = limit.map(|limit| limit.to_string());
    let mut query: Vec<(&str, &str)> = Vec::new();
    if let Some(search) = &search {
        query.push(("search", search));
    }
    if let Some(reviewed) = reviewed {
        query.push(("reviewed", if reviewed { "true" } else { "false" }));
    }
    if let Some(limit) = &limit {
        query.push(("limit", limit));
    }
    if let Some(cursor) = &cursor {
        query.push(("cursor", cursor));
    }
    let document = config::organization_document(
        origin,
        token,
        org,
        "repos list",
        "organization",
        &[],
        &query,
        None,
    )
    .await?;
    if json {
        return tools::json(&document);
    }
    let page: Page = serde_json::from_value(document)
        .context("the service's repository list is not the published document")?;
    let mut out = std::io::stdout().lock();
    for line in table(&page) {
        writeln!(out, "{line}")?;
    }
    Ok(Verdict::Done)
}

/// The page as aligned columns under a header, then the cursor of the next
/// page when there is one. A filtered page can be empty and still continue.
fn table(page: &Page) -> Vec<String> {
    let mut out = Vec::new();
    if page.items.is_empty() {
        out.push(if page.next_cursor.is_some() {
            "No repository on this page matches.".to_owned()
        } else {
            "No repositories are visible to this caller.".to_owned()
        });
    } else {
        let names: Vec<String> = page
            .items
            .iter()
            .map(|row| one_line(&row.full_name))
            .collect();
        let width = names
            .iter()
            .map(|name| name.chars().count())
            .chain(["REPOSITORY".len()])
            .max()
            .unwrap_or_default();
        out.push(format!("{:<width$}  {:<8}  ID", "REPOSITORY", "REVIEWS"));
        for (row, name) in page.items.iter().zip(&names) {
            let reviews = if row.enabled { "enabled" } else { "disabled" };
            out.push(format!(
                "{name:<width$}  {reviews:<8}  {}",
                row.repository_id
            ));
        }
    }
    if let Some(cursor) = &page.next_cursor {
        out.push(format!("More: --cursor {}", one_line(cursor)));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(name: &str, enabled: bool) -> Row {
        Row {
            repository_id: Uuid::nil(),
            full_name: name.to_owned(),
            enabled,
        }
    }

    #[test]
    fn columns_align_and_the_cursor_follows() {
        let page = Page {
            items: vec![
                row("acme/api", true),
                row("acme/web\u{1b}[2J-console", false),
            ],
            next_cursor: Some("next".to_owned()),
        };
        assert_eq!(
            table(&page),
            [
                "REPOSITORY            REVIEWS   ID",
                "acme/api              enabled   00000000-0000-0000-0000-000000000000",
                "acme/web\u{FFFD}[2J-console  disabled  00000000-0000-0000-0000-000000000000",
                "More: --cursor next",
            ]
        );
    }

    #[test]
    fn an_empty_page_says_whether_the_list_continues() {
        let last = Page {
            items: Vec::new(),
            next_cursor: None,
        };
        assert_eq!(
            table(&last),
            ["No repositories are visible to this caller."]
        );
        let filtered = Page {
            items: Vec::new(),
            next_cursor: Some("next".to_owned()),
        };
        assert_eq!(
            table(&filtered),
            ["No repository on this page matches.", "More: --cursor next"]
        );
    }
}
