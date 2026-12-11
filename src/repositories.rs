//! The organization's linked repositories, read through the public API.

use std::io::Write as _;

use anyhow::Context as _;
use clap::Subcommand;
use secrecy::SecretString;
use serde::Deserialize;
use uuid::Uuid;

use crate::{
    Verdict, config,
    origin::Origin,
    style::{Sgr, Style},
    text::one_line,
    tools,
};

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// List one page of the organization's repositories.
    ///
    /// Needs an `org:read` grant. Each row names a linked repository this caller can read, its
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
    style: Style,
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
    for line in table(&page, style) {
        writeln!(out, "{line}")?;
    }
    Ok(Verdict::Done)
}

/// The page as aligned columns under a header, then the cursor of the next
/// page when there is one. An empty page reports only what it returned: a
/// search or review-state filter can empty any page, including the last, for a
/// caller who sees repositories.
fn table(page: &Page, style: Style) -> Vec<String> {
    let mut out = Vec::new();
    if page.items.is_empty() {
        out.push("No repositories on this page.".to_owned());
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
        let header = format!("{:<width$}  {:<8}  ID", "REPOSITORY", "REVIEWS");
        out.push(style.paint(Sgr::Bold, &header).to_string());
        for (row, name) in page.items.iter().zip(&names) {
            let reviews = if row.enabled {
                style.paint(Sgr::Green, "enabled")
            } else {
                style.paint(Sgr::Yellow, "disabled")
            };
            out.push(format!(
                "{name:<width$}  {reviews:<8}  {}",
                row.repository_id
            ));
        }
    }
    if let Some(cursor) = &page.next_cursor {
        out.push(format!(
            "{} {} {}",
            style.paint(Sgr::Dim, "More:"),
            style.paint(Sgr::Bold, "--cursor"),
            one_line(cursor)
        ));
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
            table(&page, Style::default()),
            [
                "REPOSITORY            REVIEWS   ID",
                "acme/api              enabled   00000000-0000-0000-0000-000000000000",
                "acme/web\u{FFFD}[2J-console  disabled  00000000-0000-0000-0000-000000000000",
                "More: --cursor next",
            ]
        );
        let styled = table(&page, crate::style::Color::Always.stdout());
        assert_eq!(
            styled[0],
            "\x1b[1mREPOSITORY            REVIEWS   ID\x1b[0m"
        );
        assert!(styled[1].contains("\x1b[32menabled \x1b[0m  "));
        assert!(styled[2].contains("acme/web\u{fffd}[2J-console  \x1b[33mdisabled\x1b[0m  "));
    }

    #[test]
    fn an_empty_page_claims_no_access_and_says_whether_the_list_continues() {
        // A final page emptied by --search or --reviewed, or an unfiltered
        // first page: neither tells the caller what the organization holds.
        let last = Page {
            items: Vec::new(),
            next_cursor: None,
        };
        assert_eq!(
            table(&last, Style::default()),
            ["No repositories on this page."]
        );
        let continuing = Page {
            items: Vec::new(),
            next_cursor: Some("next".to_owned()),
        };
        assert_eq!(
            table(&continuing, Style::default()),
            ["No repositories on this page.", "More: --cursor next"]
        );
    }
}
