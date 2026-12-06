//! The organization's provider connections, read through the public API.

use std::io::Write as _;

use anyhow::Context as _;
use clap::Subcommand;
use secrecy::SecretString;
use serde::Deserialize;
use uuid::Uuid;

use crate::{Verdict, config, origin::Origin, text::one_line, tools};

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// List the organization's connections with an org:read grant.
    ///
    /// Each row names the connection's group, provider, state and account. A
    /// provider that is available and has no account is listed without one.
    /// Select the organization with --org or the stored sign-in.
    List {
        /// Print the service's JSON document instead of the table.
        #[arg(long)]
        json: bool,
    },
}

/// One connection in the service's list. Unknown fields stay in `--json`.
#[derive(Debug, Deserialize)]
struct Row {
    group: String,
    provider: String,
    state: String,
    account_display_name: Option<String>,
    connection_id: Option<Uuid>,
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Connections {
    items: Vec<Row>,
}

pub(crate) async fn run(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    command: Command,
) -> anyhow::Result<Verdict> {
    let Command::List { json } = command;
    let document = config::organization_document(
        origin,
        token,
        org,
        "connections list",
        "organization",
        &[],
        &[],
        None,
    )
    .await?;
    if json {
        return tools::json(&document);
    }
    let connections: Connections = serde_json::from_value(document)
        .context("the service's connection list is not the published document")?;
    let mut out = std::io::stdout().lock();
    for line in table(&connections.items) {
        writeln!(out, "{line}")?;
    }
    Ok(Verdict::Done)
}

/// The connections as aligned columns under a header. A connection that needs
/// attention carries its reason on the next line.
fn table(rows: &[Row]) -> Vec<String> {
    if rows.is_empty() {
        return vec!["No connections are visible to this caller.".to_owned()];
    }
    let cells: Vec<[String; 5]> = rows
        .iter()
        .map(|row| {
            [
                one_line(&row.group),
                one_line(&row.provider),
                one_line(&row.state),
                row.account_display_name
                    .as_deref()
                    .map_or_else(|| "-".to_owned(), one_line),
                row.connection_id
                    .map_or_else(|| "-".to_owned(), |id| id.to_string()),
            ]
        })
        .collect();
    let header = ["GROUP", "PROVIDER", "STATE", "ACCOUNT", "ID"];
    let widths: [usize; 5] = std::array::from_fn(|column| {
        cells
            .iter()
            .map(|row| row[column].chars().count())
            .chain([header[column].len()])
            .max()
            .unwrap_or_default()
    });
    let line = |cells: [&str; 5]| {
        let padded: Vec<String> = cells
            .iter()
            .zip(widths)
            .map(|(cell, width)| format!("{cell:<width$}"))
            .collect();
        padded.join("  ").trim_end().to_owned()
    };
    let mut out = vec![line(header)];
    for (row, cells) in rows.iter().zip(&cells) {
        out.push(line(cells.each_ref().map(String::as_str)));
        if let Some(reason) = &row.reason {
            out.push(format!("  reason: {}", one_line(reason)));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(provider: &str, state: &str, account: Option<&str>, reason: Option<&str>) -> Row {
        Row {
            group: "clouds".to_owned(),
            provider: provider.to_owned(),
            state: state.to_owned(),
            account_display_name: account.map(str::to_owned),
            connection_id: None,
            reason: reason.map(str::to_owned),
        }
    }

    #[test]
    fn columns_align_and_a_reason_follows_its_row() {
        let rows = [
            row("AWS", "connected", Some("123456789012"), None),
            row(
                "GOOGLE_CLOUD",
                "needs_attention",
                Some("prod\u{1b}[2J"),
                Some("The role\ncan no longer be assumed."),
            ),
            row("AZURE", "not_connected", None, None),
        ];
        assert_eq!(
            table(&rows),
            [
                "GROUP   PROVIDER      STATE            ACCOUNT       ID",
                "clouds  AWS           connected        123456789012  -",
                "clouds  GOOGLE_CLOUD  needs_attention  prod\u{FFFD}[2J      -",
                "  reason: The role can no longer be assumed.",
                "clouds  AZURE         not_connected    -             -",
            ]
        );
    }

    #[test]
    fn an_empty_list_says_so() {
        assert_eq!(table(&[]), ["No connections are visible to this caller."]);
    }
}
