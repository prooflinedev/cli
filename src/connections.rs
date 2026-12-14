//! Read provider connections and propose verification or removal through the public API.

use std::io::{IsTerminal as _, Write as _};

use anyhow::{Context as _, bail};
use clap::{Args, Subcommand, ValueEnum};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    Verdict,
    api::{ApiError, ConfigurationProblem},
    config,
    origin::Origin,
    style::{Sgr, Style},
    text::one_line,
    tools,
};

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// List the organization's connections.
    ///
    /// Needs an `org:read` grant. Each row names the connection's group, provider, state and account. A
    /// provider that is available and has no account is listed without one.
    /// Select the organization with --org or the stored sign-in.
    List {
        /// Print the service's JSON document instead of the table.
        #[arg(long)]
        json: bool,
        /// List only this group's connections. `--json` keeps the document's
        /// shape with only that group's items.
        #[arg(long, value_enum)]
        kind: Option<Kind>,
    },
}

/// A group of connections, as the service's list names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum Kind {
    Code,
    /// Slack and other message workspaces.
    Messages,
    /// AWS, Google Cloud and Azure.
    Clouds,
    Errors,
    Tickets,
}

impl Kind {
    pub(crate) const fn wire(self) -> &'static str {
        match self {
            Self::Code => "code",
            Self::Messages => "messages",
            Self::Clouds => "clouds",
            Self::Errors => "errors",
            Self::Tickets => "tickets",
        }
    }
}

/// Keep only `kind`'s items in a connection list document; every other
/// field stays as the service sent it.
fn retain_kind(document: &mut Value, kind: Kind) {
    if let Some(items) = document.get_mut("items").and_then(Value::as_array_mut) {
        items.retain(|item| item["group"] == kind.wire());
    }
}

/// Whether Slack is connected, from a connection list document. A workspace
/// the service lists in any other state, or none, is not connected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Slack {
    Connected,
    NeedsAttention,
    NotConnected,
}

impl Slack {
    pub(crate) fn read(document: &Value) -> Self {
        let states: Vec<&str> = document["items"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|item| item["group"] == Kind::Messages.wire() && item["provider"] == "SLACK")
            .filter_map(|item| item["state"].as_str())
            .collect();
        if states.contains(&"connected") {
            Self::Connected
        } else if states.contains(&"needs_attention") {
            Self::NeedsAttention
        } else {
            Self::NotConnected
        }
    }
}

/// The organization's connection list document, as `connections list` reads it.
pub(crate) async fn list_document(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
) -> anyhow::Result<Value> {
    config::organization_document(
        origin,
        token,
        org,
        "connections list",
        "organization",
        &[],
        &[],
        None,
    )
    .await
}

#[derive(Debug, Args)]
pub(crate) struct DisconnectArgs {
    /// Connection ID from the organization, or the shared Slack installation ID.
    connection_id: Uuid,
    /// Provider of the recorded connection.
    #[arg(long, value_enum)]
    provider: DisconnectProvider,
    /// Resource name shown in the AWS removal preview. Required for AWS.
    #[arg(long)]
    confirmation: Option<String>,
    /// Acknowledge that you remove the AWS role. Required for AWS.
    #[arg(long)]
    provider_cleanup_acknowledged: bool,
    /// Reuse a previous request's UUID with the same connection and inputs.
    /// A changed connection, provider or input takes a fresh key.
    #[arg(long)]
    idempotency_key: Option<Uuid>,
    /// Print the service's JSON receipt instead of the one-line summary.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum DisconnectProvider {
    Aws,
    Gcp,
    Azure,
    Slack,
    Sentry,
}

impl DisconnectProvider {
    const fn name(self) -> &'static str {
        match self {
            Self::Aws => "AWS",
            Self::Gcp => "Google Cloud",
            Self::Azure => "Azure",
            Self::Slack => "Slack",
            Self::Sentry => "Sentry",
        }
    }
}

/// The terminal view of a disconnect receipt. Both values are typed, so no
/// service text reaches the terminal.
fn disconnected_line(provider: DisconnectProvider, connection_id: Uuid, style: Style) -> String {
    format!(
        "{} {} connection {connection_id}",
        style.paint(Sgr::Green, "Disconnected"),
        provider.name()
    )
}

#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "SCREAMING_SNAKE_CASE")]
enum DisconnectReceipt {
    Disconnected {
        connection_id: Uuid,
        provider: DisconnectProvider,
    },
}

impl DisconnectArgs {
    fn body(&self) -> anyhow::Result<Value> {
        let provider = self.provider;
        if provider == DisconnectProvider::Aws {
            let confirmation = self
                .confirmation
                .as_deref()
                .filter(|confirmation| !confirmation.trim().is_empty())
                .context("AWS disconnect requires --confirmation with the resource name from the removal preview")?;
            if !self.provider_cleanup_acknowledged {
                bail!("AWS disconnect requires --provider-cleanup-acknowledged");
            }
            return Ok(json!({
                "provider": provider,
                "confirmation": confirmation,
                "provider_cleanup_acknowledged": true,
            }));
        }
        if self.confirmation.is_some() || self.provider_cleanup_acknowledged {
            bail!("--confirmation and --provider-cleanup-acknowledged apply only to AWS");
        }
        Ok(json!({ "provider": provider }))
    }
}

pub(crate) async fn disconnect(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    args: DisconnectArgs,
    style: Style,
) -> anyhow::Result<Verdict> {
    let body = args.body()?;
    let key = args.idempotency_key.unwrap_or_else(Uuid::now_v7);
    match config::disconnect_request(origin, token, org, args.connection_id, key, body).await? {
        Ok(document) => {
            let DisconnectReceipt::Disconnected {
                connection_id,
                provider,
            } = serde_json::from_value(document.clone())
                .context("the service did not return a disconnect receipt")
                .map_err(|error| unanswered(error, "disconnect", key))?;
            if connection_id != args.connection_id || provider != args.provider {
                bail!("the disconnect receipt names a different connection or provider");
            }
            if tools::prints_json(args.json, std::io::stdout().is_terminal()) {
                return tools::json(&document);
            }
            writeln!(
                std::io::stdout().lock(),
                "{}",
                disconnected_line(provider, connection_id, style)
            )?;
            Ok(Verdict::Done)
        }
        Err(error) => {
            let Some(ConfigurationProblem::ApprovalRequired {
                approval_url,
                approval_categories,
                ..
            }) = error.configuration()
            else {
                if ambiguous(&error) {
                    return Err(unanswered(error, "disconnect", key));
                }
                return Err(config::refused(error, "disconnect"));
            };
            let mut out = std::io::stdout().lock();
            writeln!(
                out,
                "Approval required ({})",
                approval_categories.join(", ")
            )?;
            writeln!(out, "Review the proposal at {approval_url}")?;
            writeln!(out, "Idempotency key {key}")?;
            Ok(Verdict::NotComplete)
        }
    }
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
    style: Style,
) -> anyhow::Result<Verdict> {
    let Command::List { json, kind } = command;
    let mut document = list_document(origin, token, org).await?;
    if let Some(kind) = kind {
        retain_kind(&mut document, kind);
    }
    if json {
        return tools::json(&document);
    }
    let connections: Connections = serde_json::from_value(document)
        .context("the service's connection list is not the published document")?;
    let mut out = std::io::stdout().lock();
    for line in table(&connections.items, style) {
        writeln!(out, "{line}")?;
    }
    Ok(Verdict::Done)
}

/// The connections as aligned columns under a header. A connection that needs
/// attention carries its reason on the next line.
fn table(rows: &[Row], style: Style) -> Vec<String> {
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
    let widths: [usize; 4] = std::array::from_fn(|column| {
        cells
            .iter()
            .map(|row| row[column].chars().count())
            .chain([header[column].len()])
            .max()
            .unwrap_or_default()
    });
    let line = |cells: [&str; 5], styles: [Option<Sgr>; 5]| {
        let padded: Vec<String> = cells
            .iter()
            .zip(widths.into_iter().chain([0]))
            .zip(styles)
            .map(|((cell, width), sgr)| format!("{:<width$}", style.paint_if(sgr, cell)))
            .collect();
        padded.join("  ")
    };
    let mut out = vec![style.paint(Sgr::Bold, &line(header, [None; 5])).to_string()];
    for (row, cells) in rows.iter().zip(&cells) {
        let state = match row.state.as_str() {
            "connected" => Some(Sgr::Green),
            "needs_attention" => Some(Sgr::Yellow),
            "not_connected" => Some(Sgr::Dim),
            _ => None,
        };
        out.push(line(
            cells.each_ref().map(String::as_str),
            [
                None,
                None,
                state,
                row.account_display_name.is_none().then_some(Sgr::Dim),
                row.connection_id.is_none().then_some(Sgr::Dim),
            ],
        ));
        if let Some(reason) = &row.reason {
            out.push(format!(
                "  {} {}",
                style.paint(Sgr::Dim, "reason:"),
                one_line(reason)
            ));
        }
    }
    out
}

#[derive(Debug, Subcommand)]
pub(crate) enum ConnectCommand {
    /// Propose verifying a recorded AWS, GCP or Azure connection.
    ///
    /// Needs an `org:configure` grant. Sends one request naming the provider and the connection ID that
    /// `proofline connections list` shows. Proofline answers with an approval
    /// link for an administrator, or with the verification result once one
    /// exists. The command lists nothing and contacts no provider.
    /// Availability follows Proofline's rollout of connection verification.
    ///
    /// Exit status:
    ///   0  Proofline returned a verification result
    ///   2  the verification waits for an administrator's approval
    ///   1  the request was refused or failed
    #[command(verbatim_doc_comment)]
    Verify {
        /// The recorded connection's ID.
        connection_id: Uuid,
        /// The connection's cloud provider.
        #[arg(long, value_enum)]
        provider: Provider,
        /// Reuse a previous request's UUID with the same connection and provider.
        /// A changed connection or provider takes a fresh key.
        #[arg(long)]
        idempotency_key: Option<Uuid>,
        /// Print the service's JSON document instead of the summary.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum Provider {
    Aws,
    Gcp,
    Azure,
}

impl Provider {
    const fn wire(self) -> &'static str {
        match self {
            Self::Aws => "AWS",
            Self::Gcp => "GCP",
            Self::Azure => "AZURE",
        }
    }
}

/// The verification result the service returns, by provider. An AWS
/// verification is watched and reports its verdict later.
#[derive(Debug, Deserialize)]
#[serde(tag = "provider")]
enum Verification {
    #[serde(rename = "AWS")]
    Aws {
        connection_id: Uuid,
        verification_generation: i64,
        verification_watch: String,
    },
    #[serde(rename = "GCP")]
    Gcp { report: Report },
    #[serde(rename = "AZURE")]
    Azure { report: Report },
}

#[derive(Debug, Deserialize)]
struct Report {
    connection_id: Uuid,
    state: String,
    detail: Option<String>,
}

/// Send one `connect verify` request with the caller's or a new
/// `Idempotency-Key`, and print the approval link or the result the service
/// returns.
pub(crate) async fn verify(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    command: ConnectCommand,
) -> anyhow::Result<Verdict> {
    let ConnectCommand::Verify {
        connection_id,
        provider,
        idempotency_key,
        json,
    } = command;
    let key = idempotency_key.unwrap_or_else(Uuid::now_v7);
    let (_, answer) = config::organization_request(
        origin,
        token,
        org,
        "connect verify",
        "organization",
        &[],
        &[],
        Some(json!({"provider": provider.wire(), "connection_id": connection_id})),
        Some(key),
    )
    .await?;
    let lines = match answer {
        Ok(document) if json => return tools::json(&document),
        Ok(document) => {
            result(document).map_err(|error| unanswered(error, "connect verify", key))?
        }
        Err(error) => {
            let Some(ConfigurationProblem::ApprovalRequired {
                approval_id,
                approval_url,
                approval_categories,
            }) = error.configuration().cloned()
            else {
                if ambiguous(&error) {
                    return Err(unanswered(error, "connect verify", key));
                }
                return Err(refusal(error));
            };
            if json {
                tools::json(&approval_document(
                    &approval_id,
                    &approval_url,
                    &approval_categories,
                    key,
                ))?;
            } else {
                let mut out = std::io::stdout().lock();
                for line in approval(
                    provider,
                    connection_id,
                    &approval_url,
                    &approval_categories,
                    key,
                ) {
                    writeln!(out, "{line}")?;
                }
            }
            return Ok(Verdict::NotComplete);
        }
    };
    let mut out = std::io::stdout().lock();
    for line in lines {
        writeln!(out, "{line}")?;
    }
    Ok(Verdict::Done)
}

/// Whether the service may have admitted the proposal although the command
/// read no answer: the connection failed or timed out, the service failed
/// with a 5xx status, or its answer could not be read.
const fn ambiguous(error: &ApiError) -> bool {
    match error {
        ApiError::Transport { .. } | ApiError::Protocol { .. } => true,
        ApiError::Problem { status, .. } => *status >= 500,
        ApiError::Renewal { .. } => false,
    }
}

/// The error for a proposal whose outcome the command could not read, naming
/// the key that retries the same proposal instead of a second one.
fn unanswered(error: impl Into<anyhow::Error>, command: &str, key: Uuid) -> anyhow::Error {
    crate::hinted(
        error,
        format!("Proofline may have received `{command}` without its answer reaching this command"),
        format!(
            "rerun the same command with --idempotency-key {key} to read that request's outcome; a changed request takes a fresh key"
        ),
    )
}

fn refusal(error: ApiError) -> anyhow::Error {
    config::organization_refusal(
        error,
        "`connect verify` on the organization",
        "organization",
        "org:configure",
        config::PLAN_LOGIN,
    )
}

/// What an administrator approves before Proofline verifies the connection.
fn approval(
    provider: Provider,
    connection_id: Uuid,
    url: &str,
    categories: &[String],
    idempotency_key: Uuid,
) -> Vec<String> {
    let mut lines = vec![
        format!(
            "Verifying the {} connection {connection_id} waits for an administrator's approval.",
            provider.wire()
        ),
        format!("Approve: {url}"),
        format!("Idempotency key {idempotency_key}"),
    ];
    if !categories.is_empty() {
        let categories: Vec<String> = categories.iter().map(|text| one_line(text)).collect();
        lines.push(format!("Categories: {}", categories.join(", ")));
    }
    lines
}

fn approval_document(
    approval_id: &str,
    approval_url: &str,
    approval_categories: &[String],
    idempotency_key: Uuid,
) -> Value {
    json!({
        "type": "urn:proofline:api:v2:approval_required",
        "approval_id": approval_id,
        "approval_url": approval_url,
        "approval_categories": approval_categories,
        "idempotency_key": idempotency_key,
    })
}

/// The verification result as the service reported it.
fn result(document: Value) -> anyhow::Result<Vec<String>> {
    let verification: Verification = serde_json::from_value(document)
        .context("the service's verification result is not the published document")?;
    let (provider, report) = match verification {
        Verification::Aws {
            connection_id,
            verification_generation,
            verification_watch,
        } => {
            return Ok(vec![format!(
                "Proofline is verifying the AWS connection {connection_id} (verification {verification_generation}, {} watch). The verdict arrives later: `proofline connections list` shows it.",
                one_line(&verification_watch).to_ascii_lowercase()
            )]);
        }
        Verification::Gcp { report } => ("GCP", report),
        Verification::Azure { report } => ("AZURE", report),
    };
    let mut lines = vec![format!(
        "Verification of the {provider} connection {}: {}",
        report.connection_id,
        one_line(&report.state)
    )];
    if let Some(detail) = &report.detail {
        lines.push(format!("  detail: {}", one_line(detail)));
    }
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listed() -> Value {
        json!({"items": [
            {"group": "code", "provider": "GITHUB", "state": "connected"},
            {"group": "messages", "provider": "SLACK", "state": "not_connected"},
            {"group": "clouds", "provider": "AWS", "state": "connected", "connection_id": Uuid::nil()},
        ], "next_cursor": null})
    }

    #[test]
    fn a_kind_keeps_only_its_group_and_the_document_shape() {
        let mut document = listed();
        retain_kind(&mut document, Kind::Clouds);
        assert_eq!(
            document,
            json!({"items": [
                {"group": "clouds", "provider": "AWS", "state": "connected", "connection_id": Uuid::nil()},
            ], "next_cursor": null})
        );
        let mut document = listed();
        retain_kind(&mut document, Kind::Tickets);
        assert_eq!(document["items"], json!([]));
        assert!(document.get("next_cursor").is_some());
    }

    #[test]
    fn slack_is_connected_only_when_the_list_says_so() {
        assert_eq!(Slack::read(&listed()), Slack::NotConnected);
        let mut document = listed();
        document["items"][1]["state"] = json!("connected");
        assert_eq!(Slack::read(&document), Slack::Connected);
        document["items"][1]["state"] = json!("needs_attention");
        assert_eq!(Slack::read(&document), Slack::NeedsAttention);
        // A Slack row outside the messages group, or none, is not Slack.
        document["items"][1]["group"] = json!("code");
        assert_eq!(Slack::read(&document), Slack::NotConnected);
        assert_eq!(Slack::read(&json!({"items": []})), Slack::NotConnected);
    }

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
            table(&rows, Style::default()),
            [
                "GROUP   PROVIDER      STATE            ACCOUNT       ID",
                "clouds  AWS           connected        123456789012  -",
                "clouds  GOOGLE_CLOUD  needs_attention  prod\u{FFFD}[2J      -",
                "  reason: The role can no longer be assumed.",
                "clouds  AZURE         not_connected    -             -",
            ]
        );
        let styled = table(&rows, crate::style::Color::Always.stdout());
        assert!(styled[0].starts_with("\x1b[1mGROUP"));
        assert!(styled[1].contains("\x1b[32mconnected      \x1b[0m  "));
        assert!(styled[2].contains("\x1b[33mneeds_attention\x1b[0m  prod\u{fffd}[2J"));
        assert!(styled[4].ends_with("\x1b[2m-\x1b[0m"));
    }

    #[test]
    fn a_disconnect_receipt_is_one_line_naming_provider_and_connection() {
        let id = Uuid::parse_str("0190f3a4-5b6c-7d8e-9f00-112233445566").unwrap();
        assert_eq!(
            disconnected_line(DisconnectProvider::Gcp, id, Style::default()),
            "Disconnected Google Cloud connection 0190f3a4-5b6c-7d8e-9f00-112233445566"
        );
        assert_eq!(
            disconnected_line(
                DisconnectProvider::Slack,
                id,
                crate::style::Color::Always.stdout()
            ),
            "\x1b[32mDisconnected\x1b[0m Slack connection 0190f3a4-5b6c-7d8e-9f00-112233445566"
        );
    }

    #[test]
    fn a_verification_approval_prints_the_key_needed_to_read_its_result() {
        let key = Uuid::parse_str("0190f3a4-5b6c-7d8e-9f00-112233445566").unwrap();
        assert_eq!(
            approval(
                Provider::Gcp,
                Uuid::nil(),
                "https://proofline.sh/approvals/example",
                &["cloud_trust".to_owned()],
                key,
            ),
            [
                "Verifying the GCP connection 00000000-0000-0000-0000-000000000000 waits for an administrator's approval.",
                "Approve: https://proofline.sh/approvals/example",
                "Idempotency key 0190f3a4-5b6c-7d8e-9f00-112233445566",
                "Categories: cloud_trust",
            ]
        );
    }

    #[test]
    fn a_verification_approval_json_includes_the_key_needed_to_read_its_result() {
        let key = Uuid::parse_str("0190f3a4-5b6c-7d8e-9f00-112233445566").unwrap();
        assert_eq!(
            approval_document(
                "0190f3a0-0000-7000-8000-0000000000a1",
                "https://proofline.sh/approvals/example",
                &["cloud_trust".to_owned()],
                key,
            ),
            json!({
                "type": "urn:proofline:api:v2:approval_required",
                "approval_id": "0190f3a0-0000-7000-8000-0000000000a1",
                "approval_url": "https://proofline.sh/approvals/example",
                "approval_categories": ["cloud_trust"],
                "idempotency_key": "0190f3a4-5b6c-7d8e-9f00-112233445566",
            })
        );
    }

    #[test]
    fn an_empty_list_says_so() {
        assert_eq!(
            table(&[], Style::default()),
            ["No connections are visible to this caller."]
        );
    }
}
