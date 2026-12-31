//! Read and change the signed-in person's own notification choices and
//! follows in one organization, and the organization's inbox defaults, through
//! the public API. Each command sends one API v2 operation; the service
//! validates every edit.

use std::collections::BTreeMap;
use std::io::Write as _;

use anyhow::Context as _;
use clap::{ArgGroup, Subcommand, ValueEnum};
use secrecy::SecretString;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    Verdict,
    api::ApiError,
    config::{self, ConditionalWrite},
    origin::Origin,
    style::{Sgr, Style},
    text::one_line,
    tools,
};

#[derive(Debug, Subcommand)]
pub(crate) enum NotificationsCommand {
    /// Read your notification choices and email route.
    ///
    /// Needs an `org:read` grant. Prints each notification kind's inbox and email choice, the email
    /// address used for this organization and the revision that
    /// `notifications set` takes. Select the organization with --org or the
    /// stored sign-in.
    Get {
        /// Print the service's JSON document instead of the summary.
        #[arg(long)]
        json: bool,
    },
    /// Change one notification choice or your email route.
    ///
    /// Needs an `org:configure` grant. Pass the revision `notifications get` printed. Give --kind, --channel
    /// and --enabled to change one choice, or --email or --no-email to change
    /// the address. A revision that changed since your read is refused: read
    /// again and repeat the edit.
    #[command(group(ArgGroup::new("edit").required(true).multiple(false)))]
    Set {
        /// The revision `notifications get` printed. Sent quoted as If-Match.
        #[arg(long)]
        revision: String,
        /// Notification kind to change, such as `REVIEW_PUBLISHED`.
        #[arg(long, group = "edit", requires_all = ["channel", "enabled"])]
        kind: Option<String>,
        /// Channel of the choice.
        #[arg(long, value_enum, requires = "kind")]
        channel: Option<Channel>,
        /// Turn the choice on or off, or return it to its default.
        #[arg(long, value_enum, requires = "kind")]
        enabled: Option<Choice>,
        /// Send this organization's email to this verified address.
        #[arg(long, group = "edit", value_name = "ADDRESS")]
        email: Option<String>,
        /// Remove the email route for this organization.
        #[arg(long, group = "edit")]
        no_email: bool,
        /// Reuse a previous request's UUID to repeat the same edit.
        #[arg(long)]
        idempotency_key: Option<Uuid>,
        /// Print the service's JSON document instead of the summary.
        #[arg(long)]
        json: bool,
    },
    /// Read and change the inbox defaults an organization administrator sets.
    #[command(subcommand)]
    Defaults(DefaultsCommand),
}

#[derive(Debug, Subcommand)]
pub(crate) enum DefaultsCommand {
    /// Read the organization's inbox defaults.
    ///
    /// Needs an `org:read` grant. Each row names a notification kind and whether it reaches the inbox
    /// of members who made no choice of their own: the organization's
    /// default, or the catalog's when the organization sets none. The
    /// revision it ends with is the one `set` changes. Select the
    /// organization with --org or the stored sign-in.
    Get {
        /// Print the service's JSON document instead of the table.
        #[arg(long)]
        json: bool,
    },
    /// Change one kind's inbox default.
    ///
    /// Needs an `org:configure` grant. Pass the revision `get` printed. When the defaults changed since that
    /// read, the service refuses the change and nothing is saved.
    Set {
        /// The notification kind, such as `REVIEW_PUBLISHED`.
        kind: String,
        /// Turn the kind on or off for members who made no choice, or clear
        /// the organization's default so the catalog's applies again.
        value: Setting,
        /// The revision `get` printed for the defaults this change follows.
        #[arg(long)]
        revision: String,
        /// Reuse a previous attempt's UUID to repeat it without a second change.
        #[arg(long)]
        idempotency_key: Option<Uuid>,
        /// Print the service's JSON document instead of the table.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum Setting {
    On,
    Off,
    Clear,
}

impl Setting {
    /// The `enabled` member, always present so a clear is explicit.
    const fn enabled(self) -> Value {
        match self {
            Self::On => Value::Bool(true),
            Self::Off => Value::Bool(false),
            Self::Clear => Value::Null,
        }
    }
}

#[derive(Debug, Subcommand)]
pub(crate) enum FollowsCommand {
    /// List one page of the repositories and environments you follow.
    ///
    /// Needs an `org:read` grant. Each row names the subject, how closely you follow it and its revision.
    /// Every subject not listed is followed at PARTICIPATING. A page that has
    /// more after it ends with the cursor to pass to --cursor.
    List {
        /// Subscriptions examined per page, from 1 to 100. The service
        /// defaults to 50.
        #[arg(long)]
        limit: Option<u16>,
        /// The cursor the preceding page ended with.
        #[arg(long)]
        cursor: Option<String>,
        /// Print the service's JSON page instead of the table.
        #[arg(long)]
        json: bool,
    },
    /// Set how closely you follow one repository or environment.
    ///
    /// Needs an `org:configure` grant. Pass the subject's revision from `follows list`, or --new for a subject
    /// the list does not return.
    #[command(group(ArgGroup::new("precondition").required(true).multiple(false)))]
    Set {
        /// The subject: `repository:ID` or `environment:ID`.
        subject: String,
        /// How closely to follow the subject.
        #[arg(long, value_enum)]
        level: Level,
        /// The subject's revision from `follows list`. Sent quoted as If-Match.
        #[arg(long, group = "precondition")]
        revision: Option<String>,
        /// Follow a subject the list does not return (If-None-Match: *).
        #[arg(long, group = "precondition")]
        new: bool,
        /// Print the service's JSON document instead of the summary.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum Channel {
    Inbox,
    Email,
}

impl Channel {
    const fn wire(self) -> &'static str {
        match self {
            Self::Inbox => "INBOX",
            Self::Email => "EMAIL",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum Choice {
    On,
    Off,
    Default,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum Level {
    Participating,
    AllActivity,
    Ignore,
}

impl Level {
    const fn wire(self) -> &'static str {
        match self {
            Self::Participating => "PARTICIPATING",
            Self::AllActivity => "ALL_ACTIVITY",
            Self::Ignore => "IGNORE",
        }
    }
}

const READ_LOGIN: &str = "proofline login --add-scope org:read";
const WRITE_LOGIN: &str = "proofline login --add-scope org:configure";

/// The one operation a command sends: its binding, path parameters, query
/// and, for a write, the body and headers its operation documents.
#[derive(Debug, PartialEq, Eq)]
struct Request {
    command: &'static str,
    parameters: Vec<(&'static str, String)>,
    query: Vec<(&'static str, String)>,
    write: Option<ConditionalWrite<'static>>,
}

/// An opaque revision as the quoted entity tag the service compares.
fn quoted(revision: &str) -> String {
    if revision.len() >= 2 && revision.starts_with('"') && revision.ends_with('"') {
        revision.to_owned()
    } else {
        format!("\"{revision}\"")
    }
}

impl NotificationsCommand {
    fn request(&self) -> Request {
        match self {
            Self::Get { .. } => Request {
                command: "notifications get",
                parameters: Vec::new(),
                query: Vec::new(),
                write: None,
            },
            Self::Set {
                revision,
                kind,
                channel,
                enabled,
                email,
                idempotency_key,
                ..
            } => {
                let body = match (kind, channel, enabled) {
                    (Some(kind), Some(channel), Some(enabled)) => json!({
                        "change": {
                            "kind": kind,
                            "channel": channel.wire(),
                            "enabled": match enabled {
                                Choice::On => Value::Bool(true),
                                Choice::Off => Value::Bool(false),
                                Choice::Default => Value::Null,
                            },
                        }
                    }),
                    // clap admits a kind only with its channel and choice, so
                    // the remaining edits set or remove the email route.
                    _ => json!({ "email": email }),
                };
                let key = idempotency_key.unwrap_or_else(Uuid::now_v7);
                Request {
                    command: "notifications set",
                    parameters: Vec::new(),
                    query: Vec::new(),
                    write: Some(ConditionalWrite {
                        method: "PATCH",
                        body,
                        headers: vec![
                            ("If-Match", quoted(revision)),
                            ("Idempotency-Key", key.to_string()),
                        ],
                    }),
                }
            }
            Self::Defaults(command) => command.request(),
        }
    }
}

impl DefaultsCommand {
    fn request(&self) -> Request {
        match self {
            Self::Get { .. } => Request {
                command: "notifications defaults get",
                parameters: Vec::new(),
                query: Vec::new(),
                write: None,
            },
            Self::Set {
                kind,
                value,
                revision,
                idempotency_key,
                ..
            } => {
                let key = idempotency_key.unwrap_or_else(Uuid::now_v7);
                Request {
                    command: "notifications defaults set",
                    parameters: Vec::new(),
                    query: Vec::new(),
                    write: Some(ConditionalWrite {
                        method: "PATCH",
                        body: defaults_patch(kind, *value),
                        headers: vec![
                            ("If-Match", quoted(revision.trim())),
                            ("Idempotency-Key", key.to_string()),
                        ],
                    }),
                }
            }
        }
    }
}

/// The patch for one kind, with `enabled` sent even when it clears.
fn defaults_patch(kind: &str, value: Setting) -> Value {
    json!({
        "kind": kind.trim().to_ascii_uppercase().replace('-', "_"),
        "enabled": value.enabled(),
    })
}

impl FollowsCommand {
    fn request(&self) -> Request {
        match self {
            Self::List { limit, cursor, .. } => {
                let mut query = Vec::new();
                if let Some(limit) = limit {
                    query.push(("limit", limit.to_string()));
                }
                if let Some(cursor) = cursor {
                    query.push(("cursor", cursor.clone()));
                }
                Request {
                    command: "follows list",
                    parameters: Vec::new(),
                    query,
                    write: None,
                }
            }
            Self::Set {
                subject,
                level,
                revision,
                ..
            } => {
                let precondition = revision.as_deref().map_or_else(
                    || ("If-None-Match", "*".to_owned()),
                    |revision| ("If-Match", quoted(revision)),
                );
                Request {
                    command: "follows set",
                    parameters: vec![("subject", subject.clone())],
                    query: Vec::new(),
                    write: Some(ConditionalWrite {
                        method: "PUT",
                        body: json!({ "level": level.wire() }),
                        headers: vec![precondition],
                    }),
                }
            }
        }
    }
}

/// Send the request and return the service's document, or the command's
/// refusal naming the problem type and code.
async fn send(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    request: Request,
    reread: &str,
) -> anyhow::Result<Value> {
    let Request {
        command,
        parameters,
        query,
        write,
    } = request;
    let parameters: Vec<(&str, &str)> = parameters
        .iter()
        .map(|(name, value)| (*name, value.as_str()))
        .collect();
    let query: Vec<(&str, &str)> = query
        .iter()
        .map(|(name, value)| (*name, value.as_str()))
        .collect();
    let (scope, answer) = match write {
        None => {
            let (_, answer) = config::organization_request(
                origin,
                token,
                org,
                command,
                "organization",
                &parameters,
                &query,
                None,
                None,
            )
            .await?;
            ("org:read", answer)
        }
        Some(write) => {
            let answer =
                config::conditional_request(origin, token, org, command, &parameters, write)
                    .await?;
            ("org:configure", answer)
        }
    };
    answer.map_err(|error| refusal(error, command, scope, reread))
}

/// The command's error for a refusal: the problem type, its `code` when the
/// service sends one, sign-in guidance and, for a changed revision, the read
/// to repeat.
fn refusal(error: ApiError, command: &str, scope: &str, reread: &str) -> anyhow::Error {
    let what = format!("`{command}`");
    let code = error
        .code()
        .filter(|_| !error.is_private_beta_required())
        .map(one_line);
    let changed = error
        .problem_type()
        .is_some_and(|kind| kind.ends_with(":revision_mismatch"));
    let login = if scope == "org:read" {
        READ_LOGIN
    } else {
        WRITE_LOGIN
    };
    let mut error = config::organization_refusal(error, &what, "organization", scope, login);
    if let Some(code) = code {
        error = error.context(format!("{what} was refused with code {code}"));
    }
    if changed {
        error = error.context(format!(
            "the revision changed since your read: run `{reread}` and repeat the edit"
        ));
    }
    error
}

pub(crate) async fn notifications(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    command: NotificationsCommand,
    style: Style,
) -> anyhow::Result<Verdict> {
    let (json, reread) = match &command {
        NotificationsCommand::Get { json } | NotificationsCommand::Set { json, .. } => {
            (*json, "proofline notifications get")
        }
        NotificationsCommand::Defaults(
            DefaultsCommand::Get { json } | DefaultsCommand::Set { json, .. },
        ) => (*json, "proofline notifications defaults get"),
    };
    let document = send(origin, token, org, command.request(), reread).await?;
    if json {
        return tools::json(&document);
    }
    let lines = match command {
        NotificationsCommand::Get { .. } => settings(document, style)?,
        NotificationsCommand::Set { .. } => vec![saved(document)?],
        NotificationsCommand::Defaults(_) => defaults_table(
            &serde_json::from_value(document)
                .context("the service's notification defaults are not the published document")?,
        ),
    };
    print(&lines)
}

/// One kind's organization default. Unknown fields stay in `--json`.
#[derive(Debug, Deserialize)]
struct KindDefault {
    kind: String,
    catalog_default: bool,
    #[serde(default)]
    enabled: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct Defaults {
    revision: String,
    defaults: Vec<KindDefault>,
}

/// The kind's copyable key, followed by the name the console shows for it
/// when the two differ.
fn kind_label(kind: &str) -> String {
    let key = one_line(kind);
    match kind {
        "LATENT_RISK_FOUND" => format!("{key} (New problems)"),
        "WEEKLY_SUMMARY" => format!("{key} (Weekly digest)"),
        "DEPLOY_REGRESSION" => format!("{key} (Deploy regressions)"),
        "INVESTIGATION_RESULT" => format!("{key} (Alert investigations)"),
        "FIX_OFFERED" => format!("{key} (Fix pull requests ready for review)"),
        "FIX_RECHECK_FAILED" => format!("{key} (Fix re-checks that find the problem remains)"),
        _ => key,
    }
}

/// The defaults as aligned columns under a header, then the revision.
fn defaults_table(defaults: &Defaults) -> Vec<String> {
    let kinds: Vec<String> = defaults
        .defaults
        .iter()
        .map(|default| kind_label(&default.kind))
        .collect();
    let width = kinds
        .iter()
        .map(|kind| kind.chars().count())
        .chain(["KIND".len()])
        .max()
        .unwrap_or_default();
    let mut out = vec![format!("{:<width$}  {:<7}  SOURCE", "KIND", "INBOX")];
    for (default, kind) in defaults.defaults.iter().zip(&kinds) {
        let (enabled, source) = default
            .enabled
            .map_or((default.catalog_default, "catalog"), |enabled| {
                (enabled, "organization")
            });
        let inbox = if enabled { "on" } else { "off" };
        out.push(format!("{kind:<width$}  {inbox:<7}  {source}"));
    }
    out.push(format!("Revision: {}", one_line(&defaults.revision)));
    out
}

pub(crate) async fn follows(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    command: FollowsCommand,
    style: Style,
) -> anyhow::Result<Verdict> {
    let json = match &command {
        FollowsCommand::List { json, .. } | FollowsCommand::Set { json, .. } => *json,
    };
    let document = send(
        origin,
        token,
        org,
        command.request(),
        "proofline follows list",
    )
    .await?;
    if json {
        return tools::json(&document);
    }
    let lines = match command {
        FollowsCommand::List { cursor, .. } => page(document, cursor.is_some(), style)?,
        FollowsCommand::Set { .. } => vec![followed(document)?],
    };
    print(&lines)
}

fn print(lines: &[String]) -> anyhow::Result<Verdict> {
    let mut out = std::io::stdout().lock();
    for line in lines {
        writeln!(out, "{line}")?;
    }
    Ok(Verdict::Done)
}

/// Your settings in the service's document. Unknown fields stay in `--json`.
#[derive(Debug, Deserialize)]
struct Settings {
    revision: String,
    choices: BTreeMap<String, Channels>,
    email: Email,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
struct Channels {
    inbox: ChannelChoice,
    email: ChannelChoice,
}

#[derive(Debug, Deserialize)]
struct ChannelChoice {
    enabled: bool,
    available: bool,
    #[serde(rename = "override")]
    chosen: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct Email {
    address: Option<String>,
    addresses: Vec<String>,
    routed: bool,
}

/// Whether the kind is sent only inside a private beta, so its inbox choice
/// is never fixed on. Outside the beta the service keeps reporting a saved or
/// inherited choice as on although it delivers nothing.
fn follows_beta(kind: &str) -> bool {
    matches!(
        kind,
        "LATENT_RISK_FOUND"
            | "DEPLOY_REGRESSION"
            | "INVESTIGATION_RESULT"
            | "FIX_OFFERED"
            | "FIX_RECHECK_FAILED"
    )
}

impl Channels {
    /// Whether the inbox choice delivers nothing now. A choice that is on and
    /// unavailable is a fixed notice that always arrives, except for a kind
    /// that follows a private beta, where it is a choice saved or inherited
    /// before the kind stopped being sent.
    fn inbox_unavailable(&self, kind: &str) -> bool {
        !self.inbox.available && (!self.inbox.enabled || follows_beta(kind))
    }

    /// Whether the email choice delivers nothing now. No email choice is fixed
    /// on, so one that is on and unavailable sends nothing.
    const fn email_unavailable(&self) -> bool {
        !self.email.available
    }
}

impl ChannelChoice {
    /// `on` or `off` as saved, marked `set` when it is your own choice and
    /// `unavailable` when it delivers nothing now.
    fn note(&self, unavailable: bool) -> &'static str {
        match (self.chosen.is_some(), unavailable) {
            (true, true) => " (set) (unavailable)",
            (true, false) => " (set)",
            (false, true) => " (unavailable)",
            (false, false) => "",
        }
    }

    const fn value(&self) -> &'static str {
        if self.enabled { "on" } else { "off" }
    }

    fn cell(&self, style: Style, width: usize, unavailable: bool) -> String {
        let tone = if self.enabled && !unavailable {
            Sgr::Green
        } else {
            Sgr::Dim
        };
        let value = self.value();
        let note = self.note(unavailable);
        let padding = width.saturating_sub(value.len() + note.len());
        format!(
            "{}{}{:padding$}",
            style.paint(tone, value),
            style.paint(Sgr::Dim, note),
            ""
        )
    }
}

/// The email route, the choices as aligned columns, and the revision to edit.
fn settings(document: Value, style: Style) -> anyhow::Result<Vec<String>> {
    let settings: Settings = serde_json::from_value(document)
        .context("the service's notification settings are not the published document")?;
    let route = if settings.email.routed {
        "chosen"
    } else {
        "default"
    };
    let address = settings
        .email
        .address
        .as_deref()
        .map_or_else(|| "none".to_owned(), one_line);
    let mut out = vec![format!("Email: {address} ({route})")];
    if !settings.email.addresses.is_empty() {
        let addresses: Vec<String> = settings
            .email
            .addresses
            .iter()
            .map(|address| one_line(address))
            .collect();
        out.push(format!("Verified addresses: {}", addresses.join(", ")));
    }
    let rows: Vec<_> = settings
        .choices
        .iter()
        .map(|(kind, channels)| {
            (
                kind_label(kind),
                channels,
                channels.inbox_unavailable(kind),
                channels.email_unavailable(),
            )
        })
        .collect();
    let kind_width = rows
        .iter()
        .map(|(kind, ..)| kind.chars().count())
        .chain(["KIND".len()])
        .max()
        .unwrap_or_default();
    let inbox_width = rows
        .iter()
        .map(|(_, channels, inbox, _)| {
            channels.inbox.value().len() + channels.inbox.note(*inbox).len()
        })
        .chain(["INBOX".len()])
        .max()
        .unwrap_or_default();
    let header = format!("{:<kind_width$}  {:<inbox_width$}  EMAIL", "KIND", "INBOX");
    out.push(style.paint(Sgr::Bold, &header).to_string());
    for (kind, channels, inbox, email) in rows {
        out.push(format!(
            "{kind:<kind_width$}  {}  {}",
            channels.inbox.cell(style, inbox_width, inbox),
            channels.email.cell(style, 0, email)
        ));
    }
    out.push(format!(
        "{} {}",
        style.paint(Sgr::Dim, "Revision:"),
        one_line(&settings.revision)
    ));
    Ok(out)
}

#[derive(Debug, Deserialize)]
struct Revision {
    revision: String,
}

fn saved(document: Value) -> anyhow::Result<String> {
    let saved: Revision = serde_json::from_value(document)
        .context("the service's answer is not the published settings revision")?;
    Ok(format!("Saved. Revision: {}", one_line(&saved.revision)))
}

/// One subscription in the service's page. Unknown fields stay in `--json`.
#[derive(Debug, Deserialize)]
struct Subscription {
    subject: String,
    level: String,
    kinds: Vec<String>,
    revision: String,
}

#[derive(Debug, Deserialize)]
struct Page {
    items: Vec<Subscription>,
    next_cursor: Option<String>,
}

/// The page as aligned columns under a header, then the cursor of the next
/// page when there is one. A page can be empty and still continue. Only an
/// empty first page without a cursor shows that every subject is followed at
/// PARTICIPATING: the service omits subjects the reader can no longer see, so
/// an empty last page of a `continued` list says only that it held none, and
/// the overrides earlier pages listed still apply.
fn page(document: Value, continued: bool, style: Style) -> anyhow::Result<Vec<String>> {
    let page: Page = serde_json::from_value(document)
        .context("the service's subscription list is not the published document")?;
    let mut out = Vec::new();
    if page.items.is_empty() {
        out.push(if page.next_cursor.is_some() {
            "No subscription on this page.".to_owned()
        } else if continued {
            "No subscription on this last page.".to_owned()
        } else {
            "You follow every subject at PARTICIPATING.".to_owned()
        });
    } else {
        let rows: Vec<[String; 3]> = page
            .items
            .iter()
            .map(|item| {
                [
                    one_line(&item.subject),
                    one_line(&item.level),
                    one_line(&item.revision),
                ]
            })
            .collect();
        let widths: [usize; 2] = std::array::from_fn(|column| {
            rows.iter()
                .map(|row| row[column].chars().count())
                .chain([["SUBJECT", "LEVEL"][column].len()])
                .max()
                .unwrap_or_default()
        });
        let [subject_width, level_width] = widths;
        let header = format!(
            "{:<subject_width$}  {:<level_width$}  REVISION",
            "SUBJECT", "LEVEL"
        );
        out.push(style.paint(Sgr::Bold, &header).to_string());
        for (item, [subject, level, revision]) in page.items.iter().zip(rows) {
            let tone = match item.level.as_str() {
                "PARTICIPATING" | "ALL_ACTIVITY" | "CUSTOM" => Some(Sgr::Green),
                "IGNORE" => Some(Sgr::Dim),
                _ => None,
            };
            out.push(format!(
                "{subject:<subject_width$}  {:<level_width$}  {revision}",
                style.paint_if(tone, &level)
            ));
            if !item.kinds.is_empty() {
                let kinds: Vec<String> = item.kinds.iter().map(|kind| kind_label(kind)).collect();
                out.push(format!(
                    "  {} {}",
                    style.paint(Sgr::Dim, "kinds:"),
                    kinds.join(", ")
                ));
            }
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
    Ok(out)
}

fn followed(document: Value) -> anyhow::Result<String> {
    let saved: Subscription = serde_json::from_value(document)
        .context("the service's answer is not the published subscription")?;
    Ok(format!(
        "Following {} at {}. Revision: {}",
        one_line(&saved.subject),
        one_line(&saved.level),
        one_line(&saved.revision)
    ))
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;

    use super::*;

    #[derive(Debug, clap::Parser)]
    struct Notifications {
        #[command(subcommand)]
        command: NotificationsCommand,
    }

    #[derive(Debug, clap::Parser)]
    struct Follows {
        #[command(subcommand)]
        command: FollowsCommand,
    }

    fn notifications(args: &[&str]) -> Request {
        Notifications::try_parse_from(["notifications"].iter().chain(args))
            .expect("the arguments parse")
            .command
            .request()
    }

    fn follows(args: &[&str]) -> Request {
        Follows::try_parse_from(["follows"].iter().chain(args))
            .expect("the arguments parse")
            .command
            .request()
    }

    fn route(request: &Request) -> String {
        let method = request.write.as_ref().map_or("GET", |write| write.method);
        let parameters: Vec<(&str, &str)> = request
            .parameters
            .iter()
            .map(|(name, value)| (*name, value.as_str()))
            .chain([("org_id", "ORG")])
            .collect();
        let segments = config::bound_route(request.command, "organization", method, &parameters)
            .expect("the command is bound");
        format!("{method} /{}", segments.join("/"))
    }

    #[test]
    fn notifications_get_reads_your_settings() {
        let request = notifications(&["get"]);
        assert_eq!(route(&request), "GET /v2/me/orgs/ORG/notifications");
        assert!(request.query.is_empty() && request.write.is_none());
        assert_eq!(
            config::bound_scope("notifications get", "organization").unwrap(),
            "org:read"
        );
    }

    #[test]
    fn notifications_set_patches_one_choice_under_the_read_revision() {
        let key = "0190f2c4-7b8a-7cde-8f00-000000000001";
        let request = notifications(&[
            "set",
            "--revision",
            "r7",
            "--kind",
            "LATENT_RISK_FOUND",
            "--channel",
            "email",
            "--enabled",
            "default",
            "--idempotency-key",
            key,
        ]);
        assert_eq!(route(&request), "PATCH /v2/me/orgs/ORG/notifications");
        assert_eq!(
            request.write,
            Some(ConditionalWrite {
                method: "PATCH",
                body: json!({"change": {"kind": "LATENT_RISK_FOUND", "channel": "EMAIL", "enabled": null}}),
                headers: vec![
                    ("If-Match", "\"r7\"".to_owned()),
                    ("Idempotency-Key", key.to_owned()),
                ],
            })
        );
        assert_eq!(
            config::bound_scope("notifications set", "organization").unwrap(),
            "org:configure"
        );
    }

    #[test]
    fn notifications_set_routes_or_removes_the_email() {
        let routed = notifications(&["set", "--revision", "\"r7\"", "--email", "me@example.com"]);
        let write = routed.write.expect("a write");
        assert_eq!(write.body, json!({"email": "me@example.com"}));
        assert_eq!(write.headers[0], ("If-Match", "\"r7\"".to_owned()));
        assert_eq!(write.headers[1].0, "Idempotency-Key");
        let removed = notifications(&["set", "--revision", "r7", "--no-email"]);
        assert_eq!(removed.write.expect("a write").body, json!({"email": null}));
    }

    #[test]
    fn notifications_set_takes_exactly_one_edit() {
        for args in [
            &["notifications", "set", "--revision", "r7"][..],
            &[
                "notifications",
                "set",
                "--revision",
                "r7",
                "--no-email",
                "--email",
                "a@b.c",
            ],
            &[
                "notifications",
                "set",
                "--revision",
                "r7",
                "--kind",
                "REVIEW_PUBLISHED",
            ],
        ] {
            assert!(Notifications::try_parse_from(args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn follows_list_pages_your_subscriptions() {
        let request = follows(&["list", "--limit", "10", "--cursor", "next"]);
        assert_eq!(route(&request), "GET /v2/me/orgs/ORG/subscriptions");
        assert_eq!(
            request.query,
            [("limit", "10".to_owned()), ("cursor", "next".to_owned())]
        );
        assert_eq!(
            config::bound_scope("follows list", "organization").unwrap(),
            "org:read"
        );
    }

    #[test]
    fn follows_set_puts_a_level_with_its_precondition() {
        let subject = "repository:0190f2c4-7b8a-7cde-8f00-000000000002";
        let edit = follows(&[
            "set",
            subject,
            "--level",
            "all-activity",
            "--revision",
            "s3",
        ]);
        assert_eq!(
            route(&edit),
            format!("PUT /v2/me/orgs/ORG/subscriptions/{subject}")
        );
        assert_eq!(
            edit.write,
            Some(ConditionalWrite {
                method: "PUT",
                body: json!({"level": "ALL_ACTIVITY"}),
                headers: vec![("If-Match", "\"s3\"".to_owned())],
            })
        );
        let new = follows(&["set", subject, "--level", "ignore", "--new"]);
        assert_eq!(
            new.write.expect("a write").headers,
            [("If-None-Match", "*".to_owned())]
        );
        assert_eq!(
            config::bound_scope("follows set", "organization").unwrap(),
            "org:configure"
        );
        assert!(Follows::try_parse_from(["follows", "set", subject, "--level", "ignore"]).is_err());
    }

    #[test]
    fn beta_kinds_show_their_console_labels_beside_unchanged_keys() {
        let off = json!({"enabled": false, "default": false, "available": false, "override": null});
        let on = json!({"enabled": true, "default": true, "available": true, "override": null});
        let document = json!({
            "revision": "r9",
            "email": {"address": null, "addresses": [], "routed": false},
            "choices": {
                "DEPLOY_REGRESSION": {"INBOX": on, "EMAIL": on},
                "INVESTIGATION_RESULT": {"INBOX": off, "EMAIL": off},
                "FIX_OFFERED": {"INBOX": on, "EMAIL": off},
                "FIX_RECHECK_FAILED": {"INBOX": off, "EMAIL": on}
            }
        });
        let plain = settings(document.clone(), Style::default()).unwrap();
        assert_eq!(
            plain[plain.len() - 6..],
            [
                "KIND                                                              INBOX              EMAIL",
                "DEPLOY_REGRESSION (Deploy regressions)                            on                 on",
                "FIX_OFFERED (Fix pull requests ready for review)                  on                 off (unavailable)",
                "FIX_RECHECK_FAILED (Fix re-checks that find the problem remains)  off (unavailable)  on",
                "INVESTIGATION_RESULT (Alert investigations)                       off (unavailable)  off (unavailable)",
                "Revision: r9",
            ]
        );
        let styled = settings(document, crate::style::Color::Always.stdout()).unwrap();
        assert!(styled.iter().any(|line| {
            line.starts_with("INVESTIGATION_RESULT (Alert investigations)")
                && line.contains("\x1b[2m (unavailable)\x1b[0m")
        }));
        assert!(styled.iter().any(
            |line| line.starts_with("DEPLOY_REGRESSION (Deploy regressions)")
                && line.contains("\x1b[32mon\x1b[0m")
        ));
        let request = notifications(&[
            "set",
            "--revision",
            "r9",
            "--kind",
            "FIX_RECHECK_FAILED",
            "--channel",
            "email",
            "--enabled",
            "off",
        ]);
        assert_eq!(
            request.write.unwrap().body["change"]["kind"],
            "FIX_RECHECK_FAILED"
        );
    }

    /// The settings table for these choices, without the email route.
    fn choices(choices: &Value, style: Style) -> Vec<String> {
        let document = json!({
            "revision": "r3",
            "email": {"address": null, "addresses": [], "routed": false},
            "choices": choices
        });
        let mut lines = settings(document, style).unwrap();
        lines.remove(0);
        lines
    }

    #[test]
    fn a_choice_saved_before_its_beta_ended_reads_on_and_unavailable() {
        // What the service returns once the betas end: a saved or inherited
        // choice stays on, and neither channel is available.
        let personal =
            json!({"enabled": true, "default": false, "available": false, "override": true});
        let inherited =
            json!({"enabled": true, "default": true, "available": false, "override": null});
        let off = json!({"enabled": false, "default": false, "available": false, "override": null});
        // DEPLOYMENT_GATE's inbox notice is fixed: on, and not yours to change.
        let fixed = json!({"enabled": true, "default": true, "available": false, "override": null});
        let free = json!({"enabled": true, "default": true, "available": true, "override": null});
        let withdrawn = json!({
            "DEPLOYMENT_GATE": {"INBOX": fixed, "EMAIL": off},
            "DEPLOY_REGRESSION": {"INBOX": inherited, "EMAIL": personal},
            "INVESTIGATION_RESULT": {"INBOX": personal, "EMAIL": off},
            "LATENT_RISK_FOUND": {"INBOX": inherited, "EMAIL": personal},
            "REVIEW_PUBLISHED": {"INBOX": free, "EMAIL": personal}
        });
        assert_eq!(
            choices(&withdrawn, Style::default()),
            [
                "KIND                                         INBOX                   EMAIL",
                "DEPLOYMENT_GATE                              on                      off (unavailable)",
                "DEPLOY_REGRESSION (Deploy regressions)       on (unavailable)        on (set) (unavailable)",
                "INVESTIGATION_RESULT (Alert investigations)  on (set) (unavailable)  off (unavailable)",
                "LATENT_RISK_FOUND (New problems)             on (unavailable)        on (set) (unavailable)",
                "REVIEW_PUBLISHED                             on                      on (set) (unavailable)",
                "Revision: r3",
            ]
        );
        let styled = choices(&withdrawn, crate::style::Color::Always.stdout());
        assert_eq!(
            styled[1],
            "DEPLOYMENT_GATE                              \x1b[32mon\x1b[0m                      \x1b[2moff\x1b[0m\x1b[2m (unavailable)\x1b[0m"
        );
        assert_eq!(
            styled[3],
            "INVESTIGATION_RESULT (Alert investigations)  \x1b[2mon\x1b[0m\x1b[2m (set) (unavailable)\x1b[0m  \x1b[2moff\x1b[0m\x1b[2m (unavailable)\x1b[0m"
        );

        // The betas return: the same saved choices deliver again.
        let personal =
            json!({"enabled": true, "default": false, "available": true, "override": true});
        let renewed = json!({
            "DEPLOY_REGRESSION": {"INBOX": free, "EMAIL": personal},
            "INVESTIGATION_RESULT": {"INBOX": personal, "EMAIL": personal},
            "LATENT_RISK_FOUND": {"INBOX": free, "EMAIL": personal}
        });
        assert_eq!(
            choices(&renewed, Style::default()),
            [
                "KIND                                         INBOX     EMAIL",
                "DEPLOY_REGRESSION (Deploy regressions)       on        on (set)",
                "INVESTIGATION_RESULT (Alert investigations)  on (set)  on (set)",
                "LATENT_RISK_FOUND (New problems)             on        on (set)",
                "Revision: r3",
            ]
        );
        let styled = choices(&renewed, crate::style::Color::Always.stdout());
        assert_eq!(
            styled[2],
            "INVESTIGATION_RESULT (Alert investigations)  \x1b[32mon\x1b[0m\x1b[2m (set)\x1b[0m  \x1b[32mon\x1b[0m\x1b[2m (set)\x1b[0m"
        );
    }

    #[test]
    fn settings_print_the_route_the_choices_and_the_revision() {
        let document = json!({
            "revision": "r7",
            "email": {"address": "me@example.com", "addresses": ["me@example.com", "me@work.example"], "routed": true},
            "choices": {
                "REVIEW_PUBLISHED": {
                    "INBOX": {"enabled": true, "default": true, "available": true, "override": null},
                    "EMAIL": {"enabled": true, "default": false, "available": true, "override": true}
                },
                "CREDITS_LOW": {
                    "INBOX": {"enabled": false, "default": true, "available": true, "override": false},
                    "EMAIL": {"enabled": false, "default": false, "available": false, "override": null}
                },
                "LATENT_RISK_FOUND": {
                    "INBOX": {"enabled": true, "default": true, "available": true, "override": null},
                    "EMAIL": {"enabled": false, "default": false, "available": true, "override": null}
                },
                "WEEKLY_SUMMARY": {
                    "INBOX": {"enabled": true, "default": false, "available": true, "override": true},
                    "EMAIL": {"enabled": false, "default": false, "available": true, "override": null}
                }
            }
        });
        assert_eq!(
            settings(document.clone(), Style::default()).unwrap(),
            [
                "Email: me@example.com (chosen)",
                "Verified addresses: me@example.com, me@work.example",
                "KIND                              INBOX      EMAIL",
                "CREDITS_LOW                       off (set)  off (unavailable)",
                "LATENT_RISK_FOUND (New problems)  on         off",
                "REVIEW_PUBLISHED                  on         on (set)",
                "WEEKLY_SUMMARY (Weekly digest)    on (set)   off",
                "Revision: r7",
            ]
        );
        let styled = settings(document, crate::style::Color::Always.stdout()).unwrap();
        assert_eq!(
            styled[2],
            "\x1b[1mKIND                              INBOX      EMAIL\x1b[0m"
        );
        assert!(styled[3].ends_with("\x1b[2moff\x1b[0m\x1b[2m (unavailable)\x1b[0m"));
        assert!(styled[4].starts_with("LATENT_RISK_FOUND (New problems)  \x1b[32mon\x1b[0m"));
        assert!(styled[5].contains("\x1b[32mon\x1b[0m         \x1b[32mon\x1b[0m"));
        assert!(styled[6].starts_with("WEEKLY_SUMMARY (Weekly digest)    \x1b[32mon\x1b[0m"));
        assert_eq!(
            saved(json!({"revision": "r8"})).unwrap(),
            "Saved. Revision: r8"
        );
    }

    #[test]
    fn a_page_lists_subjects_and_its_cursor() {
        let document = json!({
            "items": [
                {"subject": "repository:a", "subject_kind": "REPOSITORY", "subject_id": "0190f2c4-7b8a-7cde-8f00-000000000002", "level": "CUSTOM", "kinds": ["DEPLOY_REGRESSION"], "revision": "s1"},
                {"subject": "environment:b", "subject_kind": "ENVIRONMENT", "subject_id": "0190f2c4-7b8a-7cde-8f00-000000000003", "level": "IGNORE", "kinds": [], "revision": "s2"}
            ],
            "next_cursor": "next"
        });
        assert_eq!(
            page(document.clone(), false, Style::default()).unwrap(),
            [
                "SUBJECT        LEVEL   REVISION",
                "repository:a   CUSTOM  s1",
                "  kinds: DEPLOY_REGRESSION (Deploy regressions)",
                "environment:b  IGNORE  s2",
                "More: --cursor next",
            ]
        );
        let styled = page(document, false, crate::style::Color::Always.stdout()).unwrap();
        assert_eq!(styled[0], "\x1b[1mSUBJECT        LEVEL   REVISION\x1b[0m");
        assert!(styled[2].contains("\x1b[2mkinds:\x1b[0m"));
        assert!(styled[3].contains("\x1b[2mIGNORE\x1b[0m"));
        assert_eq!(
            page(
                json!({"items": [], "next_cursor": null}),
                false,
                Style::default()
            )
            .unwrap(),
            ["You follow every subject at PARTICIPATING."]
        );
        // After a visible IGNORE override on the first page, a continuation
        // whose rows the service filtered out returns an empty last page. It
        // must not claim that every subject is followed at PARTICIPATING.
        let first = json!({"items": [
            {"subject": "repository:a", "level": "IGNORE", "kinds": [], "revision": "s1"}
        ], "next_cursor": "next"});
        assert_eq!(
            page(first, false, Style::default()).unwrap(),
            [
                "SUBJECT       LEVEL   REVISION",
                "repository:a  IGNORE  s1",
                "More: --cursor next",
            ]
        );
        assert_eq!(
            page(
                json!({"items": [], "next_cursor": null}),
                true,
                Style::default()
            )
            .unwrap(),
            ["No subscription on this last page."]
        );
        assert_eq!(
            page(
                json!({"items": [], "next_cursor": "more"}),
                true,
                Style::default()
            )
            .unwrap(),
            ["No subscription on this page.", "More: --cursor more"]
        );
    }

    fn problem(status: u16, kind: &str, code: Option<&str>) -> ApiError {
        ApiError::Problem {
            origin: "https://proofline.example".to_owned(),
            status,
            detail: "Read the current settings before editing again.".to_owned(),
            code: code.map(str::to_owned),
            problem_type: Some(kind.to_owned()),
            configuration: None,
            retry_after: None,
        }
    }

    #[test]
    fn a_changed_revision_names_its_type_and_the_read_to_repeat() {
        let error = refusal(
            problem(412, "urn:proofline:api:v2:revision_mismatch", None),
            "notifications set",
            "org:configure",
            "proofline notifications get",
        );
        assert_eq!(
            format!("{error:#}"),
            "the revision changed since your read: run `proofline notifications get` and repeat the edit: \
             `notifications set` was refused (urn:proofline:api:v2:revision_mismatch): \
             https://proofline.example returned HTTP 412: Read the current settings before editing again."
        );
    }

    #[test]
    fn a_validation_problem_names_its_code() {
        let error = refusal(
            problem(
                400,
                "urn:proofline:api:v2:invalid_request",
                Some("unverified_email"),
            ),
            "notifications set",
            "org:configure",
            "proofline notifications get",
        );
        let text = format!("{error:#}");
        assert!(
            text.starts_with(
                "`notifications set` was refused with code unverified_email: \
                 `notifications set` was refused (urn:proofline:api:v2:invalid_request)"
            ),
            "{text}"
        );
    }

    #[test]
    fn defaults_get_reads_the_organization_defaults() {
        let request = notifications(&["defaults", "get"]);
        assert_eq!(route(&request), "GET /v2/orgs/ORG/notification-defaults");
        assert!(request.write.is_none());
        assert_eq!(
            config::bound_scope("notifications defaults get", "organization").unwrap(),
            "org:read"
        );
    }

    #[test]
    fn defaults_set_patches_one_kind_with_an_explicit_null_under_the_revision() {
        let request = notifications(&[
            "defaults",
            "set",
            " review-published ",
            "clear",
            "--revision",
            "r7",
            "--idempotency-key",
            "0190b6a0-0000-7000-8000-000000000001",
        ]);
        let write = request.write.as_ref().unwrap();
        assert_eq!(write.method, "PATCH");
        assert_eq!(
            write.body,
            json!({"kind": "REVIEW_PUBLISHED", "enabled": null})
        );
        assert_eq!(
            write.headers,
            [
                ("If-Match", "\"r7\"".to_owned()),
                (
                    "Idempotency-Key",
                    "0190b6a0-0000-7000-8000-000000000001".to_owned()
                ),
            ]
        );
        assert_eq!(
            config::bound_scope("notifications defaults set", "organization").unwrap(),
            "org:configure"
        );
        assert_eq!(
            defaults_patch("DEPLOYMENT_GATE", Setting::Off),
            json!({"kind": "DEPLOYMENT_GATE", "enabled": false})
        );
    }

    #[test]
    fn default_rows_name_the_effective_default_and_its_source() {
        let defaults = Defaults {
            revision: "r7".to_owned(),
            defaults: vec![
                KindDefault {
                    kind: "REVIEW_PUBLISHED".to_owned(),
                    catalog_default: true,
                    enabled: None,
                },
                KindDefault {
                    kind: "DEPLOYMENT_GATE\u{1b}[2J".to_owned(),
                    catalog_default: true,
                    enabled: Some(false),
                },
                KindDefault {
                    kind: "LATENT_RISK_FOUND".to_owned(),
                    catalog_default: true,
                    enabled: None,
                },
                KindDefault {
                    kind: "WEEKLY_SUMMARY".to_owned(),
                    catalog_default: false,
                    enabled: None,
                },
                KindDefault {
                    kind: "SOMETHING_NEW".to_owned(),
                    catalog_default: false,
                    enabled: Some(true),
                },
            ],
        };
        assert_eq!(
            defaults_table(&defaults),
            [
                "KIND                              INBOX    SOURCE",
                "REVIEW_PUBLISHED                  on       catalog",
                "DEPLOYMENT_GATE\u{FFFD}[2J               off      organization",
                "LATENT_RISK_FOUND (New problems)  on       catalog",
                "WEEKLY_SUMMARY (Weekly digest)    off      catalog",
                "SOMETHING_NEW                     on       organization",
                "Revision: r7",
            ]
        );
    }
}
