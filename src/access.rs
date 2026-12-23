use std::collections::{BTreeMap, HashSet};
use std::io::Write as _;

use anyhow::{Context as _, bail};
use clap::Args;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime, format_description::well_known::Rfc3339};
use uuid::Uuid;

use crate::{
    Verdict, config, credentials,
    origin::Origin,
    style::{Sgr, Style},
    text::one_line,
    tools,
};

const LOGIN: &str = "proofline login";

#[derive(Debug, Args)]
pub(crate) struct AccessArgs {
    /// Report a usable key not used for at least this many days.
    #[arg(long, value_name = "DAYS", default_value_t = 90, value_parser = clap::value_parser!(u16).range(1..=3650))]
    unused_days: u16,
    /// Report a usable key that expires within this many days.
    #[arg(long, value_name = "DAYS", default_value_t = 14, value_parser = clap::value_parser!(u16).range(1..=3650))]
    expiring_days: u16,
    /// Exit 3 when any service account needs attention.
    #[arg(long)]
    check: bool,
    /// Print the audit as JSON instead of the table.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Deserialize)]
struct Page {
    items: Vec<Account>,
    next_cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Account {
    id: Uuid,
    name: String,
    enabled: bool,
    keys: Vec<Key>,
    repository_grants: Vec<Grant>,
}

#[derive(Debug, Deserialize)]
struct Key {
    id: Uuid,
    #[serde(with = "time::serde::rfc3339")]
    created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    expires_at: OffsetDateTime,
    #[serde(default, with = "time::serde::rfc3339::option")]
    last_used_at: Option<OffsetDateTime>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    revoked_at: Option<OffsetDateTime>,
}

impl Key {
    fn live(&self, now: OffsetDateTime) -> bool {
        self.revoked_at.is_none() && self.expires_at > now
    }
}

#[derive(Debug, Deserialize)]
struct Grant {
    repository_id: Uuid,
    access: String,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "reason", rename_all = "SCREAMING_SNAKE_CASE")]
enum Attention {
    KeyNeverUsed { key_id: Uuid, age_days: i64 },
    KeyUnused { key_id: Uuid, unused_days: i64 },
    KeyExpiring { key_id: Uuid, expires_at: String },
    GrantsWithoutLiveKey { grants: usize },
    DisabledWithLiveKeys { keys: usize },
}

impl Attention {
    fn describe(&self) -> String {
        match self {
            Self::KeyNeverUsed { key_id, age_days } => {
                format!("key {key_id} was never used in {age_days} days")
            }
            Self::KeyUnused {
                key_id,
                unused_days,
            } => format!("key {key_id} was last used {unused_days} days ago"),
            Self::KeyExpiring { key_id, expires_at } => {
                format!("key {key_id} expires at {expires_at}")
            }
            Self::GrantsWithoutLiveKey { grants } => {
                format!("no live key, but repository grants remain: {grants}")
            }
            Self::DisabledWithLiveKeys { keys } => {
                format!("disabled, but keys neither revoked nor expired remain: {keys}")
            }
        }
    }
}

#[derive(Debug, Serialize)]
struct AuditedAccount {
    id: Uuid,
    name: String,
    enabled: bool,
    live_keys: usize,
    total_keys: usize,
    read_repository_ids: Vec<Uuid>,
    write_repository_ids: Vec<Uuid>,
    attention: Vec<Attention>,
}

#[derive(Debug, Serialize)]
struct Audit {
    organization_id: Uuid,
    checked_at: String,
    unused_days: u16,
    expiring_days: u16,
    accounts_needing_attention: usize,
    accounts: Vec<AuditedAccount>,
}

pub(crate) async fn run(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    args: AccessArgs,
    style: Style,
) -> anyhow::Result<Verdict> {
    let credential = credentials::load_api(&origin, token, org)
        .await
        .map_err(|error| crate::sign_in_for(error, "the access audit", LOGIN))?
        .credential;
    let organization_id = credential.organization_id;
    let accounts = inventory(async |cursor| {
        let mut query = vec![("limit", "100")];
        if let Some(cursor) = cursor {
            query.push(("cursor", cursor));
        }
        let document = config::organization_document(
            origin.clone(),
            Some(credential.token.clone()),
            Some(organization_id),
            "access",
            "organization",
            &[],
            &query,
            None,
        )
        .await?;
        serde_json::from_value(document)
            .context("the service account inventory is not the published document")
    })
    .await?;
    let now = OffsetDateTime::now_utc();
    let audited = accounts
        .into_iter()
        .map(|account| assess(account, now, args.unused_days, args.expiring_days))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let audit = Audit {
        organization_id,
        checked_at: now.format(&Rfc3339)?,
        unused_days: args.unused_days,
        expiring_days: args.expiring_days,
        accounts_needing_attention: audited
            .iter()
            .filter(|account| !account.attention.is_empty())
            .count(),
        accounts: audited,
    };
    if args.json {
        tools::json(&serde_json::to_value(&audit)?)?;
    } else {
        let mut out = std::io::stdout().lock();
        for line in table(&audit, style) {
            writeln!(out, "{line}")?;
        }
    }
    Ok(if args.check && audit.accounts_needing_attention > 0 {
        Verdict::ThresholdReached
    } else {
        Verdict::Done
    })
}

async fn inventory(
    read: impl AsyncFn(Option<&str>) -> anyhow::Result<Page>,
) -> anyhow::Result<Vec<Account>> {
    let mut accounts: BTreeMap<Uuid, Account> = BTreeMap::new();
    let mut seen = HashSet::new();
    let mut cursor: Option<String> = None;
    loop {
        let page = read(cursor.as_deref()).await?;
        for item in page.items {
            if let Some(account) = accounts.get_mut(&item.id) {
                account.keys.extend(item.keys);
                account.repository_grants.extend(item.repository_grants);
            } else {
                accounts.insert(item.id, item);
            }
        }
        let Some(next) = page.next_cursor else {
            return Ok(accounts.into_values().collect());
        };
        if next.trim().is_empty() || !seen.insert(next.clone()) {
            bail!("the service account inventory repeated a page, so the audit is incomplete");
        }
        cursor = Some(next);
    }
}

fn assess(
    account: Account,
    now: OffsetDateTime,
    unused_days: u16,
    expiring_days: u16,
) -> anyhow::Result<AuditedAccount> {
    let live: Vec<&Key> = account.keys.iter().filter(|key| key.live(now)).collect();
    let mut attention = Vec::new();
    if account.enabled {
        for key in &live {
            let idle = (now - key.last_used_at.unwrap_or(key.created_at)).whole_days();
            if idle >= i64::from(unused_days) {
                attention.push(if key.last_used_at.is_some() {
                    Attention::KeyUnused {
                        key_id: key.id,
                        unused_days: idle,
                    }
                } else {
                    Attention::KeyNeverUsed {
                        key_id: key.id,
                        age_days: idle,
                    }
                });
            }
            if key.expires_at - now <= Duration::days(i64::from(expiring_days)) {
                attention.push(Attention::KeyExpiring {
                    key_id: key.id,
                    expires_at: key.expires_at.format(&Rfc3339)?,
                });
            }
        }
        if live.is_empty() && !account.repository_grants.is_empty() {
            attention.push(Attention::GrantsWithoutLiveKey {
                grants: account.repository_grants.len(),
            });
        }
    } else if !live.is_empty() {
        attention.push(Attention::DisabledWithLiveKeys { keys: live.len() });
    }
    let live_keys = live.len();
    let mut read_repository_ids = Vec::new();
    let mut write_repository_ids = Vec::new();
    for grant in account.repository_grants {
        match grant.access.as_str() {
            "READ" => read_repository_ids.push(grant.repository_id),
            "WRITE" => write_repository_ids.push(grant.repository_id),
            other => bail!(
                "service account {} has the unknown access level `{}`; run `proofline update`",
                account.id,
                one_line(other)
            ),
        }
    }
    Ok(AuditedAccount {
        id: account.id,
        name: account.name,
        enabled: account.enabled,
        live_keys,
        total_keys: account.keys.len(),
        read_repository_ids,
        write_repository_ids,
        attention,
    })
}

fn table(audit: &Audit, style: Style) -> Vec<String> {
    if audit.accounts.is_empty() {
        return vec!["No service accounts.".to_owned()];
    }
    let names: Vec<String> = audit
        .accounts
        .iter()
        .map(|account| one_line(&account.name))
        .collect();
    let width = names
        .iter()
        .map(|name| name.chars().count())
        .chain(["ACCOUNT".len()])
        .max()
        .unwrap_or_default();
    let header = format!(
        "{:<width$}  {:<8}  {:<9}  {:>4}  {:>5}  ID",
        "ACCOUNT", "STATE", "LIVE KEYS", "READ", "WRITE"
    );
    let mut out = vec![style.paint(Sgr::Bold, &header).to_string()];
    for (account, name) in audit.accounts.iter().zip(&names) {
        let state = if account.enabled {
            style.paint(Sgr::Green, "enabled")
        } else {
            style.paint(Sgr::Yellow, "disabled")
        };
        let keys = format!("{} of {}", account.live_keys, account.total_keys);
        out.push(format!(
            "{name:<width$}  {state:<8}  {keys:<9}  {:>4}  {:>5}  {}",
            account.read_repository_ids.len(),
            account.write_repository_ids.len(),
            account.id
        ));
        for attention in &account.attention {
            out.push(format!(
                "  {} {}",
                style.paint(Sgr::Yellow, "!"),
                attention.describe()
            ));
        }
    }
    out.push(format!(
        "Service accounts needing attention: {} of {}",
        audit.accounts_needing_attention,
        audit.accounts.len()
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use time::macros::datetime;

    const NOW: OffsetDateTime = datetime!(2026-12-23 12:00 UTC);

    fn account(enabled: bool, keys: Value, grants: Value) -> Account {
        serde_json::from_value(json!({
            "id": Uuid::from_u128(1), "name": "ci", "enabled": enabled,
            "keys": keys, "repository_grants": grants,
        }))
        .unwrap()
    }

    fn key(id: u128, created: &str, expires: &str, used: Option<&str>) -> Value {
        json!({
            "id": Uuid::from_u128(id), "created_at": created,
            "expires_at": expires, "last_used_at": used,
        })
    }

    fn grant(id: u128, access: &str) -> Value {
        json!({"id": Uuid::from_u128(id), "repository_id": Uuid::from_u128(id), "access": access})
    }

    fn attention(account: Account) -> Vec<Attention> {
        assess(account, NOW, 90, 14).unwrap().attention
    }

    #[test]
    fn thresholds_include_the_boundary_day() {
        let at = |used, expires| {
            attention(account(
                true,
                json!([key(7, "2026-01-01T00:00:00Z", expires, Some(used))]),
                json!([]),
            ))
        };
        assert_eq!(at("2026-09-24T12:00:01Z", "2027-01-06T12:00:01Z"), []);
        assert_eq!(
            at("2026-09-24T12:00:00Z", "2027-01-06T12:00:00Z"),
            [
                Attention::KeyUnused {
                    key_id: Uuid::from_u128(7),
                    unused_days: 90
                },
                Attention::KeyExpiring {
                    key_id: Uuid::from_u128(7),
                    expires_at: "2027-01-06T12:00:00Z".to_owned()
                },
            ]
        );
    }

    #[test]
    fn a_new_key_that_was_never_used_gets_the_same_grace_period() {
        let created = |created| {
            attention(account(
                true,
                json!([key(7, created, "2027-12-01T00:00:00Z", None)]),
                json!([]),
            ))
        };
        assert_eq!(created("2026-12-20T00:00:00Z"), []);
        assert_eq!(
            created("2026-06-26T12:00:00Z"),
            [Attention::KeyNeverUsed {
                key_id: Uuid::from_u128(7),
                age_days: 180
            }]
        );
    }

    #[test]
    fn dead_keys_raise_only_the_grants_they_leave_behind() {
        let mut revoked = key(7, "2025-01-01T00:00:00Z", "2027-12-01T00:00:00Z", None);
        revoked["revoked_at"] = json!("2026-01-01T00:00:00Z");
        let expired = key(8, "2025-01-01T00:00:00Z", "2026-12-23T12:00:00Z", None);
        let keys = json!([revoked, expired]);
        assert_eq!(attention(account(true, keys.clone(), json!([]))), []);
        assert_eq!(
            attention(account(
                true,
                keys.clone(),
                json!([grant(1, "READ"), grant(2, "WRITE")])
            )),
            [Attention::GrantsWithoutLiveKey { grants: 2 }]
        );
        assert_eq!(
            attention(account(false, keys, json!([grant(1, "READ")]))),
            []
        );
    }

    #[test]
    fn a_disabled_account_reports_live_keys_once() {
        let keys = json!([
            key(7, "2025-01-01T00:00:00Z", "2026-12-24T00:00:00Z", None),
            key(8, "2025-01-01T00:00:00Z", "2027-12-24T00:00:00Z", None),
        ]);
        assert_eq!(
            attention(account(false, keys, json!([]))),
            [Attention::DisabledWithLiveKeys { keys: 2 }]
        );
    }

    #[test]
    fn an_unknown_access_level_fails_the_audit() {
        let error = assess(
            account(true, json!([]), json!([grant(1, "ADMIN")])),
            NOW,
            90,
            14,
        )
        .unwrap_err();
        assert!(error.to_string().contains("unknown access level `ADMIN`"));
    }

    #[tokio::test]
    async fn a_repeated_cursor_fails_instead_of_returning_a_partial_inventory() {
        let error = inventory(async |_| {
            Ok(Page {
                items: Vec::new(),
                next_cursor: Some("same".to_owned()),
            })
        })
        .await
        .unwrap_err();
        assert!(error.to_string().contains("audit is incomplete"));
    }

    #[test]
    fn columns_align_and_names_cannot_control_the_terminal() {
        let mut hostile = account(
            true,
            json!([key(7, "2026-12-01T00:00:00Z", "2026-12-30T00:00:00Z", None)]),
            json!([grant(1, "READ"), grant(2, "WRITE")]),
        );
        hostile.name = "deploy\u{1b}[2J".to_owned();
        let audit = Audit {
            organization_id: Uuid::nil(),
            checked_at: String::new(),
            unused_days: 90,
            expiring_days: 14,
            accounts_needing_attention: 1,
            accounts: vec![assess(hostile, NOW, 90, 14).unwrap()],
        };
        assert_eq!(
            table(&audit, Style::default()),
            [
                "ACCOUNT     STATE     LIVE KEYS  READ  WRITE  ID",
                "deploy\u{FFFD}[2J  enabled   1 of 1        1      1  00000000-0000-0000-0000-000000000001",
                "  ! key 00000000-0000-0000-0000-000000000007 expires at 2026-12-30T00:00:00Z",
                "Service accounts needing attention: 1 of 1",
            ]
        );
    }
}
