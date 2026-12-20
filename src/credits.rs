//! `proofline credits`: the organization's credit spend this month and the
//! monthly credit limit it counts against.
//!
//! Every review the CLI requests spends credits, so the balance belongs next
//! to the commands that spend them. The service reports the spend since the
//! start of the current UTC calendar month, in millionths of a credit, and the
//! organization's own monthly limit, in whole credits. Repository and team
//! limits are not reported, and a token restricted to some repositories is
//! refused.

use std::io::{IsTerminal as _, Write as _};

use anyhow::Context as _;
use clap::Args;
use secrecy::SecretString;
use serde::Deserialize;
use uuid::Uuid;

use crate::{Verdict, config, origin::Origin, text::one_line, tools};

/// Millionths of a credit. The service counts the spend in them and the
/// monthly limit in whole credits.
const MICROCREDITS_PER_CREDIT: i128 = 1_000_000;

/// The service did not report the value.
const UNKNOWN: &str = "unknown";

/// The organization has no monthly credit limit.
const NONE: &str = "none";

/// The service's document.
#[derive(Debug, Deserialize)]
struct Billing {
    /// Credits charged to the organization this month, in millionths of a
    /// credit.
    #[serde(default)]
    used_microcredits: Option<i64>,
    /// The organization's monthly limit in credits, `null` when it has none,
    /// and absent when the service did not report it.
    #[serde(default, deserialize_with = "deserialize_limit")]
    monthly_credit_limit: Limit,
    /// The first instant of the calendar month in progress, UTC.
    #[serde(default)]
    period_start: Option<String>,
}

/// The organization's monthly credit limit as the service reports it. The
/// service sends the limit, or `null` when the organization has none, and a
/// document that leaves the field out reports nothing at all — which is not
/// the same as an organization without a limit.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Limit {
    /// The service did not report the limit.
    #[default]
    Missing,
    /// The organization has no monthly limit.
    None,
    /// The limit in whole credits.
    Credits(i64),
}

impl Limit {
    /// The remainder against this limit, or `None` when nothing bounds the
    /// rest of the month. A limit the service did not report leaves the
    /// remainder unknown, because there may be a bound the CLI cannot see.
    fn remainder(self, used_microcredits: Option<i64>) -> Option<String> {
        match self {
            Self::None => None,
            Self::Missing => Some(UNKNOWN.to_owned()),
            Self::Credits(limit) => Some(used_microcredits.map_or_else(
                || UNKNOWN.to_owned(),
                |used| credits(i128::from(limit) * MICROCREDITS_PER_CREDIT - i128::from(used)),
            )),
        }
    }

    /// The limit as the readout prints it.
    fn readout(self) -> String {
        match self {
            Self::Missing => UNKNOWN.to_owned(),
            Self::None => NONE.to_owned(),
            Self::Credits(limit) => credits(i128::from(limit) * MICROCREDITS_PER_CREDIT),
        }
    }
}

/// Reads the limit the service sent: a number of credits, or `null` for an
/// organization without one. A document that leaves the field out keeps
/// [`Limit::Missing`].
fn deserialize_limit<'de, D>(deserializer: D) -> Result<Limit, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<i64>::deserialize(deserializer)?.map_or(Limit::None, Limit::Credits))
}

#[derive(Debug, Args)]
pub(crate) struct CreditsArgs {
    /// Print the service's JSON document instead of the readout.
    #[arg(long)]
    pub json: bool,
}

pub(crate) async fn run(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    args: CreditsArgs,
) -> anyhow::Result<Verdict> {
    let document = config::organization_document(
        origin,
        token,
        org,
        "credits",
        "organization",
        &[],
        &[],
        None,
    )
    .await?;
    if args.json {
        return tools::json(&document);
    }
    let billing: Billing = serde_json::from_value(document)
        .context("the service's billing document is not the published document")?;
    let terminal = std::io::stdout().is_terminal();
    let lines = if terminal {
        readout(&billing)
    } else {
        piped_lines(&billing)
    };
    let mut out = std::io::stdout().lock();
    for line in lines {
        writeln!(out, "{line}")?;
    }
    Ok(Verdict::Done)
}

/// The facts a terminal reads: the spend, the limit and what is left of it,
/// one per line.
fn readout(billing: &Billing) -> Vec<String> {
    let fields = fields(billing);
    let width = fields
        .iter()
        .map(|field| field.label.len())
        .max()
        .unwrap_or(0)
        + 3;
    fields
        .into_iter()
        .map(|field| format!("{:width$}{}", format!("{}:", field.label), field.value))
        .collect()
}

/// The facts a pipe reads: the same lines with the keys a script greps for.
fn piped_lines(billing: &Billing) -> Vec<String> {
    fields(billing)
        .into_iter()
        .map(|field| format!("{}: {}", field.key, field.value))
        .collect()
}

/// One fact, under the label a terminal prints and the key a script reads.
struct Field {
    label: &'static str,
    key: &'static str,
    value: String,
}

/// The period, the spend, the limit and the remainder, in that order. A
/// remainder needs a limit to be measured against, so an organization without
/// one has none.
fn fields(billing: &Billing) -> Vec<Field> {
    let used = billing
        .used_microcredits
        .map_or_else(|| UNKNOWN.to_owned(), |used| credits(i128::from(used)));
    let limit = billing.monthly_credit_limit.readout();
    let mut fields = vec![
        Field {
            label: "Period start",
            key: "period_start",
            value: billing
                .period_start
                .as_deref()
                .map_or_else(|| UNKNOWN.to_owned(), one_line),
        },
        Field {
            label: "Credits used",
            key: "credits_used",
            value: used,
        },
        Field {
            label: "Monthly limit",
            key: "monthly_limit",
            value: limit,
        },
    ];
    if let Some(remaining) = billing
        .monthly_credit_limit
        .remainder(billing.used_microcredits)
    {
        fields.push(Field {
            label: "Remaining",
            key: "remaining",
            value: remaining,
        });
    }
    fields
}

/// A count of millionths of a credit as credits, with the fewest digits that
/// keep the value exact.
fn credits(microcredits: i128) -> String {
    let sign = if microcredits < 0 { "-" } else { "" };
    let magnitude = microcredits.unsigned_abs();
    let whole = magnitude / MICROCREDITS_PER_CREDIT as u128;
    let fraction = magnitude % MICROCREDITS_PER_CREDIT as u128;
    if fraction == 0 {
        return format!("{sign}{whole}");
    }
    let fraction = format!("{fraction:06}");
    format!("{sign}{whole}.{}", fraction.trim_end_matches('0'))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn billing(
        used_microcredits: Option<i64>,
        monthly_credit_limit: Limit,
        period_start: Option<&str>,
    ) -> Billing {
        Billing {
            used_microcredits,
            monthly_credit_limit,
            period_start: period_start.map(str::to_owned),
        }
    }

    fn with_limit(limit: Option<i64>) -> Limit {
        limit.map_or(Limit::None, Limit::Credits)
    }

    #[test]
    fn credits_keep_the_value_exact_and_drop_the_zeroes() {
        assert_eq!(credits(0), "0");
        assert_eq!(credits(1_000_000), "1");
        assert_eq!(credits(12_345_678), "12.345678");
        assert_eq!(credits(500_000), "0.5");
        assert_eq!(credits(1), "0.000001");
        assert_eq!(credits(100_000_000), "100");
    }

    #[test]
    fn a_spend_over_the_limit_stays_negative() {
        assert_eq!(credits(-2_500_000), "-2.5");
        assert_eq!(
            credits(i128::from(100) * MICROCREDITS_PER_CREDIT - 2_500_000),
            "97.5"
        );
    }

    #[test]
    fn the_readout_names_the_spend_the_limit_and_the_remainder() {
        assert_eq!(
            readout(&billing(
                Some(12_345_678),
                with_limit(Some(100)),
                Some("2026-12-01T00:00:00Z")
            )),
            [
                "Period start:   2026-12-01T00:00:00Z",
                "Credits used:   12.345678",
                "Monthly limit:  100",
                "Remaining:      87.654322",
            ]
        );
    }

    #[test]
    fn an_organization_without_a_limit_has_no_remainder() {
        assert_eq!(
            readout(&billing(
                Some(12_345_678),
                Limit::None,
                Some("2026-12-01T00:00:00Z")
            )),
            [
                "Period start:   2026-12-01T00:00:00Z",
                "Credits used:   12.345678",
                "Monthly limit:  none",
            ]
        );
    }

    #[test]
    fn a_document_without_the_readable_fields_says_so() {
        assert_eq!(
            readout(&billing(None, Limit::Missing, None)),
            [
                "Period start:   unknown",
                "Credits used:   unknown",
                "Monthly limit:  unknown",
                "Remaining:      unknown",
            ]
        );
        assert_eq!(
            readout(&billing(None, with_limit(Some(100)), None)),
            [
                "Period start:   unknown",
                "Credits used:   unknown",
                "Monthly limit:  100",
                "Remaining:      unknown",
            ]
        );
    }

    /// A limit the service omits and a limit it sends as `null` are different
    /// answers: the first says nothing, the second says the organization has
    /// none. A reader must not learn one as the other.
    #[test]
    fn an_omitted_limit_is_not_a_limit_of_none() {
        let omitted: Billing = serde_json::from_value(json!({
            "period_start": "2026-12-01T00:00:00Z",
            "used_microcredits": 12_345_678,
        }))
        .unwrap();
        assert_eq!(omitted.monthly_credit_limit, Limit::Missing);
        assert_eq!(
            readout(&omitted),
            [
                "Period start:   2026-12-01T00:00:00Z",
                "Credits used:   12.345678",
                "Monthly limit:  unknown",
                "Remaining:      unknown",
            ]
        );
        let none: Billing = serde_json::from_value(json!({
            "period_start": "2026-12-01T00:00:00Z",
            "used_microcredits": 12_345_678,
            "monthly_credit_limit": null,
        }))
        .unwrap();
        assert_eq!(none.monthly_credit_limit, Limit::None);
        assert_eq!(
            readout(&none),
            [
                "Period start:   2026-12-01T00:00:00Z",
                "Credits used:   12.345678",
                "Monthly limit:  none",
            ]
        );
        let limit: Billing = serde_json::from_value(json!({
            "period_start": "2026-12-01T00:00:00Z",
            "used_microcredits": 12_345_678,
            "monthly_credit_limit": 100,
        }))
        .unwrap();
        assert_eq!(limit.monthly_credit_limit, Limit::Credits(100));
        assert_eq!(
            readout(&limit),
            [
                "Period start:   2026-12-01T00:00:00Z",
                "Credits used:   12.345678",
                "Monthly limit:  100",
                "Remaining:      87.654322",
            ]
        );
    }

    #[test]
    fn the_period_start_is_printed_on_one_line() {
        assert_eq!(
            readout(&billing(
                Some(0),
                Limit::None,
                Some("2026-12-01T00:00:00Z\u{1b}[2J\u{202E}")
            )),
            [
                "Period start:   2026-12-01T00:00:00Z\u{FFFD}[2J\u{FFFD}",
                "Credits used:   0",
                "Monthly limit:  none",
            ]
        );
    }

    #[test]
    fn the_credit_format_survives_the_extremes() {
        // The service counts the spend in an i64 of millionths, and the limit
        // in whole credits, so the limit multiplied out of a whole credit
        // would overflow the i64 it arrives in.
        assert_eq!(credits(i128::from(i64::MAX)), "9223372036854.775807");
        assert_eq!(credits(i128::from(i64::MIN)), "-9223372036854.775808");
        assert_eq!(
            credits(i128::from(i64::MAX) * MICROCREDITS_PER_CREDIT),
            "9223372036854775807"
        );
    }

    #[test]
    fn a_spend_equal_to_the_limit_leaves_nothing() {
        assert_eq!(
            readout(&billing(
                Some(100_000_000),
                with_limit(Some(100)),
                Some("2026-12-01T00:00:00Z")
            )),
            [
                "Period start:   2026-12-01T00:00:00Z",
                "Credits used:   100",
                "Monthly limit:  100",
                "Remaining:      0",
            ]
        );
    }

    #[test]
    fn a_limit_of_zero_leaves_a_negative_remainder() {
        assert_eq!(
            piped_lines(&billing(Some(500_000), with_limit(Some(0)), None)),
            [
                "period_start: unknown",
                "credits_used: 0.5",
                "monthly_limit: 0",
                "remaining: -0.5",
            ]
        );
    }

    #[test]
    fn the_period_start_loses_its_newlines_and_tabs() {
        assert_eq!(
            readout(&billing(
                Some(0),
                Limit::None,
                Some("2026-12-01\n2027-01-01\tx")
            )),
            [
                "Period start:   2026-12-01 2027-01-01 x",
                "Credits used:   0",
                "Monthly limit:  none",
            ]
        );
    }

    #[test]
    fn an_unknown_value_is_never_a_zero() {
        // A spend the service did not report is not a spend of nothing.
        let lines = piped_lines(&billing(None, with_limit(Some(100)), None));
        assert!(
            lines.contains(&"credits_used: unknown".to_owned()),
            "{lines:?}"
        );
        assert!(!lines.contains(&"credits_used: 0".to_owned()), "{lines:?}");
    }

    #[test]
    fn both_readings_carry_the_same_facts() {
        for billing in [
            billing(
                Some(12_345_678),
                with_limit(Some(100)),
                Some("2026-12-01T00:00:00Z"),
            ),
            billing(Some(12_345_678), Limit::None, Some("2026-12-01T00:00:00Z")),
            billing(None, with_limit(Some(100)), None),
            billing(None, Limit::None, None),
            billing(None, Limit::Missing, None),
            billing(Some(0), with_limit(Some(0)), Some("2026-12-01T00:00:00Z")),
        ] {
            let terminal = readout(&billing);
            let piped = piped_lines(&billing);
            assert_eq!(terminal.len(), piped.len(), "{piped:?}");
            for (line, pipe) in terminal.iter().zip(&piped) {
                let value = line
                    .rsplit_once(' ')
                    .map(|(_, value)| value)
                    .unwrap_or_default();
                assert!(
                    pipe.ends_with(&format!(": {value}")),
                    "{line} and {pipe} disagree"
                );
            }
        }
    }

    #[test]
    fn a_spend_the_service_cannot_read_is_refused() {
        // A spend that is not a number is not zero credits.
        let document = serde_json::json!({"used_microcredits": "many"});
        assert!(serde_json::from_value::<Billing>(document).is_err());
    }

    #[test]
    fn a_pipe_reads_the_same_facts_under_their_script_keys() {
        assert_eq!(
            piped_lines(&billing(
                Some(12_345_678),
                with_limit(Some(100)),
                Some("2026-12-01T00:00:00Z")
            )),
            [
                "period_start: 2026-12-01T00:00:00Z",
                "credits_used: 12.345678",
                "monthly_limit: 100",
                "remaining: 87.654322",
            ]
        );
        assert_eq!(
            piped_lines(&billing(Some(1_000_000), Limit::None, None)),
            [
                "period_start: unknown",
                "credits_used: 1",
                "monthly_limit: none",
            ]
        );
    }
}
