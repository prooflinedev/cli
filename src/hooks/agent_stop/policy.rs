//! The hook's policy: the Git hooks' `proofline.hook.agent-stop.*` settings,
//! its own `minInterval`, the findings cap, and their environment overrides.

use std::path::Path;
use std::time::Duration;

use anyhow::Context as _;

use super::NAME;
use crate::git;
use crate::hooks::{Defaults, MAX_TIMEOUT_SECONDS, Mode, Settings, hook_settings};
use crate::text::one_line;

const DEFAULT_TIMEOUT_SECONDS: u64 = 300;
const DEFAULT_MAX_FINDINGS: usize = 10;
const MAX_FINDINGS: usize = 100;
const MAX_MIN_INTERVAL_SECONDS: u64 = 86_400;
const TIMEOUT_VARIABLE: &str = "PROOFLINE_AGENT_HOOK_TIMEOUT";
const MIN_INTERVAL_VARIABLE: &str = "PROOFLINE_AGENT_HOOK_MIN_INTERVAL";
const MAX_FINDINGS_VARIABLE: &str = "PROOFLINE_AGENT_HOOK_MAX_FINDINGS";

/// The hook's policy: the Git hooks' settings plus this hook's own.
#[derive(Debug)]
pub(super) struct Policy {
    pub(super) settings: Settings,
    pub(super) min_interval: u64,
    pub(super) max_findings: usize,
}

/// A number from the environment, or `None` when the variable is unset.
fn variable(name: &str, max: u64) -> anyhow::Result<Option<u64>> {
    match std::env::var(name) {
        Err(std::env::VarError::NotPresent) => Ok(None),
        Ok(raw) => raw
            .parse::<u64>()
            .ok()
            .filter(|value| *value <= max)
            .map(Some)
            .with_context(|| {
                format!(
                    "{name} is {:?}; set it to a number from 0 to {max}",
                    one_line(&raw)
                )
            }),
        Err(std::env::VarError::NotUnicode(_)) => {
            anyhow::bail!("{name} is not text; set it to a number from 0 to {max}")
        }
    }
}

pub(super) async fn policy(dir: &Path, max_findings: Option<&str>) -> anyhow::Result<Policy> {
    let defaults = Defaults {
        mode: Mode::Block,
        timeout_seconds: DEFAULT_TIMEOUT_SECONDS,
    };
    let mut settings = hook_settings(dir, NAME, defaults).await?;
    if let Some(seconds) = variable(TIMEOUT_VARIABLE, MAX_TIMEOUT_SECONDS)? {
        settings.timeout = Duration::from_secs(seconds);
    }
    let key = format!("proofline.hook.{NAME}.minInterval");
    let configured = match git::config(dir, &key).await? {
        None => 0,
        Some(raw) => raw
            .parse::<u64>()
            .ok()
            .filter(|seconds| *seconds <= MAX_MIN_INTERVAL_SECONDS)
            .with_context(|| {
                format!(
                    "{key} is {:?}; set it to a number of seconds from 0 to {MAX_MIN_INTERVAL_SECONDS}",
                    one_line(&raw)
                )
            })?,
    };
    let min_interval =
        variable(MIN_INTERVAL_VARIABLE, MAX_MIN_INTERVAL_SECONDS)?.unwrap_or(configured);
    let max_findings = match max_findings {
        Some(raw) => cap(raw).with_context(|| {
            format!("--max-findings is {:?}; set it to a number from 1 to {MAX_FINDINGS}", one_line(raw))
        })?,
        None => match variable(MAX_FINDINGS_VARIABLE, u64::MAX)? {
            None => DEFAULT_MAX_FINDINGS,
            Some(value) => cap(&value.to_string()).with_context(|| {
                format!("{MAX_FINDINGS_VARIABLE} is {value}; set it to a number from 1 to {MAX_FINDINGS}")
            })?,
        },
    };
    Ok(Policy {
        settings,
        min_interval,
        max_findings,
    })
}

fn cap(raw: &str) -> Option<usize> {
    raw.parse::<usize>()
        .ok()
        .filter(|value| (1..=MAX_FINDINGS).contains(value))
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn the_cap_accepts_1_to_100() {
        assert_eq!(cap("1"), Some(1));
        assert_eq!(cap("100"), Some(100));
        assert_eq!(cap("0"), None);
        assert_eq!(cap("101"), None);
        assert_eq!(cap("ten"), None);
    }
}
