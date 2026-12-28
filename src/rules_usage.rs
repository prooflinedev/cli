//! `proofline rules usage`: how each review rule fared in the latest run of
//! recently reviewed pull requests. Reads only, and judges no rule.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use anyhow::Context as _;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::api::{Api, ApiError};

#[derive(Deserialize)]
struct Page {
    items: Vec<Listed>,
    next_cursor: Option<String>,
    filters: crate::model::ReviewFilters,
}

#[derive(Deserialize)]
struct Listed {
    id: Uuid,
    status: String,
    repository_full_name: Option<String>,
    pull_request_number: Option<i64>,
}

#[derive(Deserialize)]
struct Detail {
    assessments: Vec<Lane>,
    code_assessment: Option<Lane>,
}

#[derive(Deserialize)]
struct Lane {
    findings: Vec<Finding>,
}

#[derive(Deserialize)]
struct Finding {
    id: String,
    finding_fingerprint: Option<String>,
    lifecycle_state: String,
    #[serde(default)]
    rule_refs: Vec<RuleRef>,
    latest_validation: Option<Validation>,
    github_comment_url: Option<String>,
    gitlab_note_url: Option<String>,
}

#[derive(Deserialize)]
struct RuleRef {
    key: String,
    revisions: Vec<Revision>,
}

#[derive(Deserialize)]
struct Revision {
    scope: String,
    source: String,
    #[serde(default)]
    enterprise_rule: bool,
}

#[derive(Deserialize)]
struct Validation {
    validation: String,
    actor_name: Option<String>,
    actor_login: Option<String>,
    github_comment_url: Option<String>,
}

#[derive(Deserialize)]
struct Applied {
    rules: Vec<AppliedRule>,
}

#[derive(Deserialize)]
struct AppliedRule {
    name: String,
    owner: String,
    skipped: Option<String>,
}

#[derive(Deserialize)]
struct Guidance {
    #[serde(default)]
    rules: Vec<GuidanceRule>,
}

#[derive(Deserialize)]
struct GuidanceRule {
    name: String,
    owner: String,
}

/// Owner, then the repository for a rule that lives in one, then the name.
type Key = (String, Option<String>, String);

fn key(owner: &str, repository: &str, name: &str) -> Key {
    let local = matches!(
        owner,
        "REPOSITORY" | "CONFIGURATION_FILE" | "GUIDELINE_FILE" | "LEARNED"
    );
    (
        owner.to_owned(),
        local.then(|| repository.to_owned()),
        name.to_owned(),
    )
}

#[derive(Debug, Default, Serialize)]
pub(crate) struct Usage {
    pub(crate) name: String,
    pub(crate) owner: String,
    pub(crate) repository: Option<String>,
    pub(crate) applied: u64,
    pub(crate) skipped: BTreeMap<String, u64>,
    pub(crate) not_listed: u64,
    pub(crate) findings: u64,
    pub(crate) dismissed: u64,
    pub(crate) accepted_risk: u64,
    pub(crate) fixed: u64,
    pub(crate) decisions: Vec<Decision>,
}

#[derive(Debug, Serialize)]
pub(crate) struct Decision {
    pub(crate) decision: String,
    pub(crate) pull_request: String,
    pub(crate) who: Option<String>,
    pub(crate) comment_url: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct Unread {
    pub(crate) subject: String,
    pub(crate) reason: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct Report {
    pub(crate) reviews_counted: u64,
    pub(crate) incomplete_reviews_counted: u64,
    pub(crate) rules: Vec<Usage>,
    pub(crate) not_counted: Vec<Unread>,
    pub(crate) guidance_unread: Vec<Unread>,
}

/// One readable review.
struct Review {
    repository: String,
    pull_request: String,
    detail: Detail,
    applied: Applied,
}

#[derive(Default)]
struct Counts {
    rules: BTreeMap<Key, Usage>,
    reviews: BTreeMap<String, u64>,
}

impl Counts {
    fn row(&mut self, key: Key) -> &mut Usage {
        self.rules.entry(key).or_default()
    }

    fn add(&mut self, review: Review) {
        let repository = &review.repository;
        *self.reviews.entry(repository.clone()).or_default() += 1;

        // One entry per rule per review; a use outranks a skip.
        let mut listed: BTreeMap<Key, Option<String>> = BTreeMap::new();
        for rule in review.applied.rules {
            let entry = listed
                .entry(key(&rule.owner, repository, &rule.name))
                .or_insert_with(|| rule.skipped.clone());
            if rule.skipped.is_none() {
                *entry = None;
            }
        }
        for (key, skipped) in &listed {
            let row = self.row(key.clone());
            match skipped {
                Some(reason) => *row.skipped.entry(reason.clone()).or_default() += 1,
                None => row.applied += 1,
            }
        }

        // A finding repeats across lanes under one fingerprint.
        let lanes = review.detail.assessments.into_iter();
        let mut findings: BTreeMap<String, (BTreeSet<Key>, Finding)> = BTreeMap::new();
        for finding in lanes
            .chain(review.detail.code_assessment)
            .flat_map(|lane| lane.findings)
        {
            let mut cited = BTreeSet::new();
            for rule in &finding.rule_refs {
                let named: Vec<&Key> = listed.keys().filter(|key| key.2 == rule.key).collect();
                for revision in &rule.revisions {
                    let owner = match revision.source.as_str() {
                        _ if revision.enterprise_rule => "ENTERPRISE",
                        "CONFIG_FILE" => "CONFIGURATION_FILE",
                        "IMPLICIT" => "BUILT_IN",
                        _ => &revision.scope,
                    };
                    cited.insert(match named[..] {
                        [only] => only.clone(),
                        _ => key(owner, repository, &rule.key),
                    });
                }
            }
            let id = finding
                .finding_fingerprint
                .clone()
                .unwrap_or_else(|| finding.id.clone());
            if let Some((keys, earlier)) = findings.get_mut(&id) {
                keys.extend(cited);
                earlier.latest_validation = earlier
                    .latest_validation
                    .take()
                    .or(finding.latest_validation);
                earlier.github_comment_url = earlier
                    .github_comment_url
                    .take()
                    .or(finding.github_comment_url);
                earlier.gitlab_note_url =
                    earlier.gitlab_note_url.take().or(finding.gitlab_note_url);
                // Resolved only when every lane says so.
                if finding.lifecycle_state != "RESOLVED" {
                    earlier.lifecycle_state = finding.lifecycle_state;
                }
            } else {
                findings.insert(id, (cited, finding));
            }
        }

        for (cited, finding) in findings.into_values() {
            let decision = finding.latest_validation.as_ref();
            let verdict = decision.map(|decision| decision.validation.as_str());
            for key in cited {
                let row = self.row(key);
                row.findings += 1;
                match verdict {
                    Some("DISMISSED") => row.dismissed += 1,
                    Some("ACCEPTED_RISK") => row.accepted_risk += 1,
                    Some("FIXED") => row.fixed += 1,
                    _ if finding.lifecycle_state == "RESOLVED" => row.fixed += 1,
                    _ => {}
                }
                if let Some(decision) = decision.filter(|decision| {
                    matches!(decision.validation.as_str(), "DISMISSED" | "ACCEPTED_RISK")
                }) {
                    row.decisions.push(Decision {
                        decision: decision.validation.clone(),
                        pull_request: review.pull_request.clone(),
                        who: decision
                            .actor_name
                            .clone()
                            .or_else(|| decision.actor_login.clone()),
                        comment_url: decision
                            .github_comment_url
                            .clone()
                            .or_else(|| finding.github_comment_url.clone())
                            .or_else(|| finding.gitlab_note_url.clone()),
                    });
                }
            }
        }
    }

    fn finish(self) -> Vec<Usage> {
        let total: u64 = self.reviews.values().sum();
        let mut rules: Vec<Usage> = self
            .rules
            .into_iter()
            .map(|((owner, repository, name), mut row)| {
                let reviews = repository.as_ref().map_or(total, |repository| {
                    self.reviews.get(repository).copied().unwrap_or_default()
                });
                let skipped: u64 = row.skipped.values().sum();
                row.not_listed = reviews.saturating_sub(row.applied + skipped);
                (row.owner, row.repository, row.name) = (owner, repository, name);
                row
            })
            .collect();
        rules.sort_by(|a, b| {
            (&a.name, &a.owner, &a.repository).cmp(&(&b.name, &b.owner, &b.repository))
        });
        rules
    }
}

fn parse<T: serde::de::DeserializeOwned>(document: serde_json::Value) -> anyhow::Result<T> {
    serde_json::from_value(document).context("the service sent a document this CLI cannot read")
}

/// A failed sign-in fails the command; any other refusal costs one read.
fn skippable(error: ApiError) -> anyhow::Result<String> {
    match error {
        ApiError::Problem { status: 401, .. } | ApiError::Renewal { .. } => Err(error.into()),
        other => Ok(other.to_string()),
    }
}

async fn page(api: &Api, repository: Option<Uuid>, cursor: Option<&str>) -> anyhow::Result<Page> {
    let mut url = api.url_list_reviews();
    {
        let mut query = url.query_pairs_mut();
        query
            .append_pair("limit", "50")
            .append_pair("kind", "PULL_REQUEST");
        if let Some(repository) = repository {
            query.append_pair("repository", &repository.to_string());
        }
        if let Some(cursor) = cursor {
            query.append_pair("cursor", cursor);
        }
    }
    parse(api.get(url).await?)
}

async fn read(api: &Api, id: Uuid) -> anyhow::Result<Result<(Detail, Applied), String>> {
    let id = id.to_string();
    let detail = match api.get(api.url_get_review(&id)).await {
        Ok(detail) => detail,
        Err(error) => return Ok(Err(skippable(error)?)),
    };
    let applied = match api.get(api.url_get_review_rules_applied(&id)).await {
        Ok(applied) => applied,
        Err(error) => return Ok(Err(skippable(error)?)),
    };
    Ok(parse(detail)
        .and_then(|detail| Ok((detail, parse(applied)?)))
        .map_err(|error| format!("{error:#}")))
}

pub(crate) async fn report(api: &Api, repo: Option<&str>, last: usize) -> anyhow::Result<Report> {
    let mut first = page(api, None, None).await?;
    // List rows promise only the repository's name, so IDs come from the filters.
    let ids: BTreeMap<String, Uuid> = first
        .filters
        .repositories
        .iter()
        .map(|choice| (choice.name.clone(), choice.id))
        .collect();
    let mut repositories = BTreeSet::new();
    let repository = match repo {
        Some(name) => {
            let (name, id) = crate::reviewed(api, name, first.filters)?;
            repositories.insert(name);
            first = page(api, Some(id), None).await?;
            Some(id)
        }
        None => None,
    };

    // The list is newest first, so a pull request's first row is its latest run.
    // Only a run that finished reviewing uses one of the `last` places.
    let mut seen = HashSet::new();
    let mut cursors = HashSet::new();
    let mut latest = Vec::new();
    let mut not_counted = Vec::new();
    let mut reviewed = 0;
    loop {
        for item in first.items {
            let name = item.repository_full_name.unwrap_or_default();
            if reviewed < last
                && let Some(number) = item.pull_request_number
                && seen.insert((name.clone(), number))
            {
                if !name.is_empty() {
                    repositories.insert(name.clone());
                }
                let pull_request = format!("{name}#{number}");
                if matches!(item.status.as_str(), "COMPLETED" | "INCOMPLETE") {
                    reviewed += 1;
                    latest.push((name, pull_request, item.id, item.status));
                } else {
                    not_counted.push(Unread {
                        subject: format!("{pull_request} (review {})", item.id),
                        reason: format!("latest run is {}", item.status),
                    });
                }
            }
        }
        match first.next_cursor {
            Some(cursor) if reviewed < last && cursors.insert(cursor.clone()) => {
                first = page(api, repository, Some(&cursor)).await?;
            }
            _ => break,
        }
    }

    let mut counts = Counts::default();
    let mut incomplete = 0;
    // shortcut: two reads per pull request, one at a time; read concurrently if `--last 100` is too slow.
    for (name, pull_request, id, status) in latest {
        match read(api, id).await? {
            Ok((detail, applied)) => {
                incomplete += u64::from(status == "INCOMPLETE");
                counts.add(Review {
                    repository: name,
                    pull_request,
                    detail,
                    applied,
                });
            }
            Err(reason) => not_counted.push(Unread {
                subject: format!("{pull_request} (review {id})"),
                reason,
            }),
        }
    }

    let mut guidance_unread = Vec::new();
    for name in repositories {
        let read = match ids.get(&name) {
            Some(id) => match api.guidance(*id).await {
                Ok(document) => parse::<Guidance>(document).map_err(|error| format!("{error:#}")),
                Err(error) => Err(skippable(error)?),
            },
            None => Err("the review filters do not name this repository".to_owned()),
        };
        match read {
            Ok(guidance) => {
                for rule in guidance.rules {
                    counts.row(key(&rule.owner.to_uppercase(), &name, &rule.name));
                }
            }
            Err(reason) => guidance_unread.push(Unread {
                subject: name,
                reason,
            }),
        }
    }

    Ok(Report {
        reviews_counted: counts.reviews.values().sum(),
        incomplete_reviews_counted: incomplete,
        rules: counts.finish(),
        not_counted,
        guidance_unread,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn counts_each_finding_once_and_keeps_owners_apart() {
        let finding = |validation: serde_json::Value| {
            json!({
                "id": "a", "finding_fingerprint": "f", "lifecycle_state": "NEW",
                "latest_validation": validation,
                "rule_refs": [{"key": "no-todo", "revisions": [
                    {"scope": "ORGANIZATION", "source": "CONSOLE"}]}],
            })
        };
        let mut counts = Counts::default();
        counts.add(Review {
            repository: "acme/web".to_owned(),
            pull_request: "acme/web#1".to_owned(),
            detail: parse(json!({
                "assessments": [{"findings": [finding(json!(null))]}],
                "code_assessment": {"findings": [finding(json!({"validation": "DISMISSED"}))]},
            }))
            .unwrap(),
            applied: parse(json!({"rules": [
                {"name": "no-todo", "owner": "ORGANIZATION", "skipped": null},
                {"name": "no-todo", "owner": "ENTERPRISE", "skipped": "no matching files"},
            ]}))
            .unwrap(),
        });
        counts.row(key("ORGANIZATION", "acme/web", "unused"));
        let rules = counts.finish();
        let [enterprise, organization, unused] = &rules[..] else {
            panic!("{rules:?}");
        };
        assert_eq!(enterprise.owner, "ENTERPRISE");
        assert_eq!(enterprise.skipped["no matching files"], 1);
        assert_eq!((enterprise.findings, enterprise.not_listed), (0, 0));
        assert_eq!((organization.applied, organization.findings), (1, 1));
        assert_eq!(
            (organization.dismissed, organization.decisions.len()),
            (1, 1)
        );
        assert_eq!((unused.applied, unused.not_listed), (0, 1));
    }
}
