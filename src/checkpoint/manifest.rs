use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, bail};
use serde::{Deserialize, Serialize};

pub(super) const FORMAT: &str = "proofline.checkpoint-manifest.v1";
pub(super) const MAX_BYTES: usize = 256 << 10;
const MAX_MILESTONES: usize = 32;
const MAX_CRITERIA: usize = 32;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Manifest {
    pub(super) schema: String,
    pub(super) task: String,
    pub(super) repository: Repository,
    pub(super) milestones: Vec<Milestone>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Repository {
    pub(super) host: String,
    pub(super) full_name: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Milestone {
    pub(super) id: String,
    pub(super) purpose: String,
    pub(super) depends_on: Vec<String>,
    pub(super) github: GitHubPolicy,
    pub(super) criteria: Vec<Criterion>,
    pub(super) review: ReviewPolicy,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GitHubPolicy {
    pub(super) workflow_path: String,
    pub(super) event: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Criterion {
    pub(super) id: String,
    pub(super) description: String,
    pub(super) required: bool,
    pub(super) job_name: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReviewPolicy {
    pub(super) required: bool,
    pub(super) accepted_source: String,
}

impl Manifest {
    pub(super) fn parse(bytes: &[u8]) -> anyhow::Result<Self> {
        if bytes.len() > MAX_BYTES {
            bail!("checkpoint manifest is larger than {MAX_BYTES} bytes");
        }
        let manifest: Self =
            serde_json::from_slice(bytes).context("invalid checkpoint manifest")?;
        manifest.validate()?;
        Ok(manifest)
    }

    pub(super) fn milestone(&self, id: &str) -> anyhow::Result<&Milestone> {
        self.milestones
            .iter()
            .find(|milestone| milestone.id == id)
            .with_context(|| format!("checkpoint manifest has no milestone {id:?}"))
    }

    fn validate(&self) -> anyhow::Result<()> {
        if self.schema != FORMAT {
            bail!("unsupported checkpoint manifest schema {:?}", self.schema);
        }
        identifier("task", &self.task)?;
        if !self.repository.host.eq_ignore_ascii_case("github.com") {
            bail!("checkpoint manifests support only github.com repositories");
        }
        repository_name(&self.repository.full_name)?;
        if self.milestones.is_empty() || self.milestones.len() > MAX_MILESTONES {
            bail!("checkpoint manifest must contain between 1 and {MAX_MILESTONES} milestones");
        }

        let mut ids = BTreeSet::new();
        for milestone in &self.milestones {
            identifier("milestone", &milestone.id)?;
            if !ids.insert(milestone.id.as_str()) {
                bail!("duplicate checkpoint milestone {:?}", milestone.id);
            }
            text("milestone purpose", &milestone.purpose, 500)?;
            if milestone.github.event != "push" {
                bail!(
                    "milestone {:?} uses unsupported GitHub event {:?}; v1 supports only push",
                    milestone.id,
                    milestone.github.event
                );
            }
            git_path("workflow path", &milestone.github.workflow_path)?;
            if milestone.criteria.is_empty() || milestone.criteria.len() > MAX_CRITERIA {
                bail!(
                    "milestone {:?} must contain between 1 and {MAX_CRITERIA} criteria",
                    milestone.id
                );
            }
            let mut criterion_ids = BTreeSet::new();
            let mut job_names = BTreeSet::new();
            let mut required = 0_usize;
            for criterion in &milestone.criteria {
                identifier("criterion", &criterion.id)?;
                if !criterion_ids.insert(criterion.id.as_str()) {
                    bail!(
                        "milestone {:?} has duplicate criterion {:?}",
                        milestone.id,
                        criterion.id
                    );
                }
                text("criterion description", &criterion.description, 1_000)?;
                text("GitHub job name", &criterion.job_name, 500)?;
                if !job_names.insert(criterion.job_name.as_str()) {
                    bail!(
                        "milestone {:?} selects GitHub job {:?} more than once",
                        milestone.id,
                        criterion.job_name
                    );
                }
                required += usize::from(criterion.required);
            }
            if required == 0 {
                bail!("milestone {:?} has no required criterion", milestone.id);
            }
            if milestone.review.accepted_source != "none" {
                bail!(
                    "milestone {:?} requests unsupported review source {:?}; acceptance-only v1 supports none",
                    milestone.id,
                    milestone.review.accepted_source
                );
            }
            let mut dependencies = BTreeSet::new();
            for dependency in &milestone.depends_on {
                identifier("dependency", dependency)?;
                if dependency == &milestone.id {
                    bail!("milestone {:?} depends on itself", milestone.id);
                }
                if !dependencies.insert(dependency.as_str()) {
                    bail!(
                        "milestone {:?} names dependency {:?} more than once",
                        milestone.id,
                        dependency
                    );
                }
            }
        }
        for milestone in &self.milestones {
            for dependency in &milestone.depends_on {
                if !ids.contains(dependency.as_str()) {
                    bail!(
                        "milestone {:?} depends on unknown milestone {:?}",
                        milestone.id,
                        dependency
                    );
                }
            }
        }
        self.reject_cycles()
    }

    fn reject_cycles(&self) -> anyhow::Result<()> {
        fn visit<'a>(
            id: &'a str,
            dependencies: &BTreeMap<&'a str, &'a [String]>,
            visiting: &mut BTreeSet<&'a str>,
            visited: &mut BTreeSet<&'a str>,
        ) -> anyhow::Result<()> {
            if visited.contains(id) {
                return Ok(());
            }
            if !visiting.insert(id) {
                bail!("checkpoint milestone dependency cycle includes {id:?}");
            }
            for dependency in dependencies.get(id).copied().unwrap_or_default() {
                visit(dependency, dependencies, visiting, visited)?;
            }
            visiting.remove(id);
            visited.insert(id);
            Ok(())
        }

        let dependencies: BTreeMap<_, _> = self
            .milestones
            .iter()
            .map(|milestone| (milestone.id.as_str(), milestone.depends_on.as_slice()))
            .collect();
        let mut visiting = BTreeSet::new();
        let mut visited = BTreeSet::new();
        for id in dependencies.keys() {
            visit(id, &dependencies, &mut visiting, &mut visited)?;
        }
        Ok(())
    }
}

pub(super) fn repository_name(value: &str) -> anyhow::Result<()> {
    let mut parts = value.split('/');
    let owner = parts.next().unwrap_or_default();
    let repository = parts.next().unwrap_or_default();
    if owner.is_empty()
        || repository.is_empty()
        || parts.next().is_some()
        || value.len() > 200
        || value.chars().any(|character| {
            character.is_control()
                || !(character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.'))
                    && character != '/'
        })
    {
        bail!("repository must be an OWNER/NAME on github.com");
    }
    Ok(())
}

fn identifier(kind: &str, value: &str) -> anyhow::Result<()> {
    if value.is_empty()
        || value.len() > 100
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        bail!("{kind} ID {value:?} must contain 1-100 ASCII letters, digits, '.', '_' or '-'");
    }
    Ok(())
}

fn text(kind: &str, value: &str, limit: usize) -> anyhow::Result<()> {
    if value.trim().is_empty()
        || value.chars().count() > limit
        || value.chars().any(char::is_control)
    {
        bail!("{kind} must contain 1-{limit} characters without controls");
    }
    Ok(())
}

fn git_path(kind: &str, value: &str) -> anyhow::Result<()> {
    if value.is_empty()
        || value.len() > 1_000
        || value.starts_with('/')
        || value.contains('\\')
        || value.chars().any(char::is_control)
        || value.split('/').any(|part| matches!(part, "" | "." | ".."))
    {
        bail!("{kind} {value:?} is not an ordinary repository-relative path");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid() -> serde_json::Value {
        serde_json::json!({
            "schema": FORMAT,
            "task": "migration",
            "repository": {"host": "github.com", "full_name": "acme/demo"},
            "milestones": [{
                "id": "expand",
                "purpose": "Add the field.",
                "depends_on": [],
                "github": {"workflow_path": ".github/workflows/check.yml", "event": "push"},
                "criteria": [{
                    "id": "tests", "description": "Tests pass.", "required": true,
                    "job_name": "acceptance / tests"
                }],
                "review": {"required": false, "accepted_source": "none"}
            }]
        })
    }

    #[test]
    fn strict_valid_manifest_is_accepted() {
        Manifest::parse(&serde_json::to_vec(&valid()).unwrap()).unwrap();
    }

    #[test]
    fn unknown_fields_and_cycles_are_rejected() {
        let mut unknown = valid();
        unknown["extra"] = serde_json::json!(true);
        assert!(Manifest::parse(&serde_json::to_vec(&unknown).unwrap()).is_err());

        let mut cyclic = valid();
        let first = &mut cyclic["milestones"][0];
        first["depends_on"] = serde_json::json!(["contract"]);
        cyclic["milestones"].as_array_mut().unwrap().push(serde_json::json!({
            "id": "contract",
            "purpose": "Contract.",
            "depends_on": ["expand"],
            "github": {"workflow_path": ".github/workflows/check.yml", "event": "push"},
            "criteria": [{"id": "tests", "description": "Tests pass.", "required": true, "job_name": "acceptance / contract"}],
            "review": {"required": false, "accepted_source": "none"}
        }));
        let error = Manifest::parse(&serde_json::to_vec(&cyclic).unwrap()).unwrap_err();
        assert!(error.to_string().contains("cycle"), "{error:#}");
    }
}
