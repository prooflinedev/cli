use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::github;
use super::manifest::Milestone;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(super) enum AcceptanceStatus {
    Passed,
    Failed,
    Incomplete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(super) enum CheckStatus {
    Passed,
    Failed,
    Incomplete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(super) enum DependencyStatus {
    Satisfied,
    Missing,
    Rejected,
    Unsatisfied,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(super) enum PolicyStatus {
    Satisfied,
    Unsatisfied,
    Incomplete,
    Rejected,
    Unavailable,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CriterionObservation {
    pub(super) id: String,
    pub(super) description: String,
    pub(super) required: bool,
    pub(super) job_name: String,
    pub(super) status: CheckStatus,
    pub(super) reason: String,
    pub(super) job_id: Option<u64>,
    pub(super) github_status: Option<String>,
    pub(super) github_conclusion: Option<String>,
    pub(super) job_url: Option<String>,
    pub(super) started_at: Option<String>,
    pub(super) completed_at: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AcceptanceEvaluation {
    pub(super) status: AcceptanceStatus,
    pub(super) criteria: Vec<CriterionObservation>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReviewEvaluation {
    pub(super) required: bool,
    pub(super) status: String,
    pub(super) source: String,
    pub(super) reason: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Evaluation {
    pub(super) acceptance: AcceptanceEvaluation,
    pub(super) review: ReviewEvaluation,
    pub(super) dependency_status: DependencyStatus,
    pub(super) policy: PolicyStatus,
    pub(super) reasons: Vec<String>,
}

pub(super) struct Expected<'a> {
    pub(super) repository: &'a str,
    pub(super) head: &'a str,
    pub(super) run_id: u64,
    pub(super) attempt: u64,
}

pub(super) fn evaluate(
    milestone: &Milestone,
    collected: &github::Collected,
    expected: Expected<'_>,
    dependency_status: DependencyStatus,
) -> Result<Evaluation, String> {
    validate_identity(milestone, collected, &expected)?;
    let mut jobs: BTreeMap<&str, Vec<&github::Job>> = BTreeMap::new();
    for job in &collected.jobs {
        jobs.entry(&job.name).or_default().push(job);
    }
    if let Some((name, _)) = jobs.iter().find(|(_, matches)| matches.len() > 1) {
        return Err(format!(
            "GitHub job name {name:?} is ambiguous in the selected workflow attempt"
        ));
    }

    let criteria: Vec<_> = milestone
        .criteria
        .iter()
        .map(|criterion| {
            let job = jobs
                .get(criterion.job_name.as_str())
                .and_then(|matches| matches.first().copied());
            observe(criterion, job)
        })
        .collect();
    let required: Vec<_> = criteria
        .iter()
        .filter(|criterion| criterion.required)
        .collect();
    let acceptance_status = if required
        .iter()
        .any(|criterion| criterion.status == CheckStatus::Failed)
    {
        AcceptanceStatus::Failed
    } else if required
        .iter()
        .any(|criterion| criterion.status == CheckStatus::Incomplete)
    {
        AcceptanceStatus::Incomplete
    } else {
        AcceptanceStatus::Passed
    };
    let review = ReviewEvaluation {
        required: milestone.review.required,
        status: "ABSENT".to_owned(),
        source: "none".to_owned(),
        reason: if milestone.review.required {
            "the milestone requires review evidence, but acceptance-only v1 imports none".to_owned()
        } else {
            "the milestone does not require review evidence".to_owned()
        },
    };
    let mut reasons = Vec::new();
    if acceptance_status == AcceptanceStatus::Failed {
        reasons.push("one or more required acceptance jobs established a failure".to_owned());
    } else if acceptance_status == AcceptanceStatus::Incomplete {
        reasons.push(
            "one or more required acceptance jobs were not successful and complete".to_owned(),
        );
    }
    match dependency_status {
        DependencyStatus::Satisfied => {}
        DependencyStatus::Missing => {
            reasons.push("one or more required dependency records were not supplied".to_owned());
        }
        DependencyStatus::Rejected => {
            reasons.push("one or more dependency records failed identity validation".to_owned());
        }
        DependencyStatus::Unsatisfied => {
            reasons.push("one or more dependency records did not satisfy their policy".to_owned());
        }
    }
    if review.required {
        reasons.push("required review evidence is absent".to_owned());
    }
    let policy = if dependency_status == DependencyStatus::Rejected {
        PolicyStatus::Rejected
    } else if acceptance_status == AcceptanceStatus::Failed
        || dependency_status == DependencyStatus::Unsatisfied
    {
        PolicyStatus::Unsatisfied
    } else if acceptance_status == AcceptanceStatus::Incomplete
        || dependency_status == DependencyStatus::Missing
        || review.required
    {
        PolicyStatus::Incomplete
    } else {
        PolicyStatus::Satisfied
    };
    Ok(Evaluation {
        acceptance: AcceptanceEvaluation {
            status: acceptance_status,
            criteria,
        },
        review,
        dependency_status,
        policy,
        reasons,
    })
}

pub(super) fn without_remote(
    milestone: &Milestone,
    dependency_status: DependencyStatus,
    policy: PolicyStatus,
    reason: String,
) -> Evaluation {
    let criteria = milestone
        .criteria
        .iter()
        .map(|criterion| CriterionObservation {
            id: criterion.id.clone(),
            description: criterion.description.clone(),
            required: criterion.required,
            job_name: criterion.job_name.clone(),
            status: CheckStatus::Incomplete,
            reason: "GitHub job evidence was not accepted for evaluation".to_owned(),
            job_id: None,
            github_status: None,
            github_conclusion: None,
            job_url: None,
            started_at: None,
            completed_at: None,
        })
        .collect();
    Evaluation {
        acceptance: AcceptanceEvaluation {
            status: AcceptanceStatus::Incomplete,
            criteria,
        },
        review: ReviewEvaluation {
            required: milestone.review.required,
            status: "ABSENT".to_owned(),
            source: "none".to_owned(),
            reason: "review imports are outside acceptance-only v1".to_owned(),
        },
        dependency_status,
        policy,
        reasons: vec![reason],
    }
}

fn validate_identity(
    milestone: &Milestone,
    collected: &github::Collected,
    expected: &Expected<'_>,
) -> Result<(), String> {
    let run = &collected.run;
    if run.id != expected.run_id || run.run_attempt != expected.attempt {
        return Err("GitHub run or attempt identity changed during collection".to_owned());
    }
    if !run
        .repository
        .full_name
        .eq_ignore_ascii_case(expected.repository)
    {
        return Err(format!(
            "GitHub run belongs to repository {:?}, not {:?}",
            run.repository.full_name, expected.repository
        ));
    }
    let head_repository = run
        .head_repository
        .as_ref()
        .ok_or_else(|| "GitHub run does not identify its head repository".to_owned())?;
    if run.repository.fork
        || head_repository.id != run.repository.id
        || !head_repository
            .full_name
            .eq_ignore_ascii_case(&run.repository.full_name)
        || head_repository.fork
    {
        return Err("forked GitHub producer runs are unsupported".to_owned());
    }
    if run.event != "push" || run.event != milestone.github.event {
        return Err(format!(
            "GitHub run event {:?} is unsupported; expected push",
            run.event
        ));
    }
    if !run.head_sha.eq_ignore_ascii_case(expected.head) {
        return Err(format!(
            "GitHub run head {} does not match requested commit {}",
            run.head_sha, expected.head
        ));
    }
    if collected.workflow.id != run.workflow_id
        || collected.workflow.path != milestone.github.workflow_path
    {
        return Err(format!(
            "GitHub workflow {:?} does not match manifest path {:?}",
            collected.workflow.path, milestone.github.workflow_path
        ));
    }
    Ok(())
}

fn observe(
    criterion: &super::manifest::Criterion,
    job: Option<&github::Job>,
) -> CriterionObservation {
    let (status, reason) = match job {
        None => (
            CheckStatus::Incomplete,
            "the selected workflow attempt did not contain this job".to_owned(),
        ),
        Some(job) if job.status == "completed" && job.conclusion.as_deref() == Some("success") => (
            CheckStatus::Passed,
            "the job completed successfully".to_owned(),
        ),
        Some(job)
            if job.status == "completed"
                && matches!(job.conclusion.as_deref(), Some("failure" | "timed_out")) =>
        {
            (
                CheckStatus::Failed,
                format!(
                    "the job completed with conclusion {}",
                    job.conclusion.as_deref().unwrap_or("unknown")
                ),
            )
        }
        Some(job) => (
            CheckStatus::Incomplete,
            format!(
                "the job has status {} and conclusion {}",
                job.status,
                job.conclusion.as_deref().unwrap_or("none")
            ),
        ),
    };
    CriterionObservation {
        id: criterion.id.clone(),
        description: criterion.description.clone(),
        required: criterion.required,
        job_name: criterion.job_name.clone(),
        status,
        reason,
        job_id: job.map(|job| job.id),
        github_status: job.map(|job| job.status.clone()),
        github_conclusion: job.and_then(|job| job.conclusion.clone()),
        job_url: github::safe_link(job.and_then(|job| job.html_url.as_deref())),
        started_at: job.and_then(|job| job.started_at.clone()),
        completed_at: job.and_then(|job| job.completed_at.clone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkpoint::manifest::{Criterion, GitHubPolicy, ReviewPolicy};

    fn milestone(required_review: bool) -> Milestone {
        Milestone {
            id: "backfill".to_owned(),
            purpose: "Backfill".to_owned(),
            depends_on: Vec::new(),
            github: GitHubPolicy {
                workflow_path: ".github/workflows/check.yml".to_owned(),
                event: "push".to_owned(),
            },
            criteria: vec![Criterion {
                id: "tests".to_owned(),
                description: "Tests".to_owned(),
                required: true,
                job_name: "acceptance / tests".to_owned(),
            }],
            review: ReviewPolicy {
                required: required_review,
                accepted_source: "none".to_owned(),
            },
        }
    }

    fn collected(conclusion: Option<&str>) -> github::Collected {
        let repository = github::Repository {
            id: 7,
            full_name: "acme/demo".to_owned(),
            fork: false,
        };
        github::Collected {
            run: github::Run {
                id: 10,
                run_attempt: 1,
                workflow_id: 20,
                event: "push".to_owned(),
                head_sha: "a".repeat(40),
                status: "completed".to_owned(),
                conclusion: conclusion.map(str::to_owned),
                html_url: None,
                repository: repository.clone(),
                head_repository: Some(repository),
                created_at: None,
                updated_at: None,
                run_started_at: None,
            },
            workflow: github::Workflow {
                id: 20,
                path: ".github/workflows/check.yml".to_owned(),
                state: "active".to_owned(),
                html_url: None,
            },
            jobs: vec![github::Job {
                id: 30,
                run_id: Some(10),
                run_attempt: Some(1),
                head_sha: Some("a".repeat(40)),
                name: "acceptance / tests".to_owned(),
                status: "completed".to_owned(),
                conclusion: conclusion.map(str::to_owned),
                html_url: None,
                started_at: None,
                completed_at: None,
            }],
        }
    }

    fn expected() -> Expected<'static> {
        Expected {
            repository: "acme/demo",
            head: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            run_id: 10,
            attempt: 1,
        }
    }

    #[test]
    fn known_failure_wins_over_missing_policy_dimensions() {
        let evaluation = evaluate(
            &milestone(true),
            &collected(Some("failure")),
            expected(),
            DependencyStatus::Missing,
        )
        .unwrap();
        assert_eq!(evaluation.acceptance.status, AcceptanceStatus::Failed);
        assert_eq!(evaluation.policy, PolicyStatus::Unsatisfied);
    }

    #[test]
    fn successful_required_jobs_satisfy_acceptance_only_policy() {
        let evaluation = evaluate(
            &milestone(false),
            &collected(Some("success")),
            expected(),
            DependencyStatus::Satisfied,
        )
        .unwrap();
        assert_eq!(evaluation.policy, PolicyStatus::Satisfied);
    }
}
