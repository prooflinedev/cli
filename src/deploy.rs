//! `proofline ci deploy`: waits until Proofline has recorded a named check of
//! the deploys of one commit, then ends by what those checks recorded, so the
//! pipeline decides what follows. A result is "no regression observed", never
//! a claim that the deploy is safe, and anything Proofline did not establish
//! ends as not established.

use std::collections::HashMap;
use std::io::Write;
use std::time::Duration;

use anyhow::bail;
use clap::{Args, ValueEnum};
use uuid::Uuid;

use secrecy::SecretString;

use crate::api::Api;
use crate::github_actions::ProducingRun;
use crate::model::{CommitDeploy, CommitDeployRollback, RollbackDeploy};
use crate::origin::Origin;
use crate::{
    FIRST_POLL_SECONDS, LONGEST_POLL_SECONDS, RepositoryArgs, Verdict, connected_repository,
    github_actions, gitlab_ci, poll_deadline, say, text,
};

pub(crate) const READ_REFUSAL_HELP: &str = "https://proofline.sh/help/ci-deploy-refused-read/";
const SAME_RUN: &str = "Proofline records the landing of a run's deploy only after the run completes. Read it from a separate workflow";
const SELECT_DEPLOY: &str = "Proofline recorded deploys of this commit in more than one Proofline environment. Select the intended deploy with --github-environment, --environment-id, --aws-run, --deployment or --run";

/// How many reads in a row may fail in transport, time out or get a 5xx
/// answer before a wait ends with exit 4. A wait for the day check makes
/// hundreds of reads, and one blip on any of them would otherwise end it
/// (#39591). Five failures on the poll schedule span about five minutes once
/// it reads once a minute.
const FAILED_READS: u32 = 5;

/// One verification read's retry budget: four 30-second requests and up to
/// three 60-second retry pauses. Bound the deadline read even if it needs to
/// refresh credentials.
const FINAL_READ_BUDGET: Duration = Duration::from_secs(5 * 60);

/// Minimum deadline in minutes from the start of `ci deploy` without
/// `--timeout`. The deadline extends to the latest due time among selected
/// deploys whose check can still be recorded.
const DEFAULT_TIMEOUT_MINUTES: u64 = 30;

/// The deploy states this CLI knows. The server may add one in a minor
/// release, and a caller must read one it does not know as not established
/// (#39845).
const KNOWN_STATES: [&str; 9] = [
    "VERIFIED",
    "VERIFIED_UNTIL_SUPERSEDED",
    "SUPERSEDED",
    "INCOMPLETE",
    "UNRECORDED",
    "NOT_YET_DUE",
    "UNVERIFIED",
    "FAILED",
    "INACTIVE",
];

/// Minutes a `workflow_run` reader waits for a deploy of the completed run
/// when that run did not succeed and no selected deploy is recorded. Proofline
/// records a deploy when it admits the GitHub `deployment_status` delivery
/// that its job's end sends, before the run completes and starts the reader,
/// and a queued delivery waits only a Pub/Sub pull; the bound leaves minutes
/// for a backlog.
const UNSUCCESSFUL_RUN_MINUTES: u64 = 5;

#[derive(Debug, Args)]
pub(crate) struct CiDeployArgs {
    /// Full commit SHA the job deployed. Defaults to `COMMIT_SHA`, then the
    /// completed run's head on a `workflow_run` event, then the pull
    /// request's head on a GitHub Actions pull-request event, then
    /// `GITHUB_SHA`.
    #[arg(long, value_name = "SHA")]
    pub(crate) commit: Option<String>,
    /// Only deploys to this GitHub Environment, by the name GitHub gives it.
    // `--environment` is the hidden earlier spelling, kept for existing
    // pipelines.
    #[arg(long, value_name = "NAME", alias = "environment")]
    github_environment: Option<String>,
    /// Only deploys recorded in this Proofline environment: a deploy's
    /// `environment_id` in `--json`, not a GitHub Environment name. A GitHub deployment recorded in two
    /// Proofline environments is a deploy in each, and this tells them apart.
    #[arg(long, value_name = "UUID")]
    environment_id: Option<Uuid>,
    /// Only deploys with this `CodePipeline` execution ID or Amplify job ID.
    /// Proofline records successful `CodePipeline` executions and failed,
    /// stopped or cancelled ones tied to the ECS rollout that served the
    /// commit. A reader inside a still-running execution finds no matching
    /// deploy and waits until its timeout.
    #[arg(long, value_name = "ID")]
    aws_run: Option<String>,
    /// Only deploys of this GitHub deployment task, such as `deploy:web`.
    #[arg(long, value_name = "TASK")]
    task: Option<String>,
    /// Only the deploy that holds this GitHub deployment: the `id` GitHub
    /// returned to the job that created it. Two deployments of one commit,
    /// environment and task outside Actions are two deploys, and this tells
    /// them apart. On a `workflow_run` event, `--deployment` skips the default
    /// run and attempt filters and the shorter wait after an unsuccessful run.
    #[arg(long, value_name = "ID")]
    deployment: Option<i64>,
    /// Only deploys that this GitHub Actions run created. On a `workflow_run`
    /// event it defaults to the completed run when `--deployment` and
    /// `--aws-run` are omitted.
    #[arg(long, value_name = "ID")]
    run: Option<i64>,
    /// Only the deploy of `--run` that holds a deployment of this run attempt.
    /// A deploy that lists no attempts never matches. On a `workflow_run`
    /// event it defaults to the completed run's attempt when `--run` defaults
    /// to the completed run.
    #[arg(long, value_name = "N", requires = "run")]
    attempt: Option<i64>,
    /// The check to wait for. The checks before it count too.
    #[arg(long, value_enum, default_value_t = Until::Landing)]
    until: Until,
    /// Minutes to wait for the check. The default deadline is 30 minutes from
    /// the start, extended to the latest due time among selected deploys whose
    /// check can still be recorded. `--until 1d` needs an explicit value.
    #[arg(long, value_name = "MINUTES")]
    timeout: Option<u64>,
    /// Print the route's response as JSON instead of text.
    #[arg(long)]
    json: bool,
    #[command(flatten)]
    pub(crate) repository: RepositoryArgs,
    /// How the completed run that `--run` defaulted to concluded, from the
    /// `workflow_run` payload.
    #[arg(skip)]
    followed_conclusion: Option<String>,
}

/// The four checks of a deploy, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, ValueEnum)]
enum Until {
    /// The check when the deploy lands.
    Landing,
    /// The check 20 minutes after landing.
    #[value(name = "20m")]
    Minutes20,
    /// The check an hour after landing.
    #[value(name = "1h")]
    Hour1,
    /// The check a day after landing.
    #[value(name = "1d")]
    Day1,
}

impl Until {
    const ALL: [Self; 4] = [Self::Landing, Self::Minutes20, Self::Hour1, Self::Day1];

    /// The checkpoint's name in the API.
    const fn api_name(self) -> &'static str {
        match self {
            Self::Landing => "LANDING",
            Self::Minutes20 => "MINUTES_20",
            Self::Hour1 => "HOUR_1",
            Self::Day1 => "DAY_1",
        }
    }
}

impl CiDeployArgs {
    /// Whether the `workflow_run` payload would supply anything: the commit,
    /// or the run and attempt. A reader that names its commit and `--run`,
    /// `--aws-run` or `--deployment` needs no payload, so one whose event file
    /// stays outside its container still reads.
    pub(crate) fn needs_producing_run(&self, cloud_build: bool) -> bool {
        (self.commit.is_none() && !cloud_build)
            || (self.run.is_none() && self.aws_run.is_none() && self.deployment.is_none())
    }

    /// Defaults to the completed run's commit since a `workflow_run` job's
    /// own `GITHUB_SHA` points to the default branch. The run, attempt and
    /// conclusion apply only when the reader follows the run by default.
    pub(crate) fn follow(&mut self, produced: &ProducingRun, cloud_build: bool) {
        if self.commit.is_none() && !cloud_build {
            self.commit = Some(produced.head_sha.clone());
        }
        if self.run.is_none() && self.aws_run.is_none() && self.deployment.is_none() {
            self.run = Some(produced.id);
            self.attempt = produced.attempt;
            self.followed_conclusion.clone_from(&produced.conclusion);
        }
    }

    /// The conclusion of the followed run when it did not succeed, which
    /// shortens the wait for a deploy to [`UNSUCCESSFUL_RUN_MINUTES`]: a run
    /// that failed at build, was cancelled or skipped its deploy job deploys
    /// nothing. An explicit `--run`, `--deployment` or `--aws-run` keeps the
    /// whole wait, as does a successful run or a payload with no conclusion.
    fn unsuccessful_run(&self) -> Option<&str> {
        self.followed_conclusion
            .as_deref()
            .filter(|conclusion| *conclusion != "success")
    }

    /// A deploying run cannot read its landing until the run finishes.
    pub(crate) fn check_reader_run(&self, reader_run: Option<i64>) -> anyhow::Result<()> {
        if self.run.is_some() && self.run == reader_run {
            bail!("{SAME_RUN}. See {READ_REFUSAL_HELP}");
        }
        Ok(())
    }

    /// The wait in minutes. The day check comes due a day after landing, past
    /// any default a job could mean, so it takes an explicit one, and past
    /// the time most CI jobs may run, so the refusal names the later-run
    /// pattern.
    pub(crate) fn timeout_minutes(&self) -> anyhow::Result<u64> {
        match (self.timeout, self.until) {
            (Some(minutes), _) => Ok(minutes),
            (None, Until::Day1) => bail!(
                "--until 1d waits for the check a day after landing; name how long to wait with --timeout MINUTES, such as --timeout 1560. A CI job is usually stopped before that check is due, so read it from a later run: https://proofline.sh/help/ci-deploy-later-check/"
            ),
            (None, _) => Ok(DEFAULT_TIMEOUT_MINUTES),
        }
    }

    /// Whether to extend the default 30-minute deadline to the latest due time
    /// among selected deploys whose landing, 20-minute or hour check can still
    /// be recorded. A landing check that reads the runtime a second time comes
    /// due 75 minutes after landing, and later while the deploy's run still has
    /// jobs pending.
    fn waits_until_due(&self) -> bool {
        self.timeout.is_none()
            && matches!(self.until, Until::Landing | Until::Minutes20 | Until::Hour1)
    }

    /// A task can run in several environments. It is not a target selector.
    fn has_target_selector(&self) -> bool {
        self.github_environment.is_some()
            || self.environment_id.is_some()
            || self.aws_run.is_some()
            || self.deployment.is_some()
            || self.run.is_some()
    }

    fn selects(&self, deploy: &CommitDeploy) -> bool {
        let matches = |wanted: Option<&str>, value: Option<&str>| {
            wanted.is_none_or(|wanted| value == Some(wanted))
        };
        self.environment_id
            .is_none_or(|id| deploy.environment_id == id)
            && matches(self.aws_run.as_deref(), deploy.aws_run_id.as_deref())
            && matches(
                self.github_environment.as_deref(),
                deploy.github_environment.as_deref(),
            )
            && matches(self.task.as_deref(), deploy.deployment_task.as_deref())
            && self
                .deployment
                .is_none_or(|id| deploy.github_deployment_ids.contains(&id))
            && self
                .run
                .is_none_or(|run| deploy.workflow_run_id == Some(run))
            && self
                .attempt
                .is_none_or(|attempt| deploy.workflow_run_attempts.contains(&attempt))
    }
}

/// What one deploy's checks through `--until` say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reading {
    /// The deploy failed or a check recorded `REGRESSED`.
    Regressed,
    /// The named check is not recorded yet.
    Waiting,
    /// A check through the named one recorded `SUPERSEDED`: a later deploy
    /// replaced this one, and its verification records no check after that.
    Superseded,
    /// The deploy has no verification, as when it landed while deploy checks
    /// were off, so no check of it will be recorded.
    Unverified,
    /// The deploy never landed: its GitHub deployments only went inactive, as
    /// when its job was cancelled, so no check of it will be recorded.
    Inactive,
    /// The deploy's verification ended without recording the named check,
    /// so it never will. A running verification's overdue check still waits.
    Ended,
    /// A check through the named one is not `HEALTHY`, or the deploy names a
    /// gap.
    NotEstablished,
    /// The named check is recorded, but the deploy reads a state this CLI
    /// does not know, so its checks are not read as no regression.
    UnknownState,
    /// Every check through the named one recorded `HEALTHY` and the deploy
    /// names no gap.
    NoRegression,
}

/// Older servers report only the deploy-wide gaps. Use them for a checkpoint
/// when its own gap field is absent.
fn result_and_gaps(deploy: &CommitDeploy, at: Until) -> (Option<&str>, &[String]) {
    let check = deploy
        .checkpoints
        .iter()
        .find(|check| check.checkpoint == at.api_name());
    (
        check.and_then(|check| check.result.as_deref()),
        check
            .and_then(|check| check.gaps.as_deref())
            .unwrap_or(&deploy.gaps),
    )
}

/// A failure or recorded regression decides first. A deploy that can no
/// longer record the named check, because it never landed, a later deploy
/// replaced it before then, it has no verification or its verification ended
/// without it, ends the wait for it. Otherwise every check through the
/// requested checkpoint must be healthy and gap-free, and the deploy's state
/// one the CLI knows: a state a newer server added may mean what no check here
/// shows. A known state with a later check still to come, or a later one that
/// did not record `HEALTHY`, leaves the requested check to be read on its own.
fn judge(deploy: &CommitDeploy, until: Until) -> Reading {
    let regressed = deploy
        .checkpoints
        .iter()
        .any(|recorded| recorded.result.as_deref() == Some("REGRESSED"));
    if deploy.state == "FAILED" || deploy.regressed || regressed {
        return Reading::Regressed;
    }
    if deploy.state == "UNVERIFIED" {
        return Reading::Unverified;
    }
    if deploy.state == "INACTIVE" {
        return Reading::Inactive;
    }
    let through = || {
        Until::ALL
            .into_iter()
            .filter(move |checkpoint| *checkpoint <= until)
    };
    if through().any(|checkpoint| result_and_gaps(deploy, checkpoint).0 == Some("SUPERSEDED")) {
        return Reading::Superseded;
    }
    if result_and_gaps(deploy, until).0.is_none() {
        return if deploy.verification_ended {
            Reading::Ended
        } else {
            Reading::Waiting
        };
    }
    if !KNOWN_STATES.contains(&deploy.state.as_str()) {
        return Reading::UnknownState;
    }
    let healthy = through()
        .all(|checkpoint| matches!(result_and_gaps(deploy, checkpoint), (Some("HEALTHY"), [])));
    if healthy {
        Reading::NoRegression
    } else {
        Reading::NotEstablished
    }
}

/// How the wait ends for the selected deploys' readings, or `None` while it
/// should read again. A regression ends it at once, since nothing later can
/// undo it. Otherwise it waits until every selected deploy recorded the named
/// check; at the deadline a check still missing, or no selected deploy at
/// all, is not established.
fn conclude(readings: &[Reading], deadline_passed: bool) -> Option<Verdict> {
    if readings.contains(&Reading::Regressed) {
        return Some(Verdict::Regressed);
    }
    if readings.is_empty() || readings.contains(&Reading::Waiting) {
        return deadline_passed.then_some(Verdict::NotComplete);
    }
    if readings
        .iter()
        .all(|reading| *reading == Reading::NoRegression)
    {
        Some(Verdict::Done)
    } else {
        Some(Verdict::NotComplete)
    }
}

/// The credential a `ci deploy` job reads deploys with.
#[derive(Debug)]
pub(crate) enum JobCredential {
    /// `PROOFLINE_TOKEN`, or outside a CI job that signs tokens, the stored
    /// login.
    Stored(Option<SecretString>),
    /// The ID token a GitLab CI job declares for this origin.
    GitLab(gitlab_ci::Issuer),
    /// The OIDC token GitHub Actions issues the job.
    GitHubActions(github_actions::Issuer),
}

impl JobCredential {
    /// `token` when one is set, else the token the CI job signs: a GitLab
    /// job's ID token, read through `variable` and refused with the entry to
    /// add when absent, or a GitHub Actions job's OIDC token.
    pub(crate) fn choose(
        token: Option<SecretString>,
        origin: &Origin,
        github: Option<github_actions::Issuer>,
        variable: impl Fn(&str) -> Option<String>,
    ) -> anyhow::Result<Self> {
        if token.is_some() {
            return Ok(Self::Stored(token));
        }
        if let Some(issuer) = gitlab_ci::Issuer::from_job(origin, variable)? {
            return Ok(Self::GitLab(issuer));
        }
        Ok(github.map_or(Self::Stored(None), Self::GitHubActions))
    }
}

/// Waits for the deploys of `commit` that `args` selects to record the
/// `--until` check, prints them and returns how the job ends.
pub(crate) async fn wait(
    api: &Api,
    args: &CiDeployArgs,
    commit: &str,
    reader_run: Option<i64>,
) -> anyhow::Result<Verdict> {
    wait_with_output(api, args, commit, reader_run, &mut std::io::stdout()).await
}

async fn wait_with_output(
    api: &Api,
    args: &CiDeployArgs,
    commit: &str,
    reader_run: Option<i64>,
    stdout: &mut impl Write,
) -> anyhow::Result<Verdict> {
    let started = tokio::time::Instant::now();
    let started_unix = i64::try_from(crate::device::now()).unwrap_or(i64::MAX);
    let timeout_minutes = args.timeout_minutes()?;
    let one_read = timeout_minutes == 0;
    let initial_deadline = poll_deadline(timeout_minutes)?;
    let unsuccessful = match args.unsuccessful_run() {
        Some(conclusion) => Some((conclusion, poll_deadline(UNSUCCESSFUL_RUN_MINUTES)?)),
        None => None,
    };
    let (name, repository_id) = connected_repository(api, &args.repository).await?;
    let checkpoint = args.until.api_name();
    let mut delay = FIRST_POLL_SECONDS;
    let mut ends_at = initial_deadline;
    let mut last = None;
    let mut failures = 0;
    let mut next_poll: Option<String> = None;
    loop {
        let after_pause = if let Some(progress) = next_poll.take() {
            delay = pause(delay, ends_at, &progress).await;
            true
        } else {
            false
        };
        let now = tokio::time::Instant::now();
        let final_read = after_pause && now >= ends_at;
        let read_deadline = if final_read {
            ends_at + FINAL_READ_BUDGET
        } else {
            ends_at
        };
        let read = api.commit_deploy_verifications(repository_id, commit);
        let response = if one_read {
            Some(read.await)
        } else if now >= read_deadline {
            None
        } else {
            match tokio::time::timeout_at(read_deadline, read).await {
                Ok(response) if tokio::time::Instant::now() < read_deadline => Some(response),
                Ok(_) | Err(_) => None,
            }
        };
        let timed_out = response.is_none();
        match response {
            Some(Ok(read)) => {
                last = Some(read);
                failures = 0;
            }
            Some(Err(error)) => {
                if last.is_none() {
                    return Err(error.into());
                }
                failures += 1;
                if !error.transient() || failures >= FAILED_READS {
                    let error = anyhow::Error::from(error);
                    return Err(if failures > 1 {
                        error.context(format!("{failures} reads in a row failed"))
                    } else {
                        error
                    });
                }
                if !final_read {
                    next_poll = Some(format!(
                        "Reading the deploys of {name} at {commit} failed: {error}"
                    ));
                    continue;
                }
            }
            None => {}
        }
        let Some((raw, read)) = last.as_ref() else {
            say(&format!(
                "Proofline did not answer a verification read for {name} at {commit} within {timeout_minutes} minutes. The result is not established."
            ));
            return Ok(Verdict::NotComplete);
        };
        let selected: Vec<&CommitDeploy> = read
            .deploys
            .iter()
            .filter(|deploy| args.selects(deploy))
            .collect();
        let readings: Vec<Reading> = selected
            .iter()
            .map(|deploy| judge(deploy, args.until))
            .collect();
        let deadline = if args.waits_until_due() {
            let pending = selected
                .iter()
                .zip(&readings)
                .filter_map(|(&deploy, &reading)| (reading == Reading::Waiting).then_some(deploy));
            initial_deadline.max(latest_due(pending, args.until, started, started_unix))
        } else {
            initial_deadline
        };
        // An unsuccessful run's wait for its first selected deploy is short;
        // once one is recorded, the wait for its check is today's.
        let ended_run = unsuccessful
            .filter(|_| selected.is_empty())
            .map(|(conclusion, short)| (conclusion, deadline.min(short)));
        ends_at = ended_run.map_or(deadline, |(_, short)| short);
        let now = tokio::time::Instant::now();
        let verdict = conclude(&readings, one_read || timed_out || now >= ends_at);
        if verdict != Some(Verdict::Regressed)
            && !args.has_target_selector()
            && let Some(first) = selected.first()
            && selected
                .iter()
                .skip(1)
                .any(|deploy| deploy.environment_id != first.environment_id)
        {
            bail!("{SELECT_DEPLOY}. See {READ_REFUSAL_HELP}");
        }
        if let Some(id) = reader_run
            && verdict != Some(Verdict::Regressed)
            && selected.iter().zip(&readings).any(|(deploy, reading)| {
                deploy.workflow_run_id == Some(id) && *reading == Reading::Waiting
            })
        {
            bail!("{SAME_RUN}. See {READ_REFUSAL_HELP}");
        }
        if let Some(verdict) = verdict {
            if args.json {
                writeln!(stdout, "{}", serde_json::to_string_pretty(raw)?)?;
            } else {
                for (deploy, label) in selected.iter().zip(deploy_labels(selected.iter().copied()))
                {
                    write_lines(stdout, deploy, args.until, &label)?;
                }
            }
            let judged: Vec<(&CommitDeploy, Reading)> = selected
                .iter()
                .copied()
                .zip(readings.iter().copied())
                .collect();
            let waited = ends_at
                .saturating_duration_since(started)
                .as_secs()
                .div_ceil(60);
            let ended = match (ended_run, args.run) {
                (Some((conclusion, _)), Some(run)) => {
                    no_deploy_from_run(run, conclusion, &name, commit, waited)
                }
                _ => ending(
                    verdict,
                    &judged,
                    read.deploys.len(),
                    &name,
                    commit,
                    checkpoint,
                    waited,
                ),
            };
            if args.aws_run.is_some() && selected.is_empty() {
                say(
                    "Proofline records successful CodePipeline executions and failed, stopped \
                     or cancelled ones tied to the ECS rollout that served the commit. A reader \
                     inside a still-running execution finds no matching deploy and waits until \
                     its timeout. Read the checks from a later pipeline.",
                );
            }
            if let Some(note) = private_beta_note(&readings, &read.deploys) {
                say(&note);
            }
            say(&ended);
            return Ok(verdict);
        }
        next_poll = Some(if selected.is_empty() {
            format!("No deploy of {name} at {commit} that this job selects is recorded yet")
        } else {
            format!(
                "Waiting for the {checkpoint} check of {} of {name} at {commit}",
                count(selected.len())
            )
        });
    }
}

/// Announces and waits for the next poll, then returns the next delay.
async fn pause(delay: u64, deadline: tokio::time::Instant, progress: &str) -> u64 {
    let next = tokio::time::Instant::now() + Duration::from_secs(delay);
    if next >= deadline {
        say(&format!("{progress}; checking again at the deadline."));
    } else {
        say(&format!("{progress}; checking again in {delay} seconds."));
    }
    tokio::time::sleep_until(deadline.min(next)).await;
    (delay * 2).min(LONGEST_POLL_SECONDS)
}

/// When the latest pending `until` check is due, on the clock the wait
/// sleeps on, counted from the wait's start at `started_unix`
/// seconds: `started` for a check due before then or a time that does not
/// parse.
fn latest_due<'a>(
    pending: impl Iterator<Item = &'a CommitDeploy>,
    until: Until,
    started: tokio::time::Instant,
    started_unix: i64,
) -> tokio::time::Instant {
    let seconds = pending
        .flat_map(|deploy| &deploy.checkpoints)
        .filter(|check| check.checkpoint == until.api_name())
        .filter_map(|check| github_actions::unix_seconds(&check.due_at))
        .map(|due| u64::try_from(due.saturating_sub(started_unix)).unwrap_or(0))
        .max()
        .unwrap_or(0);
    started
        .checked_add(Duration::from_secs(seconds))
        .unwrap_or(started)
}

fn count(deploys: usize) -> String {
    if deploys == 1 {
        "1 deploy".to_owned()
    } else {
        format!("{deploys} deploys")
    }
}

/// The deploy's environment, task, run and attempts, as its lines start.
fn label(deploy: &CommitDeploy) -> String {
    if let (Some(provider), Some(run)) = (&deploy.aws_provider, &deploy.aws_run_id) {
        let name = match provider.as_str() {
            "AWS_CODEPIPELINE" => "CodePipeline",
            "AWS_AMPLIFY" => "Amplify",
            other => other,
        };
        return format!("{} run {}", text::one_line(name), text::one_line(run));
    }
    let mut label = vec![
        deploy
            .github_environment
            .as_deref()
            .map_or_else(|| "(no GitHub Environment)".to_owned(), text::one_line),
    ];
    if let Some(task) = &deploy.deployment_task {
        label.push(text::one_line(task));
    }
    if let Some(run) = deploy.workflow_run_id {
        label.push(format!("run {run}"));
    }
    if !deploy.workflow_run_attempts.is_empty() {
        let attempts: Vec<String> = deploy
            .workflow_run_attempts
            .iter()
            .map(i64::to_string)
            .collect();
        label.push(format!("attempt {}", attempts.join(",")));
    }
    label.join(" ")
}

/// Keep the usual label unless another selected deploy would print it too.
/// A copy in another Proofline environment keeps its own environment ID.
/// Deploys in the same environment use their GitHub deployment IDs, such as
/// standalone deployments or pre-grouping Actions jobs of one run, attempt and
/// task, and otherwise their deploy page, such as Amplify jobs that reuse a job
/// ID across branches. A deploy with neither keeps its label.
fn deploy_labels<'a>(deploys: impl Iterator<Item = &'a CommitDeploy> + Clone) -> Vec<String> {
    let bases: Vec<String> = deploys.clone().map(label).collect();
    let mut groups = HashMap::<&str, HashMap<Uuid, usize>>::new();
    for (deploy, base) in deploys.clone().zip(&bases) {
        *groups
            .entry(base.as_str())
            .or_default()
            .entry(deploy.environment_id)
            .or_default() += 1;
    }
    deploys
        .zip(&bases)
        .map(|(deploy, base)| {
            let environments = &groups[base.as_str()];
            let label = if environments.len() > 1 {
                format!("{base} [Proofline environment {}]", deploy.environment_id)
            } else {
                base.clone()
            };
            if environments[&deploy.environment_id] < 2 {
                return label;
            }
            if !deploy.github_deployment_ids.is_empty() {
                let ids: Vec<String> = deploy
                    .github_deployment_ids
                    .iter()
                    .map(i64::to_string)
                    .collect();
                format!("{label} [GitHub deployment {}]", ids.join(","))
            } else if let Some(page) = &deploy.deploy_url {
                format!("{label} [deploy {}]", text::one_line(page))
            } else {
                label
            }
        })
        .collect()
}

/// The later checkpoints than `until` that recorded `REGRESSED`. Any of them
/// already decides the wait, so the lines and the ending name them.
fn later_regressions(deploy: &CommitDeploy, until: Until) -> impl Iterator<Item = Until> + '_ {
    Until::ALL.into_iter().filter(move |checkpoint| {
        *checkpoint > until && result_and_gaps(deploy, *checkpoint).0 == Some("REGRESSED")
    })
}

/// One line for each check of `deploy` through `until`, and for each later
/// check that recorded `REGRESSED`: the deploy, the checkpoint, its result and
/// gap codes, and the deploy's page. A rollback first gets one line naming the
/// page of the deploy it restores, when the read names one, and of each deploy
/// it rolls back. A deploy whose newest check found an earlier deploy serving
/// again first gets a `rolled back` line. A regressed deploy rolled back by a
/// later rollback deploy first gets a `rolled back by` line naming that
/// rollback deploy by its page, or by its landing time when no page is
/// returned. None changes a result.
fn write_lines(
    out: &mut impl Write,
    deploy: &CommitDeploy,
    until: Until,
    label: &str,
) -> std::io::Result<()> {
    let page = deploy
        .deploy_url
        .as_deref()
        .map_or_else(String::new, |url| format!("; {}", text::one_line(url)));
    let state = text::one_line(&deploy.state);
    if let Some(rollback) = &deploy.rollback {
        writeln!(out, "{label}: {}", rollback_line(rollback))?;
    }
    if deploy.rolled_back {
        writeln!(
            out,
            "{label}: rolled back; the newest check found an earlier deploy serving again"
        )?;
    }
    if let Some(by) = &deploy.rolled_back_by {
        writeln!(
            out,
            "{label}: rolled back by the deploy of {}",
            rollback_target(by)
        )?;
    }
    let printed = Until::ALL
        .into_iter()
        .filter(|checkpoint| *checkpoint <= until)
        .chain(later_regressions(deploy, until));
    for checkpoint in printed {
        let (result, gaps) = result_and_gaps(deploy, checkpoint);
        let result = result.map_or_else(|| "NOT_RECORDED".to_owned(), text::one_line);
        let gaps = if gaps.is_empty() {
            "none".to_owned()
        } else {
            gaps.iter()
                .map(|gap| text::one_line(gap))
                .collect::<Vec<_>>()
                .join(",")
        };
        writeln!(
            out,
            "{label}: {} {result}; state {state}; gaps {gaps}{page}",
            checkpoint.api_name(),
        )?;
    }
    Ok(())
}

/// One rollback target, named by its page when available, else its landing.
fn rollback_target(deploy: &RollbackDeploy) -> String {
    deploy
        .deploy_url
        .as_deref()
        .filter(|value| !value.is_empty())
        .or_else(|| {
            deploy
                .landed_at
                .as_deref()
                .filter(|value| !value.is_empty())
        })
        .map_or_else(|| "(no page)".to_owned(), text::one_line)
}

/// `rollback; restores PAGE; rolls back PAGE, PAGE`, each deploy named by its
/// page, else by its landing.
fn rollback_line(rollback: &CommitDeployRollback) -> String {
    let mut parts = vec!["rollback".to_owned()];
    if let Some(restores) = &rollback.restores {
        parts.push(format!("restores {}", rollback_target(restores)));
    }
    if !rollback.rolls_back.is_empty() {
        let rolled_back: Vec<String> = rollback.rolls_back.iter().map(rollback_target).collect();
        parts.push(format!("rolls back {}", rolled_back.join(", ")));
    }
    parts.join("; ")
}

/// The line the job ends with. A deploy that never landed, was replaced before
/// the check, has no checks, or ended its checks without the named one keeps
/// its reason and page even if another deploy is still waiting at the timeout.
fn ending(
    verdict: Verdict,
    judged: &[(&CommitDeploy, Reading)],
    recorded: usize,
    name: &str,
    commit: &str,
    checkpoint: &str,
    minutes: u64,
) -> String {
    let readings: Vec<Reading> = judged.iter().map(|(_, reading)| *reading).collect();
    match verdict {
        Verdict::Done => format!("No regression observed at {checkpoint}."),
        Verdict::Regressed => format!(
            "A deploy of {name} at {commit} failed or recorded REGRESSED: {}.",
            causes(judged)
        ),
        _ if readings.is_empty() && recorded > 0 => format!(
            "Proofline recorded {} of {name} at {commit}, and none matches --environment-id, --aws-run, --github-environment, --task, --deployment, --run or --attempt after {minutes} minutes. The result is not established.",
            count(recorded)
        ),
        _ if readings.is_empty() => format!(
            "No deploy of {name} at {commit} was recorded after {minutes} minutes. The result is not established."
        ),
        _ if readings.contains(&Reading::Waiting) => {
            let mut line =
                format!("The {checkpoint} check was not recorded after {minutes} minutes. ");
            let reasons = terminal_reasons(judged);
            if !reasons.is_empty() {
                line.push_str(&reasons);
                line.push(' ');
            }
            line.push_str("The result is not established.");
            line
        }
        _ if readings.contains(&Reading::UnknownState) => format!(
            "A deploy of {name} at {commit} reads a state this version of the CLI does not know: {}. Its checks are not read as no regression until the CLI is updated. The result is not established.",
            unknown_states(judged)
        ),
        _ if only(&readings, Reading::Inactive) => format!(
            "The {checkpoint} check will not be recorded, because {} of {name} at {commit} never landed{}. The result is not established.",
            this(&readings, Reading::Inactive),
            pages(judged, Reading::Inactive)
        ),
        _ if only(&readings, Reading::Superseded) => format!(
            "A later deploy replaced {} of {name} at {commit} before the {checkpoint} check, so that check will not be recorded{}. The result is not established.",
            this(&readings, Reading::Superseded),
            pages(judged, Reading::Superseded)
        ),
        _ if only(&readings, Reading::Ended) => format!(
            "Verify stopped checking {} of {name} at {commit} before the {checkpoint} check, so that check will not be recorded{}. The result is not established.",
            this(&readings, Reading::Ended),
            pages(judged, Reading::Ended)
        ),
        _ if only(&readings, Reading::Unverified) => format!(
            "Proofline has no Verify result for {} of {name} at {commit}, as when Verify was off at its landing{}. The result is not established.",
            this(&readings, Reading::Unverified),
            pages(judged, Reading::Unverified)
        ),
        _ if readings
            .iter()
            .all(|reading| *reading == Reading::NoRegression || TERMINAL.contains(reading)) =>
        {
            let deploys = readings
                .iter()
                .filter(|reading| TERMINAL.contains(reading))
                .count();
            format!(
                "The {checkpoint} check will not be recorded for {} of {name} at {commit}. {} The result is not established.",
                count(deploys),
                terminal_reasons(judged)
            )
        }
        _ => format!(
            "A check through {checkpoint} did not record HEALTHY, or a deploy names a gap. The result is not established."
        ),
    }
}

/// Whether a deploy holds recorded verification evidence (at least one
/// checkpoint recorded a result).
fn has_recorded_verification(deploy: &CommitDeploy) -> bool {
    deploy
        .checkpoints
        .iter()
        .any(|check| check.result.is_some())
}

/// The private beta line, for a commit read where verification evidence is
/// absent: either a selected deploy has no checks (`UNVERIFIED`), or no deploy
/// matched and none of the commit's recorded deploys holds a recorded
/// checkpoint. The response does not say why it has none, so the line names
/// the private beta conditionally as one cause. When another deploy on the
/// commit already has recorded verification and the job's filters excluded it,
/// omitting the note avoids suggesting that joining the beta can fix a
/// selector mismatch.
fn private_beta_note(readings: &[Reading], deploys: &[CommitDeploy]) -> Option<String> {
    let absent = if readings.is_empty() {
        !deploys.iter().any(has_recorded_verification)
    } else {
        readings.contains(&Reading::Unverified)
    };
    absent.then(|| {
        format!(
            "Verify is in private beta. If this organization has not joined it, {}",
            crate::api::private_beta_request_for("Verify")
        )
    })
}

/// The readings of a deploy that can no longer record the named check.
const TERMINAL: [Reading; 4] = [
    Reading::Superseded,
    Reading::Inactive,
    Reading::Ended,
    Reading::Unverified,
];

/// One sentence for each terminal reason among `judged`, naming how many
/// deploys it holds and their pages.
fn terminal_reasons(judged: &[(&CommitDeploy, Reading)]) -> String {
    let readings: Vec<Reading> = judged.iter().map(|(_, reading)| *reading).collect();
    TERMINAL
        .into_iter()
        .filter(|reason| readings.contains(reason))
        .map(|reason| {
            let these = this(&readings, reason);
            let pages = pages(judged, reason);
            match reason {
                Reading::Superseded => {
                    format!("A later deploy replaced {these} before the check{pages}.")
                }
                Reading::Inactive => {
                    let these = these.replacen("the", "The", 1);
                    format!("{these} never landed{pages}.")
                }
                Reading::Ended => {
                    format!("Verify stopped checking {these} before the check{pages}.")
                }
                _ => format!("Proofline has no Verify result for {these}{pages}."),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// The line an unsuccessful run's reader ends with when the run recorded no
/// deploy that the job selects.
fn no_deploy_from_run(
    run: i64,
    conclusion: &str,
    name: &str,
    commit: &str,
    minutes: u64,
) -> String {
    format!(
        "Run {run} concluded {} and recorded no deploy of {name} at {commit} that this job selects; Proofline waited {minutes} minutes for one. The result is not established.",
        text::one_line(conclusion)
    )
}

/// Each regressed deploy and what decided it: its failure, and every
/// checkpoint that recorded `REGRESSED`, the later ones than `--until` too,
/// so a reader finds the cause without opening each deploy's page.
fn causes(judged: &[(&CommitDeploy, Reading)]) -> String {
    let labels = deploy_labels(judged.iter().map(|(deploy, _)| *deploy));
    judged
        .iter()
        .zip(labels)
        .filter(|((_, reading), _)| *reading == Reading::Regressed)
        .map(|((deploy, _), label)| {
            let regressed: Vec<&str> = Until::ALL
                .into_iter()
                .filter(|checkpoint| result_and_gaps(deploy, *checkpoint).0 == Some("REGRESSED"))
                .map(Until::api_name)
                .collect();
            let cause = match (deploy.state == "FAILED", regressed.is_empty()) {
                (true, true) => "failed".to_owned(),
                (true, false) => {
                    format!("failed and recorded REGRESSED at {}", regressed.join(", "))
                }
                (false, false) => format!("recorded REGRESSED at {}", regressed.join(", ")),
                (false, true) => "recorded REGRESSED".to_owned(),
            };
            format!("{label} {cause}")
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// Each deploy that reads a state the CLI does not know, by its label and
/// that state.
fn unknown_states(judged: &[(&CommitDeploy, Reading)]) -> String {
    let labels = deploy_labels(judged.iter().map(|(deploy, _)| *deploy));
    judged
        .iter()
        .zip(labels)
        .filter(|((_, reading), _)| *reading == Reading::UnknownState)
        .map(|((deploy, _), label)| format!("{label} reads {}", text::one_line(&deploy.state)))
        .collect::<Vec<_>>()
        .join("; ")
}

/// Whether every reading that is not `NoRegression` is `reason`.
fn only(readings: &[Reading], reason: Reading) -> bool {
    readings
        .iter()
        .filter(|reading| **reading != Reading::NoRegression)
        .all(|reading| *reading == reason)
}

/// "the deploy" or "N deploys" for the readings that are `reason`.
fn this(readings: &[Reading], reason: Reading) -> String {
    match readings
        .iter()
        .filter(|reading| **reading == reason)
        .count()
    {
        1 => "the deploy".to_owned(),
        deploys => format!("{deploys} deploys"),
    }
}

/// `: PAGE, PAGE` for the deploys whose reading is `reason` and that have a
/// page, or nothing when none has one.
fn pages(judged: &[(&CommitDeploy, Reading)], reason: Reading) -> String {
    let pages: Vec<String> = judged
        .iter()
        .filter(|(_, reading)| *reading == reason)
        .filter_map(|(deploy, _)| deploy.deploy_url.as_deref())
        .map(text::one_line)
        .collect();
    if pages.is_empty() {
        String::new()
    } else {
        format!(": {}", pages.join(", "))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::response::IntoResponse;
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use clap::Parser as _;
    use serde_json::{Value, json};

    use super::*;
    use crate::api::Http;
    use crate::{CiCommand, Cli, Command, ci_commit, unavailable};

    const ORG: &str = "0190f3a0-0000-7000-8000-000000000001";
    const REPOSITORY: &str = "0190f3a0-0000-7000-8000-0000000000f0";
    const COMMIT: &str = "89abcdef0123456789abcdef0123456789abcdef";

    fn write_single_deploy(
        out: &mut Vec<u8>,
        deploy: &CommitDeploy,
        until: Until,
    ) -> std::io::Result<()> {
        write_lines(out, deploy, until, &label(deploy))
    }

    fn args(flags: &[&str]) -> CiDeployArgs {
        let mut line = vec!["proofline", "ci", "deploy", "--repo", "acme/app"];
        line.extend_from_slice(flags);
        match Cli::try_parse_from(line).unwrap().command {
            Command::Ci(CiCommand::Deploy(args)) => args,
            other => panic!("{other:?}"),
        }
    }

    /// A deploy of one task in run 7 whose checks recorded `results` in
    /// order, the rest not yet.
    fn deploy(task: &str, attempts: &[i64], results: &[&str], gaps: &[&str]) -> Value {
        let checkpoints: Vec<Value> = Until::ALL
            .iter()
            .enumerate()
            .map(|(index, checkpoint)| {
                json!({
                    "checkpoint": checkpoint.api_name(),
                    "result": results.get(index),
                    "due_at": "2026-11-21T00:00:00Z",
                })
            })
            .collect();
        json!({
            "environment_id": "0190f3a0-0000-7000-8000-0000000000e0",
            "github_environment": "production",
            "deployment_task": task,
            "workflow_run_id": 7,
            "workflow_run_attempt": attempts.first(),
            "workflow_run_attempts": attempts,
            "state": "NOT_YET_DUE",
            "regressed": results.contains(&"REGRESSED"),
            "checkpoints": checkpoints,
            "gaps": gaps,
            "deploy_url": "https://console.proofline.example/deploys/1",
        })
    }

    fn recorded(deploys: &[Value]) -> (u16, Value) {
        (
            200,
            json!({ "recorded": !deploys.is_empty(), "deploys": deploys }),
        )
    }

    /// Serves the repository and, on each read of the commit's deploys, the
    /// next of `answers`, repeating the last. Returns the routes and a count
    /// of the reads.
    fn console(answers: Vec<(u16, Value)>, last_delay: Duration) -> (Router, Arc<Mutex<usize>>) {
        let reads = Arc::new(Mutex::new(0_usize));
        let counted = Arc::clone(&reads);
        let app = Router::new()
            .route(
                &format!("/api/v1/organizations/{ORG}/repository-names"),
                get(|| async {
                    Json(json!({ "repositories": [{ "id": REPOSITORY, "full_name": "acme/app" }] }))
                }),
            )
            .route(
                &format!(
                    "/api/v1/organizations/{ORG}/repositories/{REPOSITORY}/commits/{COMMIT}/deploy-verifications"
                ),
                get(move || {
                    let counted = Arc::clone(&counted);
                    let answers = answers.clone();
                    async move {
                        let index = {
                            let mut reads = counted.lock().unwrap();
                            *reads += 1;
                            *reads - 1
                        };
                        if index >= answers.len() - 1 && !last_delay.is_zero() {
                            tokio::time::sleep(last_delay).await;
                        }
                        let (status, body) = answers[index.min(answers.len() - 1)].clone();
                        let status = axum::http::StatusCode::from_u16(status).unwrap();
                        (status, Json(body)).into_response()
                    }
                }),
            );
        (app, reads)
    }

    async fn serve(app: Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        origin
    }

    fn tick_clock() -> tokio::task::JoinHandle<()> {
        // A paused clock jumps to the next timer whenever the runtime waits,
        // even on a loopback socket about to answer. Bound each jump.
        tokio::spawn(async {
            for _ in 0..10_000_000 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
    }

    /// Runs `ci deploy` with `flags` against a console that answers as
    /// `answers` say, on a paused clock. Returns the result, the reads and
    /// how long the wait took on that clock.
    async fn run(
        reader_run: Option<i64>,
        flags: &[&str],
        answers: Vec<(u16, Value)>,
    ) -> (anyhow::Result<Verdict>, usize, Duration) {
        run_args(reader_run, &args(flags), answers).await
    }

    /// [`run`] with `args` already built, as when they follow a payload.
    async fn run_args(
        reader_run: Option<i64>,
        args: &CiDeployArgs,
        answers: Vec<(u16, Value)>,
    ) -> (anyhow::Result<Verdict>, usize, Duration) {
        let (verdict, reads, took, _) =
            run_args_with_delay(reader_run, args, answers, Duration::ZERO).await;
        (verdict, reads, took)
    }

    async fn run_args_with_delay(
        reader_run: Option<i64>,
        args: &CiDeployArgs,
        answers: Vec<(u16, Value)>,
        last_delay: Duration,
    ) -> (anyhow::Result<Verdict>, usize, Duration, Vec<u8>) {
        let ticker = tick_clock();
        let (app, reads) = console(answers, last_delay);
        let origin = serve(app).await;
        let http = Http::new(Origin::parse(&origin).unwrap()).unwrap();
        let organization: Uuid = ORG.parse().unwrap();
        let api = Api::new(http, SecretString::from("plp_stored"), organization);
        let started = tokio::time::Instant::now();
        let mut stdout = Vec::new();
        let verdict = wait_with_output(&api, args, COMMIT, reader_run, &mut stdout).await;
        let took = started.elapsed();
        ticker.abort();
        let reads = *reads.lock().unwrap();
        (verdict, reads, took, stdout)
    }

    /// Starts with a lease that renews after four seconds, between the first
    /// and second deploy polls. The issuer repeats its last response.
    async fn wait_through_issuer(
        statuses: &'static [u16],
    ) -> (anyhow::Result<Verdict>, usize, usize) {
        let ticker = tick_clock();
        let pending = recorded(&[deploy("deploy:api", &[1], &["HEALTHY"], &[])]);
        let complete = recorded(&[deploy("deploy:api", &[1], &["HEALTHY", "HEALTHY"], &[])]);
        let (app, reads) = console(vec![pending, complete], Duration::ZERO);
        let issuances = Arc::new(Mutex::new(0_usize));
        let counted = Arc::clone(&issuances);
        let app = app
            .route(
                "/issuer",
                get(move || {
                    let counted = Arc::clone(&counted);
                    async move {
                        let mut count = counted.lock().unwrap();
                        let status = statuses[(*count).min(statuses.len() - 1)];
                        *count += 1;
                        (
                            axum::http::StatusCode::from_u16(status).unwrap(),
                            Json(json!({ "value": "job-identity" })),
                        )
                    }
                }),
            )
            .route(
                "/api/v1/ci/github-actions/credentials",
                post(|| async {
                    let now = i64::try_from(crate::device::now()).unwrap();
                    Json(json!({
                        "organization_id": ORG,
                        "token": "test-credential",
                        "expires_at": crate::tests::rfc3339(now + 8),
                    }))
                }),
            );
        let origin = serve(app).await;
        let http = Http::new(Origin::parse(&origin).unwrap()).unwrap();
        let issuer = github_actions::Issuer::new(
            format!("{origin}/issuer").parse().unwrap(),
            SecretString::from("runner-test-token"),
        );
        let api = github_actions::api(http, &issuer, None, None)
            .await
            .unwrap();
        let verdict = wait_with_output(
            &api,
            &args(&["--until", "20m", "--timeout", "4"]),
            COMMIT,
            None,
            &mut Vec::new(),
        )
        .await;
        ticker.abort();
        let issuances = *issuances.lock().unwrap();
        let reads = *reads.lock().unwrap();
        (verdict, issuances, reads)
    }

    #[tokio::test(start_paused = true)]
    async fn issuer_renewal_recovers_at_the_next_poll() {
        let (verdict, issuances, reads) = wait_through_issuer(&[200, 502, 200]).await;
        assert_eq!(verdict.unwrap(), Verdict::Done);
        assert_eq!((issuances, reads), (3, 2));
    }

    #[tokio::test(start_paused = true)]
    async fn issuer_renewal_outage_ends_after_five_failed_polls() {
        let (verdict, issuances, reads) = wait_through_issuer(&[200, 502]).await;
        assert_eq!(
            verdict.as_ref().unwrap_err().to_string(),
            "5 reads in a row failed"
        );
        assert_eq!(crate::ci_ending(verdict).unwrap(), Verdict::Unavailable);
        assert_eq!((issuances, reads), (6, 1));
    }

    #[tokio::test(start_paused = true)]
    async fn issuer_renewal_refusal_ends_the_wait_immediately() {
        let (verdict, issuances, reads) = wait_through_issuer(&[200, 403]).await;
        let refusal = crate::ci_ending(verdict).unwrap_err();
        assert_eq!(
            refusal.to_string(),
            "could not renew this job's credential: GitHub Actions refused to issue the job's OIDC token with HTTP 403 Forbidden"
        );
        assert_eq!((issuances, reads), (2, 1));
    }

    const PRODUCTION_ENVIRONMENT: &str = "0190f3a0-0000-7000-8000-0000000000a1";

    fn healthy_staging_and_production() -> [Value; 2] {
        let mut staging = deploy("deploy:api", &[1], &["HEALTHY"], &[]);
        staging["github_environment"] = json!("staging");
        let mut production = deploy("deploy:api", &[1], &["HEALTHY"], &[]);
        production["environment_id"] = json!(PRODUCTION_ENVIRONMENT);
        [staging, production]
    }

    #[tokio::test(start_paused = true)]
    async fn an_unscoped_read_refuses_multiple_environments() {
        let (verdict, reads, _, out) = run_args_with_delay(
            None,
            &args(&["--json"]),
            vec![recorded(&healthy_staging_and_production())],
            Duration::ZERO,
        )
        .await;
        let error = verdict.unwrap_err().to_string();
        for expected in [
            "--github-environment",
            "--environment-id",
            "--aws-run",
            "--deployment",
            "--run",
        ] {
            assert!(error.contains(expected), "{error}");
        }
        assert!(
            error.ends_with(". See https://proofline.sh/help/ci-deploy-refused-read/"),
            "{error}"
        );
        assert_eq!(reads, 1);
        assert!(out.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn an_unscoped_single_environment_and_a_selected_environment_still_conclude() {
        let deploys = healthy_staging_and_production();
        let (verdict, reads, _) = run(None, &["--json"], vec![recorded(&deploys[..1])]).await;
        assert_eq!(verdict.unwrap(), Verdict::Done);
        assert_eq!(reads, 1);

        let (verdict, reads, _) = run(
            None,
            &["--environment-id", PRODUCTION_ENVIRONMENT],
            vec![recorded(&deploys)],
        )
        .await;
        assert_eq!(verdict.unwrap(), Verdict::Done);
        assert_eq!(reads, 1);
    }

    /// `--environment` still selects by GitHub Environment, so pipelines
    /// written before `--github-environment` keep their deploy.
    #[tokio::test(start_paused = true)]
    async fn both_github_environment_spellings_select_the_same_deploy() {
        let [mut staging, production] = healthy_staging_and_production();
        staging["checkpoints"][0]["result"] = json!("REGRESSED");
        let deploys = [staging, production];
        let mut outputs = Vec::new();
        for flag in ["--github-environment", "--environment"] {
            let (verdict, reads, _, out) = run_args_with_delay(
                None,
                &args(&[flag, "production"]),
                vec![recorded(&deploys)],
                Duration::ZERO,
            )
            .await;
            assert_eq!(verdict.unwrap(), Verdict::Done, "{flag}");
            assert_eq!(reads, 1, "{flag}");
            outputs.push(String::from_utf8(out).unwrap());
        }
        assert!(outputs[0].starts_with("production "), "{}", outputs[0]);
        assert_eq!(outputs[0], outputs[1]);
    }

    /// A commit read without verification evidence gets the private beta line,
    /// including an unverified selected deploy even when another deploy on the
    /// commit has recorded verification. A selector mismatch when another
    /// deploy on the commit already has a recorded checkpoint gets none.
    #[test]
    fn only_a_commit_without_checks_names_the_private_beta() {
        const EXPECTED_NOTE: &str = "Verify is in private beta. If this organization has not joined it, an organization administrator can open Settings → Workspace → General & Notifications → Private beta, select “Show features in private beta” and choose “Request access” for Verify.";
        const BREADCRUMB: &str = "Settings → Workspace → General & Notifications → Private beta";

        let verified_json = deploy("deploy:api", &[1], &["HEALTHY"], &[]);
        let mut unverified_json = deploy("deploy:api", &[1], &[], &[]);
        unverified_json["state"] = json!("UNVERIFIED");
        let parsed = |value: &Value| serde_json::from_value::<CommitDeploy>(value.clone()).unwrap();

        for note in [
            private_beta_note(&[], &[]),
            private_beta_note(&[], &[parsed(&unverified_json)]),
            private_beta_note(
                &[Reading::Unverified],
                &[parsed(&verified_json), parsed(&unverified_json)],
            ),
            private_beta_note(
                &[Reading::NoRegression, Reading::Unverified],
                &[parsed(&verified_json), parsed(&unverified_json)],
            ),
        ] {
            let note = note.expect("expected conditional Verify private beta note");
            assert_eq!(note, EXPECTED_NOTE);
            assert_eq!(note.matches(BREADCRUMB).count(), 1, "{note}");
            assert!(!note.contains("Private beta page"), "{note}");
        }
        assert_eq!(private_beta_note(&[], &[parsed(&verified_json)]), None);
        for verified in [
            Reading::NoRegression,
            Reading::Regressed,
            Reading::Waiting,
            Reading::Superseded,
        ] {
            assert_eq!(
                private_beta_note(&[verified], &[parsed(&verified_json)]),
                None
            );
        }
    }

    /// Each exit code from a stub console: 0 for a healthy landing with no
    /// gap, 3 for a regression or a failed deploy, 2 for a gap, a check that
    /// did not record `HEALTHY`, a commit with no deploy, and a deploy that
    /// can no longer record the check, at the first read, 1 for a refusal
    /// and 4 when Proofline fails. Older responses supply only deploy-wide gaps.
    #[tokio::test(start_paused = true)]
    async fn each_result_ends_the_job_with_its_exit_code() {
        let healthy = deploy("deploy", &[1], &["HEALTHY", "HEALTHY", "HEALTHY"], &[]);
        let mut failed = healthy.clone();
        failed["state"] = json!("FAILED");
        let mut gap = healthy.clone();
        gap["gaps"] = json!(["SIGNAL_NO_DATA"]);
        let mut later_gap = gap.clone();
        for checkpoint in later_gap["checkpoints"].as_array_mut().unwrap() {
            checkpoint["gaps"] = json!([]);
        }
        later_gap["checkpoints"][1]["gaps"] = json!(["SIGNAL_NO_DATA"]);
        let mut unverified = deploy("deploy", &[1], &[], &[]);
        unverified["state"] = json!("UNVERIFIED");
        // A deploy whose GitHub deployments only went inactive, as when its
        // job was cancelled, never landed and records no check.
        let mut inactive = deploy("deploy", &[1], &[], &[]);
        inactive["state"] = json!("INACTIVE");
        // A verification that ended after its 20-minute check: its hour check
        // will never be recorded, while the checks it did record stay readable.
        let mut finished = deploy("deploy", &[1], &["HEALTHY", "HEALTHY"], &[]);
        finished["state"] = json!("UNRECORDED");
        finished["verification_ended"] = json!(true);
        let mut finished_regressed = deploy("deploy", &[1], &["HEALTHY", "REGRESSED"], &[]);
        finished_regressed["verification_ended"] = json!(true);
        // A state a newer server added is not read as no regression, while a
        // known state with a later check that did not record `HEALTHY` still
        // lets a healthy earlier check be read (#39845).
        let mut unknown = healthy.clone();
        unknown["state"] = json!("ROLLING_OUT");
        let mut unknown_regressed = deploy("deploy", &[1], &["HEALTHY", "REGRESSED"], &[]);
        unknown_regressed["state"] = json!("ROLLING_OUT");
        let mut other_regressed = deploy("deploy:api", &[1], &["HEALTHY", "REGRESSED"], &[]);
        other_regressed["state"] = json!("INCOMPLETE");
        let mut later_incomplete = deploy("deploy", &[1], &["HEALTHY", "INCOMPLETE"], &[]);
        later_incomplete["state"] = json!("INCOMPLETE");
        for (case, flags, answer, ended) in [
            (
                "healthy",
                &[][..],
                recorded(std::slice::from_ref(&healthy)),
                Verdict::Done,
            ),
            (
                "healthy at 1h",
                &["--until", "1h"][..],
                recorded(&[healthy]),
                Verdict::Done,
            ),
            (
                "regressed at landing",
                &[][..],
                recorded(&[deploy("deploy", &[1], &["REGRESSED"], &[])]),
                Verdict::Regressed,
            ),
            (
                "regressed after the named check",
                &[][..],
                recorded(&[deploy("deploy", &[1], &["HEALTHY", "REGRESSED"], &[])]),
                Verdict::Regressed,
            ),
            (
                "failed after landing",
                &[][..],
                recorded(&[failed]),
                Verdict::Regressed,
            ),
            (
                "gap",
                &[][..],
                recorded(std::slice::from_ref(&gap)),
                Verdict::NotComplete,
            ),
            (
                "gap at 20m",
                &["--until", "20m"][..],
                recorded(&[gap]),
                Verdict::NotComplete,
            ),
            (
                "gap first seen after landing",
                &[][..],
                recorded(std::slice::from_ref(&later_gap)),
                Verdict::Done,
            ),
            (
                "gap at the chosen checkpoint",
                &["--until", "20m"][..],
                recorded(std::slice::from_ref(&later_gap)),
                Verdict::NotComplete,
            ),
            (
                "gap before the chosen checkpoint",
                &["--until", "1h"][..],
                recorded(std::slice::from_ref(&later_gap)),
                Verdict::NotComplete,
            ),
            (
                "incomplete",
                &[][..],
                recorded(&[deploy("deploy", &[1], &["INCOMPLETE"], &["SIGNAL_NO_DATA"])]),
                Verdict::NotComplete,
            ),
            (
                "superseded",
                &[][..],
                recorded(&[deploy("deploy", &[1], &["SUPERSEDED"], &[])]),
                Verdict::NotComplete,
            ),
            (
                "superseded before the hour check",
                &["--until", "1h"][..],
                recorded(&[deploy("deploy", &[1], &["HEALTHY", "SUPERSEDED"], &[])]),
                Verdict::NotComplete,
            ),
            (
                "no deploy checks",
                &[][..],
                recorded(&[unverified]),
                Verdict::NotComplete,
            ),
            (
                "never landed",
                &[][..],
                recorded(std::slice::from_ref(&inactive)),
                Verdict::NotComplete,
            ),
            (
                "checks ended before the hour check",
                &["--until", "1h"][..],
                recorded(std::slice::from_ref(&finished)),
                Verdict::NotComplete,
            ),
            (
                "checks ended after the 20-minute check",
                &["--until", "20m"][..],
                recorded(std::slice::from_ref(&finished)),
                Verdict::Done,
            ),
            (
                "checks ended after a regression",
                &["--until", "1h"][..],
                recorded(&[finished_regressed]),
                Verdict::Regressed,
            ),
            (
                "unknown state",
                &[][..],
                recorded(std::slice::from_ref(&unknown)),
                Verdict::NotComplete,
            ),
            (
                "unknown state that regressed",
                &[][..],
                recorded(&[unknown_regressed]),
                Verdict::Regressed,
            ),
            (
                "unknown state beside another deploy's regression",
                &[][..],
                recorded(&[unknown.clone(), other_regressed]),
                Verdict::Regressed,
            ),
            (
                "later incomplete check on a known state",
                &[][..],
                recorded(&[later_incomplete]),
                Verdict::Done,
            ),
        ] {
            let (verdict, reads, _) = run(None, flags, vec![answer]).await;
            assert_eq!(verdict.unwrap(), ended, "{case}");
            assert_eq!(reads, 1, "{case}");
        }
        // The known states are the public contract's, so a state the server
        // adds fails here until the CLI reads it.
        let contract: Value = serde_json::from_str(include_str!(concat!(
            env!("OUT_DIR"),
            "/openapi.public.json"
        )))
        .unwrap();
        let mut documented: Vec<&str> =
            contract["components"]["schemas"]["DeployCoverageState"]["oneOf"]
                .as_array()
                .unwrap()
                .iter()
                .map(|state| state["const"].as_str().unwrap())
                .collect();
        let mut known = KNOWN_STATES.to_vec();
        documented.sort_unstable();
        known.sort_unstable();
        assert_eq!(known, documented);
        let unknown: CommitDeploy = serde_json::from_value(unknown).unwrap();
        let mut output = Vec::new();
        write_single_deploy(&mut output, &unknown, Until::Landing).unwrap();
        let ended = ending(
            Verdict::NotComplete,
            &[(&unknown, judge(&unknown, Until::Landing))],
            1,
            "acme/app",
            COMMIT,
            "LANDING",
            0,
        );
        for shown in [String::from_utf8(output).unwrap(), ended] {
            assert!(shown.contains("ROLLING_OUT"), "{shown}");
        }
        let mut output = Vec::new();
        write_single_deploy(
            &mut output,
            &serde_json::from_value(later_gap).unwrap(),
            Until::Minutes20,
        )
        .unwrap();
        let output = String::from_utf8(output).unwrap();
        // The ended verification's lines and last line name the missing
        // check and the deploy.
        let mut printed = Vec::new();
        let finished: CommitDeploy = serde_json::from_value(finished).unwrap();
        write_single_deploy(&mut printed, &finished, Until::Hour1).unwrap();
        let printed = String::from_utf8(printed).unwrap();
        assert!(printed.contains("HOUR_1 NOT_RECORDED"), "{printed}");
        let last = ending(
            Verdict::NotComplete,
            &[(&finished, Reading::Ended)],
            1,
            "acme/app",
            COMMIT,
            "HOUR_1",
            30,
        );
        assert!(
            last.contains("HOUR_1") && last.contains("https://console.proofline.example/deploys/1"),
            "{last}"
        );
        let inactive: CommitDeploy = serde_json::from_value(inactive).unwrap();
        let last = ending(
            Verdict::NotComplete,
            &[(&inactive, judge(&inactive, Until::Landing))],
            1,
            "acme/app",
            COMMIT,
            "LANDING",
            30,
        );
        assert!(
            last.contains("https://console.proofline.example/deploys/1"),
            "{last}"
        );
        let mut lines = output.lines();
        assert!(
            lines
                .next()
                .unwrap()
                .contains("LANDING HEALTHY; state NOT_YET_DUE; gaps none")
        );
        assert!(
            lines
                .next()
                .unwrap()
                .contains("MINUTES_20 HEALTHY; state NOT_YET_DUE; gaps SIGNAL_NO_DATA")
        );
        // A rollback is judged on its checks like any deploy, and its one
        // extra line names the deploy it restores and those it rolls back. A
        // field a newer server adds under `rollback` is read, not refused.
        let mut rollback = deploy("deploy", &[1], &["HEALTHY", "HEALTHY", "HEALTHY"], &[]);
        rollback["rollback"] = json!({
            "restores": {
                "commit_sha": COMMIT, "landed_at": "2026-11-18T09:00:00Z",
                "deploy_url": "https://console.proofline.example/deploys/8",
            },
            "rolls_back": [{
                "commit_sha": "0123456789abcdef0123456789abcdef01234567",
                "landed_at": "2026-11-19T10:05:00Z",
                "deploy_url": "https://console.proofline.example/deploys/9",
                "removed_pull_requests": [42],
            }],
        });
        let (verdict, ..) = run(None, &[], vec![recorded(std::slice::from_ref(&rollback))]).await;
        assert_eq!(verdict.unwrap(), Verdict::Done);
        let mut printed = Vec::new();
        write_single_deploy(
            &mut printed,
            &serde_json::from_value(rollback.clone()).unwrap(),
            Until::Landing,
        )
        .unwrap();
        let printed = String::from_utf8(printed).unwrap();
        assert_eq!(
            printed.lines().next(),
            Some(
                "production deploy run 7 attempt 1: rollback; \
                 restores https://console.proofline.example/deploys/8; \
                 rolls back https://console.proofline.example/deploys/9"
            ),
            "{printed}"
        );
        assert_eq!(printed.lines().count(), 2, "{printed}");
        // A deploy whose newest check found an earlier deploy serving again
        // says so on its own line, beside a rollback's when both apply, and
        // still exits on its checks. A later check that found none clears
        // it, and a response from before the field existed reads as none.
        let mut observed = deploy("deploy", &[1], &["HEALTHY", "REGRESSED"], &[]);
        observed["rolled_back"] = json!(true);
        observed["rollback"] = rollback["rollback"].clone();
        let (verdict, ..) = run(None, &[], vec![recorded(std::slice::from_ref(&observed))]).await;
        assert_eq!(verdict.unwrap(), Verdict::Regressed);
        let lines = |deploy: &Value| {
            let mut printed = Vec::new();
            write_single_deploy(
                &mut printed,
                &serde_json::from_value(deploy.clone()).unwrap(),
                Until::Landing,
            )
            .unwrap();
            String::from_utf8(printed).unwrap()
        };
        let printed = lines(&observed);
        let printed: Vec<&str> = printed.lines().collect();
        // The rollback, rolled-back, landing and later regressed lines.
        assert_eq!(printed.len(), 4, "{printed:?}");
        assert!(printed[0].contains(": rollback; restores"), "{printed:?}");
        assert_eq!(
            printed[1],
            "production deploy run 7 attempt 1: rolled back; \
             the newest check found an earlier deploy serving again"
        );
        observed["rolled_back"] = json!(false);
        assert!(!lines(&observed).contains("rolled back;"));
        let older = deploy("deploy", &[1], &["HEALTHY"], &[]);
        assert!(older.get("rolled_back").is_none());
        assert!(older.get("rolled_back_by").is_none());
        assert_eq!(lines(&older).lines().count(), 1);
        // A regressed deploy rolled back by a later rollback deploy prints one
        // `rolled back by` line before its checks, naming the rollback deploy
        // by its page or by its landing time when no page is returned, without
        // changing exit code, `--json` output or any other line (#52774).
        let mut by_page = deploy("deploy", &[1], &["HEALTHY", "REGRESSED"], &[]);
        by_page["rolled_back_by"] = json!({
            "commit_sha": COMMIT,
            "landed_at": "2026-11-19T11:30:00Z",
            "deploy_url": "https://console.proofline.example/deploys/10",
        });
        let (verdict, _, _, json_out) = run_args_with_delay(
            None,
            &args(&["--json"]),
            vec![recorded(std::slice::from_ref(&by_page))],
            Duration::ZERO,
        )
        .await;
        assert_eq!(verdict.unwrap(), Verdict::Regressed);
        assert_eq!(
            serde_json::from_slice::<Value>(&json_out).unwrap(),
            recorded(std::slice::from_ref(&by_page)).1
        );
        let printed = lines(&by_page);
        let printed_lines: Vec<&str> = printed.lines().collect();
        assert_eq!(printed_lines.len(), 3, "{printed_lines:?}");
        assert_eq!(
            printed_lines[0],
            "production deploy run 7 attempt 1: rolled back by the deploy of \
             https://console.proofline.example/deploys/10"
        );
        assert!(
            printed_lines[1].contains("LANDING HEALTHY"),
            "{printed_lines:?}"
        );
        assert!(
            printed_lines[2].contains("MINUTES_20 REGRESSED"),
            "{printed_lines:?}"
        );
        let mut by_landing = by_page.clone();
        by_landing["rolled_back_by"]["deploy_url"] = Value::Null;
        assert_eq!(
            lines(&by_landing).lines().next(),
            Some(
                "production deploy run 7 attempt 1: rolled back by the deploy of 2026-11-19T11:30:00Z"
            )
        );
        let mut absent = by_page;
        absent.as_object_mut().unwrap().remove("rolled_back_by");
        assert!(!lines(&absent).contains("rolled back by"));
        assert_eq!(lines(&absent).lines().count(), 2);
        for (status, exit_four) in [(401, false), (403, false), (503, true)] {
            let (verdict, ..) = run(None, &[], vec![(status, json!({ "detail": "no" }))]).await;
            let error = verdict.unwrap_err();
            assert_eq!(unavailable(&error), exit_four, "{status}: {error:#}");
        }
    }

    /// The wait reads until the named check is recorded, and a check or a
    /// deploy that is still missing at `--timeout` is not established.
    #[tokio::test(start_paused = true)]
    async fn the_wait_ends_when_the_check_is_recorded_or_at_the_timeout() {
        let none = recorded(&[]);
        let landed = recorded(&[deploy("deploy", &[1], &["HEALTHY"], &[])]);
        let (verdict, reads, took) = run(
            None,
            &["--until", "20m"],
            vec![
                none.clone(),
                landed.clone(),
                recorded(&[deploy("deploy", &[1], &["HEALTHY", "HEALTHY"], &[])]),
            ],
        )
        .await;
        assert_eq!(verdict.unwrap(), Verdict::Done);
        assert_eq!(reads, 3);
        assert!(took < Duration::from_secs(60), "{took:?}");

        // The fourth read begins about 35 seconds into the wait. Its healthy
        // answer arrives after the minute has ended, within the HTTP timeout.
        let healthy = recorded(&[deploy("deploy", &[1], &["HEALTHY", "HEALTHY"], &[])]);
        let (verdict, reads, took, stdout) = run_args_with_delay(
            None,
            &args(&["--until", "20m", "--timeout", "1", "--json"]),
            vec![none.clone(), none.clone(), landed.clone(), healthy],
            Duration::from_secs(28),
        )
        .await;
        assert_eq!(verdict.unwrap(), Verdict::NotComplete);
        assert_eq!(reads, 4);
        assert!(took >= Duration::from_secs(60), "{took:?}");
        assert!(took < Duration::from_secs(61), "{took:?}");
        assert_eq!(serde_json::from_slice::<Value>(&stdout).unwrap(), landed.1);

        // The last ordinary poll comes at about 35 seconds. A check that
        // records during the pause to 60 seconds is read at the deadline.
        for (result, expected) in [
            ("HEALTHY", Verdict::Done),
            ("REGRESSED", Verdict::Regressed),
        ] {
            let checked = recorded(&[deploy("deploy:web", &[1], &["HEALTHY", result], &[])]);
            let mut answers = vec![landed.clone(); 4];
            if expected == Verdict::Regressed {
                answers[3] = (502, json!({ "detail": "bad gateway" }));
            }
            answers.push(checked.clone());
            let (verdict, reads, took, stdout) = run_args_with_delay(
                None,
                &args(&["--until", "20m", "--timeout", "1", "--json"]),
                answers,
                Duration::from_secs(1),
            )
            .await;
            assert_eq!(verdict.unwrap(), expected);
            assert_eq!(reads, 5);
            assert!(took >= Duration::from_secs(61), "{took:?}");
            assert!(took < Duration::from_secs(62), "{took:?}");
            assert_eq!(serde_json::from_slice::<Value>(&stdout).unwrap(), checked.1);
        }

        let mut answers = vec![landed.clone(); 4];
        answers.push((502, json!({ "detail": "bad gateway" })));
        let (verdict, reads, _, stdout) = run_args_with_delay(
            None,
            &args(&["--until", "20m", "--timeout", "1", "--json"]),
            answers,
            Duration::ZERO,
        )
        .await;
        assert_eq!(verdict.unwrap(), Verdict::NotComplete);
        assert_eq!(reads, 5);
        assert_eq!(serde_json::from_slice::<Value>(&stdout).unwrap(), landed.1);

        let (verdict, reads, _, stdout) = run_args_with_delay(
            None,
            &args(&["--timeout", "1", "--json"]),
            vec![(503, json!({ "detail": "unavailable" }))],
            Duration::from_secs(15),
        )
        .await;
        assert_eq!(verdict.unwrap(), Verdict::NotComplete);
        assert_eq!(reads, 4);
        assert!(stdout.is_empty());

        let (verdict, reads, _) = run(Some(7), &["--until", "20m"], vec![landed.clone()]).await;
        let error = verdict.unwrap_err().to_string();
        assert!(
            error.ends_with(". See https://proofline.sh/help/ci-deploy-refused-read/"),
            "{error}"
        );
        assert_eq!(reads, 1);
        let (verdict, reads, _) = run(Some(7), &[], vec![landed.clone()]).await;
        assert_eq!(verdict.unwrap(), Verdict::Done);
        assert_eq!(reads, 1);

        let mut regressed = deploy("deploy:api", &[1], &["REGRESSED"], &[]);
        regressed["workflow_run_id"] = json!(8);
        let mixed = recorded(&[deploy("deploy:web", &[1], &["HEALTHY"], &[]), regressed]);
        let (verdict, reads, _) = run(Some(7), &["--until", "20m"], vec![mixed]).await;
        assert_eq!(verdict.unwrap(), Verdict::Regressed);
        assert_eq!(reads, 1);

        for (case, answer) in [("no deploy", none), ("check not recorded", landed.clone())] {
            let (verdict, reads, took) =
                run(None, &["--until", "20m", "--timeout", "3"], vec![answer]).await;
            assert_eq!(verdict.unwrap(), Verdict::NotComplete, "{case}");
            assert!(reads > 2, "{case}: {reads}");
            assert!(took >= Duration::from_secs(180), "{case}: {took:?}");
            assert!(took < Duration::from_secs(190), "{case}: {took:?}");
        }

        // A running verification's overdue hour check reads `UNRECORDED` as
        // an ended one's does, but can still be recorded, so the wait reads
        // until the timeout. So does an ended deploy beside another deploy
        // whose running verification can still record its check.
        let mut overdue = deploy("deploy:web", &[1], &["HEALTHY", "HEALTHY"], &[]);
        overdue["state"] = json!("UNRECORDED");
        overdue["verification_ended"] = json!(false);
        let mut finished = overdue.clone();
        finished["deployment_task"] = json!("deploy:api");
        finished["verification_ended"] = json!(true);
        for (case, answer) in [
            (
                "overdue while running",
                recorded(std::slice::from_ref(&overdue)),
            ),
            (
                "ended beside a running deploy",
                recorded(&[finished, overdue]),
            ),
        ] {
            let (verdict, reads, took) =
                run(None, &["--until", "1h", "--timeout", "3"], vec![answer]).await;
            assert_eq!(verdict.unwrap(), Verdict::NotComplete, "{case}");
            assert!(reads > 2, "{case}: {reads}");
            assert!(took >= Duration::from_secs(180), "{case}: {took:?}");
        }

        // A reader following a run that did not succeed stops waiting for a
        // deploy after 5 minutes, with a final read at the deadline. Once a
        // deploy is recorded its check gets the whole wait. A run that
        // succeeded, a payload without its conclusion and an explicit --run
        // wait the whole 30 minutes.
        let followed = |conclusion: Option<&str>, flags: &[&str]| {
            let payload = json!({ "workflow_run": {
                "head_sha": COMMIT, "id": 7, "run_attempt": 1, "conclusion": conclusion,
            } });
            let mut followed = args(flags);
            followed.follow(
                &ProducingRun::parse(payload.to_string().as_bytes()).unwrap(),
                false,
            );
            followed
        };
        let none = recorded(&[]);
        let unchecked = recorded(&[deploy("deploy", &[1], &[], &[])]);
        let landed = recorded(&[deploy("deploy", &[1], &["HEALTHY"], &[])]);
        for (case, conclusion, flags, answers, ended, polls, minutes) in [
            (
                "failed, no deploy",
                Some("failure"),
                &[][..],
                vec![none.clone()],
                Verdict::NotComplete,
                9,
                5,
            ),
            (
                "cancelled, other run's deploy",
                Some("cancelled"),
                &[][..],
                vec![recorded(&[{
                    let mut other = deploy("deploy", &[1], &["HEALTHY"], &[]);
                    other["workflow_run_id"] = json!(8);
                    other
                }])],
                Verdict::NotComplete,
                9,
                5,
            ),
            (
                "failed, landed deploy",
                Some("failure"),
                &[][..],
                vec![none.clone(), landed.clone()],
                Verdict::Done,
                2,
                0,
            ),
            (
                "failed, check pending",
                Some("failure"),
                &[][..],
                vec![unchecked.clone()],
                Verdict::NotComplete,
                34,
                30,
            ),
            (
                "succeeded, no deploy yet",
                Some("success"),
                &[][..],
                vec![none.clone()],
                Verdict::NotComplete,
                34,
                30,
            ),
            (
                "no conclusion",
                None,
                &[][..],
                vec![none.clone()],
                Verdict::NotComplete,
                34,
                30,
            ),
            (
                "explicit --run",
                Some("failure"),
                &["--run", "7"][..],
                vec![none.clone()],
                Verdict::NotComplete,
                34,
                30,
            ),
            (
                "explicit --deployment",
                Some("failure"),
                &["--deployment", "102"][..],
                vec![none.clone()],
                Verdict::NotComplete,
                34,
                30,
            ),
        ] {
            let (verdict, reads, took) =
                run_args(None, &followed(conclusion, flags), answers).await;
            assert_eq!(verdict.unwrap(), ended, "{case}");
            assert_eq!(reads, polls, "{case}");
            assert_eq!(took.as_secs() / 60, minutes, "{case}: {took:?}");
        }
        assert!(no_deploy_from_run(7, "failure", "acme/app", COMMIT, 5).contains("failure"));

        // Without --timeout, a wait for the hour check lasts until the check
        // is due, 50 minutes from now, past the 30-minute floor.
        let mut due = deploy("deploy", &[1], &["HEALTHY", "HEALTHY"], &[]);
        let due_at = i64::try_from(crate::device::now()).unwrap() + 50 * 60;
        due["checkpoints"][2]["due_at"] = json!(crate::tests::rfc3339(due_at));
        let (verdict, _, took) = run(None, &["--until", "1h"], vec![recorded(&[due])]).await;
        assert_eq!(verdict.unwrap(), Verdict::NotComplete);
        assert!(took >= Duration::from_secs(49 * 60), "{took:?}");
        assert!(took < Duration::from_secs(51 * 60), "{took:?}");

        // The first deploy can arrive at the 30-minute deadline and extend
        // the wait to its check's due time.
        let mut pending = deploy("deploy", &[1], &[], &[]);
        let due_at = i64::try_from(crate::device::now()).unwrap() + 32 * 60;
        pending["checkpoints"][0]["due_at"] = json!(crate::tests::rfc3339(due_at));
        let mut checked = pending.clone();
        checked["checkpoints"][0]["result"] = json!("HEALTHY");
        let mut answers = vec![none.clone(); 33];
        answers.push(recorded(&[pending]));
        answers.push(recorded(&[checked]));
        let (verdict, reads, took) = run(None, &[], answers).await;
        assert_eq!(verdict.unwrap(), Verdict::Done);
        assert_eq!(reads, 35);
        assert!(took >= Duration::from_secs(31 * 60), "{took:?}");
        assert!(took < Duration::from_secs(32 * 60), "{took:?}");

        // A landing check due 75 minutes from now that a reread records 40
        // minutes into the wait is read, past the 30-minute floor, and the
        // wait exits 0. A due time already past keeps 30 minutes.
        let mut unrecorded = deploy("deploy", &[1], &[], &[]);
        let due_at = i64::try_from(crate::device::now()).unwrap() + 75 * 60;
        unrecorded["checkpoints"][0]["due_at"] = json!(crate::tests::rfc3339(due_at));
        let mut healthy = deploy("deploy", &[1], &["HEALTHY"], &[]);
        healthy["checkpoints"][0]["due_at"] = json!(crate::tests::rfc3339(due_at));
        // Reads 0 to 4 come at 0, 5, 15, 35 and 75 seconds, then each minute;
        // read 43 is the first at least 40 minutes in.
        let mut answers = vec![recorded(&[unrecorded]); 43];
        answers.push(recorded(&[healthy]));
        let (verdict, reads, took) = run(None, &[], answers).await;
        assert_eq!(verdict.unwrap(), Verdict::Done);
        assert_eq!(reads, 44);
        assert!(took >= Duration::from_secs(40 * 60), "{took:?}");
        assert!(took < Duration::from_secs(41 * 60), "{took:?}");
        let past = recorded(&[deploy("deploy", &[1], &[], &[])]);
        let (verdict, _, took) = run(None, &[], vec![past]).await;
        assert_eq!(verdict.unwrap(), Verdict::NotComplete);
        assert!(took >= Duration::from_secs(30 * 60), "{took:?}");
        assert!(took < Duration::from_secs(31 * 60), "{took:?}");

        // A read that fails with a 5xx answer after one that answered does
        // not end the wait: it reads again on its schedule, and an answer
        // resets the count, so seven failures, at most four in a row, still
        // reach the verdict (#39591). Five in a row end it with exit 4. The
        // first read or a refusal ends it at once.
        let failed = (502, json!({ "detail": "bad gateway" }));
        let mut blips = vec![landed.clone()];
        for run in [3, 4] {
            blips.extend(std::iter::repeat_n(failed.clone(), run));
            blips.push(landed.clone());
        }
        blips.push(recorded(&[deploy(
            "deploy",
            &[1],
            &["HEALTHY", "HEALTHY"],
            &[],
        )]));
        let (verdict, reads, _) = run(None, &["--until", "20m"], blips).await;
        assert_eq!(verdict.unwrap(), Verdict::Done);
        assert_eq!(reads, 11);
        for (case, flags, answers, expected_reads, exit_four) in [
            (
                "five in a row",
                &["--until", "20m"][..],
                vec![landed.clone(), failed.clone()],
                6,
                true,
            ),
            (
                "first read",
                &["--until", "20m"][..],
                vec![failed.clone()],
                1,
                true,
            ),
            (
                "refused",
                &["--until", "20m"][..],
                vec![landed.clone(), (404, json!({ "detail": "no" }))],
                2,
                false,
            ),
            (
                "deadline",
                &["--until", "20m", "--timeout", "0"][..],
                vec![failed.clone()],
                1,
                true,
            ),
        ] {
            let (verdict, reads, _) = run(None, flags, answers).await;
            let error = verdict.unwrap_err();
            assert_eq!(unavailable(&error), exit_four, "{case}: {error:#}");
            assert_eq!(reads, expected_reads, "{case}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_default_deadline_counts_only_checks_still_waiting() {
        for (case, pending_polls) in [("already ended", 0), ("ends during the wait", 34)] {
            let now = i64::try_from(crate::device::now()).unwrap();
            let due_in = |task, minutes: i64| {
                let mut pending = deploy(task, &[1], &["HEALTHY", "HEALTHY"], &[]);
                pending["checkpoints"][2]["due_at"] =
                    json!(crate::tests::rfc3339(now + minutes * 60));
                pending
            };
            let earlier = due_in("deploy:web", 31);
            let pending = due_in("deploy:api", 32);
            let latest = due_in("deploy:worker", 36);
            // In the transition case, even the 34th poll, just after the
            // 30-minute floor, still sees all three checks as pending.
            let mut answers =
                vec![recorded(&[earlier.clone(), pending.clone(), latest.clone()]); pending_polls];
            let mut ended = latest;
            ended["state"] = json!("UNRECORDED");
            ended["verification_ended"] = json!(true);
            answers.push(recorded(&[earlier, pending, ended]));

            let (verdict, _, took) = run(None, &["--until", "1h"], answers).await;
            assert_eq!(verdict.unwrap(), Verdict::NotComplete, "{case}");
            assert!(
                (Duration::from_secs(32 * 60 - 5)..Duration::from_secs(32 * 60 + 5))
                    .contains(&took),
                "{case}: {took:?}"
            );
        }
    }

    /// `--task` takes one task's deploy of a commit deployed by two, and
    /// `--run` with `--attempt` takes the deploy that holds that attempt; a
    /// deploy that lists no attempts never matches.
    #[tokio::test(start_paused = true)]
    async fn the_selection_decides_which_deploys_count() {
        assert!(args(&["--run", "7"]).check_reader_run(Some(7)).is_err());

        // One commit has three different landing verdicts. The Amplify job
        // and Actions run have the same numeric ID.
        let execution = "8ab8018c-91e4-482c-90bd-db212b3ec393";
        let aws = json!({
            "environment_id": ORG,
            "aws_provider": "AWS_CODEPIPELINE",
            "aws_run_id": execution,
            "state": "NOT_YET_DUE",
            "regressed": false,
            "checkpoints": [{"checkpoint": "LANDING", "result": "HEALTHY",
                             "due_at": "2026-11-21T00:00:00Z"}],
            "gaps": []
        });
        let mut amplify = aws.clone();
        amplify["aws_provider"] = json!("AWS_AMPLIFY");
        amplify["aws_run_id"] = json!("7");
        amplify["regressed"] = json!(true);
        amplify["checkpoints"][0]["result"] = json!("REGRESSED");
        let mixed = recorded(&[
            aws,
            amplify,
            deploy(
                "deploy",
                &[1],
                &["INCOMPLETE"],
                &["RUNTIME_INVENTORY_STALE"],
            ),
        ]);
        for (flags, ended) in [
            (&["--aws-run", execution][..], Verdict::Done),
            (&["--aws-run", "7"][..], Verdict::Regressed),
            (
                &["--aws-run", execution, "--environment-id", ORG][..],
                Verdict::Done,
            ),
            (&["--run", "7"][..], Verdict::NotComplete),
            (
                &["--aws-run", execution, "--run", "7", "--timeout", "0"][..],
                Verdict::NotComplete,
            ),
            (
                &["--aws-run", "missing", "--timeout", "0"][..],
                Verdict::NotComplete,
            ),
            (
                &[
                    "--aws-run",
                    execution,
                    "--environment-id",
                    REPOSITORY,
                    "--timeout",
                    "0",
                ][..],
                Verdict::NotComplete,
            ),
        ] {
            let (verdict, ..) = run(None, flags, vec![mixed.clone()]).await;
            assert_eq!(verdict.unwrap(), ended, "{flags:?}");
        }

        let tasks = recorded(&[
            deploy("deploy:web", &[1], &["HEALTHY"], &[]),
            deploy("deploy:api", &[1], &["REGRESSED"], &[]),
        ]);
        for (flags, ended) in [
            (&["--task", "deploy:web"][..], Verdict::Done),
            (&["--task", "deploy:api"][..], Verdict::Regressed),
            (&[][..], Verdict::Regressed),
        ] {
            let (verdict, ..) = run(None, flags, vec![tasks.clone()]).await;
            assert_eq!(verdict.unwrap(), ended, "{flags:?}");
        }

        // Both deploys landed healthy and only the api deploy regressed at
        // its hour check: a landing read exits 3 and its lines and ending
        // name that deploy, the hour check and its page, each once.
        let mut api = deploy(
            "deploy:api",
            &[1],
            &["HEALTHY", "HEALTHY", "REGRESSED"],
            &[],
        );
        api["deploy_url"] = json!("https://console.proofline.example/deploys/2");
        let later = recorded(&[
            deploy("deploy:web", &[1], &["HEALTHY", "HEALTHY", "HEALTHY"], &[]),
            api.clone(),
        ]);
        for (flags, ended) in [
            (&[][..], Verdict::Regressed),
            (&["--task", "deploy:web"][..], Verdict::Done),
        ] {
            let (verdict, ..) = run(None, flags, vec![later.clone()]).await;
            assert_eq!(verdict.unwrap(), ended, "{flags:?}");
        }
        let api: CommitDeploy = serde_json::from_value(api).unwrap();
        let mut printed = Vec::new();
        write_single_deploy(&mut printed, &api, Until::Landing).unwrap();
        let printed = String::from_utf8(printed).unwrap();
        let regressed: Vec<&str> = printed
            .lines()
            .filter(|line| line.contains("REGRESSED"))
            .collect();
        assert_eq!(regressed.len(), 1, "{printed}");
        assert!(regressed[0].contains("HOUR_1"), "{printed}");
        assert!(regressed[0].ends_with("deploys/2"), "{printed}");
        let ended = ending(
            Verdict::Regressed,
            &[(&api, judge(&api, Until::Landing))],
            2,
            "acme/app",
            COMMIT,
            "LANDING",
            30,
        );
        assert!(
            ended.contains("deploy:api") && ended.contains("HOUR_1"),
            "{ended}"
        );

        let attempts = recorded(&[
            deploy("deploy", &[1, 2], &["REGRESSED"], &[]),
            deploy("deploy", &[3], &["HEALTHY"], &[]),
            deploy("deploy", &[], &["HEALTHY"], &[]),
        ]);
        for (flags, ended) in [
            (&["--run", "7", "--attempt", "3"][..], Verdict::Done),
            (&["--run", "7", "--attempt", "2"][..], Verdict::Regressed),
            (&["--run", "8", "--timeout", "1"][..], Verdict::NotComplete),
            (
                &["--run", "7", "--attempt", "4", "--timeout", "1"][..],
                Verdict::NotComplete,
            ),
        ] {
            let (verdict, ..) = run(None, flags, vec![attempts.clone()]).await;
            assert_eq!(verdict.unwrap(), ended, "{flags:?}");
        }

        // A pipeline outside Actions deploys the commit twice to one
        // environment and task: deployments 101 (A) and 102 (B), each a
        // deploy of its own. `--deployment 102` reads only B, so A's healthy
        // landing never ends B's wait and A's failure never decides it. A
        // response without the IDs, from an older server, matches no
        // `--deployment` (#38057).
        let standalone = |id: i64, results: &[&str]| {
            let mut deploy = deploy("deploy", &[], results, &[]);
            deploy["workflow_run_id"] = Value::Null;
            deploy["github_deployment_ids"] = json!([id]);
            deploy
        };
        let a = standalone(101, &["HEALTHY"]);
        let mut a_failed = a.clone();
        a_failed["state"] = json!("FAILED");
        let mut older = a.clone();
        older
            .as_object_mut()
            .unwrap()
            .remove("github_deployment_ids");
        for (case, flags, answers, ended) in [
            (
                "only A recorded",
                &["--deployment", "102", "--timeout", "1"][..],
                vec![recorded(std::slice::from_ref(&a))],
                Verdict::NotComplete,
            ),
            (
                "B recorded, then its landing",
                &["--deployment", "102"][..],
                vec![
                    recorded(std::slice::from_ref(&a)),
                    recorded(&[a.clone(), standalone(102, &[])]),
                    recorded(&[a.clone(), standalone(102, &["HEALTHY"])]),
                ],
                Verdict::Done,
            ),
            (
                "B's landing missing",
                &["--deployment", "102", "--timeout", "1"][..],
                vec![recorded(&[a.clone(), standalone(102, &[])])],
                Verdict::NotComplete,
            ),
            (
                "B regressed",
                &["--deployment", "102"][..],
                vec![recorded(&[a.clone(), standalone(102, &["REGRESSED"])])],
                Verdict::Regressed,
            ),
            (
                "A failed, B healthy",
                &["--deployment", "102", "--github-environment", "production"][..],
                vec![recorded(&[a_failed.clone(), standalone(102, &["HEALTHY"])])],
                Verdict::Done,
            ),
            (
                "A failed, B healthy, unfiltered",
                &[][..],
                vec![recorded(&[a_failed.clone(), standalone(102, &["HEALTHY"])])],
                Verdict::Regressed,
            ),
            (
                "unknown deployment",
                &["--deployment", "999", "--timeout", "1"][..],
                vec![recorded(&[a.clone(), standalone(102, &["HEALTHY"])])],
                Verdict::NotComplete,
            ),
            (
                "older response",
                &["--deployment", "101", "--timeout", "1"][..],
                vec![recorded(&[older])],
                Verdict::NotComplete,
            ),
        ] {
            let (verdict, reads, _) = run(None, flags, answers.clone()).await;
            assert_eq!(verdict.unwrap(), ended, "{case}");
            if ended == Verdict::NotComplete {
                assert!(reads > 1, "{case} waits for its deadline: {reads}");
            } else {
                assert_eq!(reads, answers.len(), "{case}");
            }
        }

        // One GitHub deployment recorded in two Proofline environments, A
        // healthy and B regressed: the copies share the commit, GitHub
        // Environment, task, run, attempt and deployment ID, and only
        // `environment_id` tells them apart. Selecting A exits 0 and B exits
        // 3, while an unfiltered job still exits 3 and an environment with no
        // copy waits for its deadline.
        let a = "0190f3a0-0000-7000-8000-0000000000a1";
        let b = "0190f3a0-0000-7000-8000-0000000000b2";
        let copy = |environment: &str, results: &[&str]| {
            let mut deploy = deploy("deploy", &[1], results, &[]);
            deploy["environment_id"] = json!(environment);
            deploy["github_deployment_ids"] = json!([101]);
            deploy
        };
        let shared = recorded(&[copy(a, &["HEALTHY"]), copy(b, &["REGRESSED"])]);
        for (flags, ended) in [
            (
                &["--environment-id", a, "--run", "7", "--attempt", "1"][..],
                Verdict::Done,
            ),
            (
                &["--environment-id", b, "--deployment", "101"][..],
                Verdict::Regressed,
            ),
            (&[][..], Verdict::Regressed),
            (
                &[
                    "--environment-id",
                    "0190f3a0-0000-7000-8000-0000000000c3",
                    "--timeout",
                    "1",
                ][..],
                Verdict::NotComplete,
            ),
        ] {
            let (verdict, reads, _) = run(None, flags, vec![shared.clone()]).await;
            assert_eq!(verdict.unwrap(), ended, "{flags:?}");
            assert_eq!(reads > 1, ended == Verdict::NotComplete, "{flags:?}");
        }
        assert!(
            Cli::try_parse_from([
                "proofline",
                "ci",
                "deploy",
                "--environment-id",
                "production"
            ])
            .is_err(),
            "a malformed UUID is refused before any read"
        );

        // A `workflow_run` reader follows the completed run: its head, run
        // and attempt, so a newer run's deploy is never taken as its own. An
        // explicit flag or `COMMIT_SHA` wins, and `--run` keeps its own attempt.
        let payload = json!({ "workflow_run": { "head_sha": COMMIT, "id": 7, "run_attempt": 3 } });
        let produced = ProducingRun::parse(payload.to_string().as_bytes()).unwrap();
        let mut followed = args(&[]);
        followed.follow(&produced, false);
        assert_eq!(followed.commit.as_deref(), Some(COMMIT));
        assert_eq!((followed.run, followed.attempt), (Some(7), Some(3)));
        let newer = recorded(&[
            deploy("deploy", &[3], &["HEALTHY"], &[]),
            deploy("deploy", &[1], &["REGRESSED"], &[]),
            {
                let mut newer = deploy("deploy", &[3], &["REGRESSED"], &[]);
                newer["workflow_run_id"] = json!(8);
                newer
            },
        ]);
        let (verdict, ..) = run_args(None, &followed, vec![newer]).await;
        assert_eq!(verdict.unwrap(), Verdict::Done);

        let mut by_deployment = args(&["--deployment", "102"]);
        by_deployment.follow(&produced, false);
        assert_eq!(by_deployment.commit.as_deref(), Some(COMMIT));
        let (verdict, ..) = run_args(
            None,
            &by_deployment,
            vec![recorded(&[a_failed, standalone(102, &["HEALTHY"])])],
        )
        .await;
        assert_eq!(verdict.unwrap(), Verdict::Done);

        let mut combined = args(&["--deployment", "103", "--run", "8", "--attempt", "2"]);
        combined.follow(&produced, false);
        assert_eq!((combined.run, combined.attempt), (Some(8), Some(2)));
        let mut in_run = deploy("deploy", &[2], &["HEALTHY"], &[]);
        in_run["workflow_run_id"] = json!(8);
        in_run["github_deployment_ids"] = json!([103]);
        let (verdict, ..) = run_args(None, &combined, vec![recorded(&[in_run])]).await;
        assert_eq!(verdict.unwrap(), Verdict::Done);

        let mut explicit = args(&[
            "--commit",
            "0123456789abcdef0123456789abcdef01234567",
            "--run",
            "8",
        ]);
        explicit.follow(&produced, false);
        assert_eq!(
            explicit.commit.as_deref(),
            Some("0123456789abcdef0123456789abcdef01234567")
        );
        assert_eq!((explicit.run, explicit.attempt), (Some(8), None));
        assert!(!explicit.needs_producing_run(false));
        assert!(!args(&["--commit", COMMIT, "--aws-run", execution]).needs_producing_run(false));
        assert!(!args(&["--run", "8"]).needs_producing_run(true));
        assert!(args(&["--run", "8"]).needs_producing_run(false));
        assert!(args(&["--commit", COMMIT]).needs_producing_run(true));
        assert!(!args(&["--commit", COMMIT, "--deployment", "9"]).needs_producing_run(false));
        let mut aws_reader = args(&["--aws-run", execution]);
        aws_reader.follow(&produced, false);
        assert_eq!((aws_reader.run, aws_reader.attempt), (None, None));
        let mut cloud_build = args(&[]);
        cloud_build.follow(&produced, true);
        assert_eq!(cloud_build.commit, None);
        for unreadable in [
            json!({}),
            json!({ "workflow_run": { "head_sha": "", "id": 7 } }),
        ] {
            assert!(ProducingRun::parse(unreadable.to_string().as_bytes()).is_err());
        }
    }

    /// A `--task` that matches a deploy in only one Proofline environment of a
    /// commit deployed to two is not ambiguous: the selected deploy is read on
    /// its own. Only a selection that still spans environments is refused.
    #[tokio::test(start_paused = true)]
    async fn a_task_selecting_one_environment_is_not_refused_as_ambiguous() {
        let a = "0190f3a0-0000-7000-8000-0000000000a1";
        let b = "0190f3a0-0000-7000-8000-0000000000b2";
        let mut web = deploy("deploy:web", &[1], &["HEALTHY"], &[]);
        web["environment_id"] = json!(a);
        let mut api = deploy("deploy:api", &[1], &["HEALTHY"], &[]);
        api["environment_id"] = json!(b);
        let both = recorded(&[web, api]);

        let (verdict, ..) = run(None, &["--task", "deploy:web"], vec![both.clone()]).await;
        assert_eq!(verdict.unwrap(), Verdict::Done);

        let (verdict, ..) = run(None, &[], vec![both]).await;
        let error = verdict.unwrap_err().to_string();
        assert!(
            error.contains("more than one Proofline environment"),
            "{error}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn colliding_deploy_labels_identify_the_regressed_deploy() {
        let a = "0190f3a0-0000-7000-8000-0000000000a1";
        let b = "0190f3a0-0000-7000-8000-0000000000b2";
        let healthy = || deploy("deploy:api", &[1], &["HEALTHY"], &[]);
        let regressed = || deploy("deploy:api", &[1], &["REGRESSED"], &[]);
        let in_environment = |mut deploy: Value, environment: &str| {
            deploy["environment_id"] = json!(environment);
            deploy["github_deployment_ids"] = json!([101]);
            deploy
        };
        let standalone = |mut deploy: Value, id: i64| {
            deploy["workflow_run_id"] = Value::Null;
            deploy["workflow_run_attempt"] = Value::Null;
            deploy["workflow_run_attempts"] = json!([]);
            deploy["github_deployment_ids"] = json!([id]);
            deploy
        };
        let aws = |mut deploy: Value, environment: &str| {
            deploy["environment_id"] = json!(environment);
            deploy["aws_provider"] = json!("AWS_CODEPIPELINE");
            deploy["aws_run_id"] = json!("execution-1");
            deploy
        };
        // Amplify reuses a job ID on another branch of the same app, so two
        // jobs share the run ID and environment; only their pages differ.
        let amplify = |mut deploy: Value, page: u32| {
            deploy["aws_provider"] = json!("AWS_AMPLIFY");
            deploy["aws_run_id"] = json!("d1abc:main:7");
            deploy["deploy_url"] =
                json!(format!("https://console.proofline.example/deploys/{page}"));
            deploy
        };
        // Pre-grouping Actions jobs of one run, attempt and task were
        // recorded as separate deploys, each with its own GitHub deployment.
        let legacy = |mut deploy: Value, id: i64| {
            deploy["github_deployment_ids"] = json!([id]);
            deploy
        };
        for (pair, base, suffixes) in [
            (
                [in_environment(healthy(), a), in_environment(regressed(), b)],
                "production deploy:api run 7 attempt 1",
                [
                    format!(" [Proofline environment {a}]"),
                    format!(" [Proofline environment {b}]"),
                ],
            ),
            (
                [standalone(healthy(), 101), standalone(regressed(), 102)],
                "production deploy:api",
                [
                    " [GitHub deployment 101]".to_owned(),
                    " [GitHub deployment 102]".to_owned(),
                ],
            ),
            (
                [aws(healthy(), a), aws(regressed(), b)],
                "CodePipeline run execution-1",
                [
                    format!(" [Proofline environment {a}]"),
                    format!(" [Proofline environment {b}]"),
                ],
            ),
            (
                [amplify(healthy(), 11), amplify(regressed(), 12)],
                "Amplify run d1abc:main:7",
                [
                    " [deploy https://console.proofline.example/deploys/11]".to_owned(),
                    " [deploy https://console.proofline.example/deploys/12]".to_owned(),
                ],
            ),
            (
                [legacy(healthy(), 201), legacy(regressed(), 202)],
                "production deploy:api run 7 attempt 1",
                [
                    " [GitHub deployment 201]".to_owned(),
                    " [GitHub deployment 202]".to_owned(),
                ],
            ),
        ] {
            let [healthy, regressed] = suffixes.map(|suffix| format!("{base}{suffix}"));
            let (verdict, _, _, out) =
                run_args_with_delay(None, &args(&[]), vec![recorded(&pair)], Duration::ZERO).await;
            assert_eq!(verdict.unwrap(), Verdict::Regressed);
            let out = String::from_utf8(out).unwrap();
            let mut lines = out.lines();
            assert!(
                lines
                    .next()
                    .unwrap()
                    .starts_with(&format!("{healthy}: LANDING HEALTHY")),
                "{out}"
            );
            assert!(
                lines
                    .next()
                    .unwrap()
                    .starts_with(&format!("{regressed}: LANDING REGRESSED")),
                "{out}"
            );
            assert!(lines.next().is_none(), "{out}");

            let pair = pair.map(|deploy| serde_json::from_value::<CommitDeploy>(deploy).unwrap());
            let judged = pair
                .each_ref()
                .map(|deploy| (deploy, judge(deploy, Until::Landing)));
            let last = ending(
                Verdict::Regressed,
                &judged,
                2,
                "acme/app",
                COMMIT,
                "LANDING",
                30,
            );
            assert_eq!(
                last,
                format!(
                    "A deploy of acme/app at {COMMIT} failed or recorded REGRESSED: {regressed} recorded REGRESSED at LANDING."
                )
            );
            assert_eq!(
                causes(&judged[1..]),
                format!("{base} recorded REGRESSED at LANDING")
            );
        }
    }

    /// Deploys of several tasks that can no longer record the check for
    /// different reasons each keep their reason and page in the last line,
    /// beside a healthy sibling; a sibling still waiting keeps the poll alive.
    #[tokio::test(start_paused = true)]
    async fn mixed_terminal_reasons_name_each_deploy() {
        let at = |mut deploy: Value, page: u32, state: Option<&str>| {
            deploy["deploy_url"] =
                json!(format!("https://console.proofline.example/deploys/{page}"));
            if let Some(state) = state {
                deploy["state"] = json!(state);
            }
            deploy
        };
        let healthy = at(deploy("deploy", &[1], &["HEALTHY"], &[]), 1, None);
        let superseded = at(deploy("deploy:api", &[1], &["SUPERSEDED"], &[]), 2, None);
        let inactive = at(deploy("deploy:web", &[1], &[], &[]), 3, Some("INACTIVE"));
        let unverified = at(deploy("deploy:jobs", &[1], &[], &[]), 4, Some("UNVERIFIED"));
        let waiting = at(deploy("deploy:worker", &[1], &[], &[]), 5, None);

        let mixed = [
            healthy.clone(),
            superseded.clone(),
            inactive.clone(),
            unverified,
        ];
        let (verdict, reads, _) = run(None, &[], vec![recorded(&mixed)]).await;
        assert_eq!(verdict.unwrap(), Verdict::NotComplete);
        assert_eq!(reads, 1, "no deploy can still record the check");
        let mixed = mixed.map(|deploy| serde_json::from_value::<CommitDeploy>(deploy).unwrap());
        let judged: Vec<_> = mixed
            .iter()
            .map(|deploy| (deploy, judge(deploy, Until::Landing)))
            .collect();
        assert_eq!(
            ending(
                Verdict::NotComplete,
                &judged,
                4,
                "acme/app",
                COMMIT,
                "LANDING",
                0
            ),
            format!(
                "The LANDING check will not be recorded for 3 deploys of acme/app at {COMMIT}. \
                 A later deploy replaced the deploy before the check: https://console.proofline.example/deploys/2. \
                 The deploy never landed: https://console.proofline.example/deploys/3. \
                 Proofline has no Verify result for the deploy: https://console.proofline.example/deploys/4. \
                 The result is not established."
            )
        );
        // One reason keeps its own message, healthy sibling or not.
        let single = [healthy, inactive.clone()]
            .map(|deploy| serde_json::from_value::<CommitDeploy>(deploy).unwrap());
        let judged: Vec<_> = single
            .iter()
            .map(|deploy| (deploy, judge(deploy, Until::Landing)))
            .collect();
        assert!(
            ending(
                Verdict::NotComplete,
                &judged,
                2,
                "acme/app",
                COMMIT,
                "LANDING",
                0
            )
            .starts_with("The LANDING check will not be recorded, because the deploy of acme/app"),
        );

        let (verdict, reads, _) = run(
            None,
            &["--timeout", "1"],
            vec![recorded(&[superseded, inactive, waiting])],
        )
        .await;
        assert_eq!(verdict.unwrap(), Verdict::NotComplete);
        assert!(reads > 1, "a waiting deploy keeps the poll alive: {reads}");
    }

    #[test]
    fn timeout_ending_names_deploys_whose_check_cannot_arrive() {
        let at = |mut deploy: Value, page: u32| {
            deploy["deploy_url"] =
                json!(format!("https://console.proofline.example/deploys/{page}"));
            serde_json::from_value::<CommitDeploy>(deploy).unwrap()
        };
        let waiting = at(deploy("deploy:worker", &[1], &[], &[]), 1);
        let superseded = at(deploy("deploy:api", &[1], &["SUPERSEDED"], &[]), 2);
        let mut inactive = deploy("deploy:web", &[1], &[], &[]);
        inactive["state"] = json!("INACTIVE");
        let inactive = at(inactive, 3);
        let mut ended = deploy("deploy:batch", &[1], &[], &[]);
        ended["verification_ended"] = json!(true);
        let ended = at(ended, 4);
        let mut unverified = deploy("deploy:jobs", &[1], &[], &[]);
        unverified["state"] = json!("UNVERIFIED");
        let unverified = at(unverified, 5);
        let healthy = at(deploy("deploy:cron", &[1], &["HEALTHY"], &[]), 6);

        for (selected, reasons) in [
            (
                &[&waiting, &superseded][..],
                "A later deploy replaced the deploy before the check: https://console.proofline.example/deploys/2. ",
            ),
            (
                &[&inactive, &waiting, &superseded, &healthy][..],
                "A later deploy replaced the deploy before the check: https://console.proofline.example/deploys/2. \
                 The deploy never landed: https://console.proofline.example/deploys/3. ",
            ),
            (
                &[&ended, &unverified, &waiting][..],
                "Verify stopped checking the deploy before the check: https://console.proofline.example/deploys/4. \
                 Proofline has no Verify result for the deploy: https://console.proofline.example/deploys/5. ",
            ),
            (&[&waiting][..], ""),
        ] {
            let judged: Vec<_> = selected
                .iter()
                .map(|&deploy| (deploy, judge(deploy, Until::Landing)))
                .collect();
            assert_eq!(
                ending(
                    Verdict::NotComplete,
                    &judged,
                    judged.len(),
                    "acme/app",
                    COMMIT,
                    "LANDING",
                    5,
                ),
                format!(
                    "The LANDING check was not recorded after 5 minutes. {reasons}The result is not established."
                )
            );
        }
    }

    /// A deploy whose Verify checks stopped before the checkpoint reads
    /// differently from one with no Verify result at all.
    #[test]
    fn single_ending_tells_an_ended_verify_from_none() {
        let at = |mut deploy: Value| {
            deploy["deploy_url"] = json!("https://console.proofline.example/deploys/1");
            serde_json::from_value::<CommitDeploy>(deploy).unwrap()
        };
        let mut ended = deploy("deploy", &[1], &[], &[]);
        ended["verification_ended"] = json!(true);
        let mut unverified = deploy("deploy", &[1], &[], &[]);
        unverified["state"] = json!("UNVERIFIED");
        for (selected, expected) in [
            (
                at(ended),
                format!(
                    "Verify stopped checking the deploy of acme/app at {COMMIT} before the LANDING check, \
                     so that check will not be recorded: https://console.proofline.example/deploys/1. \
                     The result is not established."
                ),
            ),
            (
                at(unverified),
                format!(
                    "Proofline has no Verify result for the deploy of acme/app at {COMMIT}, \
                     as when Verify was off at its landing: https://console.proofline.example/deploys/1. \
                     The result is not established."
                ),
            ),
        ] {
            let judged = [(&selected, judge(&selected, Until::Landing))];
            assert_eq!(
                ending(
                    Verdict::NotComplete,
                    &judged,
                    1,
                    "acme/app",
                    COMMIT,
                    "LANDING",
                    0
                ),
                expected
            );
        }
    }

    /// A ref is refused before anything is read, and the day check needs an
    /// explicit wait.
    #[test]
    fn a_ref_and_an_implicit_day_wait_are_refused() {
        assert!(ci_commit(Some("main")).is_err());
        assert!(ci_commit(Some("89abcdef0123")).is_err());
        assert!(args(&["--until", "1d"]).timeout_minutes().is_err());
        for (flags, until_due) in [
            (&["--until", "20m"][..], true),
            (&["--until", "1h"][..], true),
            (&[][..], true),
            (&["--timeout", "30"][..], false),
            (&["--until", "1h", "--timeout", "5"][..], false),
        ] {
            assert_eq!(args(flags).waits_until_due(), until_due, "{flags:?}");
        }
        assert_eq!(
            args(&["--until", "1d", "--timeout", "1560"])
                .timeout_minutes()
                .unwrap(),
            1560
        );
        assert!(
            Cli::try_parse_from(["proofline", "ci", "deploy", "--attempt", "2"]).is_err(),
            "--attempt names an attempt of --run"
        );
    }

    /// A GitLab CI job on GitLab.com or a self-managed host reads deploys
    /// with its ID token, a GitHub Actions job with its OIDC token, and a set
    /// token wins over both. A GitLab job without the token is refused in
    /// GitLab's terms.
    #[test]
    fn a_ci_deploy_job_reads_with_the_token_its_provider_signs() {
        use base64::Engine as _;
        let origin = Origin::parse("https://proofline.acme.example").unwrap();
        let encode = |part: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(part);
        let id_token = format!(
            "{}.{}.signature",
            encode("{}"),
            encode(r#"{"aud":"https://proofline.acme.example/ci"}"#)
        );
        let job = |server: &'static str, token: Option<String>| {
            move |name: &str| match name {
                "GITLAB_CI" => Some("true".to_owned()),
                "CI_SERVER_URL" => Some(server.to_owned()),
                gitlab_ci::ID_TOKEN => token.clone(),
                _ => None,
            }
        };
        let github = || {
            Some(github_actions::Issuer::new(
                "https://token.actions.example/issue".parse().unwrap(),
                SecretString::from("request-token"),
            ))
        };
        for server in ["https://gitlab.com", "https://gitlab.acme.example"] {
            let chosen =
                JobCredential::choose(None, &origin, None, job(server, Some(id_token.clone())));
            assert!(
                matches!(chosen, Ok(JobCredential::GitLab(_))),
                "{server}: {chosen:?}"
            );
            let refused = JobCredential::choose(None, &origin, None, job(server, None))
                .unwrap_err()
                .to_string();
            assert!(
                refused.contains("GitLab CI job has no PROOFLINE_ID_TOKEN")
                    && !refused.contains("GitHub"),
                "{refused}"
            );
            let stored = JobCredential::choose(
                Some(SecretString::from("plt_token")),
                &origin,
                None,
                job(server, None),
            );
            assert!(matches!(stored, Ok(JobCredential::Stored(Some(_)))));
        }
        assert!(matches!(
            JobCredential::choose(None, &origin, github(), |_| None),
            Ok(JobCredential::GitHubActions(_))
        ));
        assert!(matches!(
            JobCredential::choose(None, &origin, None, |_| None),
            Ok(JobCredential::Stored(None))
        ));
    }
}
