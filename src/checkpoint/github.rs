use std::collections::BTreeSet;
use std::time::Duration;

use reqwest::StatusCode;
use secrecy::{ExposeSecret as _, SecretString};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use url::Url;

const API: &str = "https://api.github.com/";
const RESPONSE_LIMIT: usize = 1 << 20;
const PAGE_SIZE: usize = 100;
const PAGE_LIMIT: usize = 10;
const COLLECTION_DEADLINE: Duration = Duration::from_secs(30);
const ATTEMPTS: usize = 3;

#[derive(Debug, thiserror::Error)]
pub(super) enum CollectError {
    #[error("{0}")]
    Rejected(String),
    #[error("{0}")]
    Unavailable(String),
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(super) struct Repository {
    pub(super) id: u64,
    pub(super) full_name: String,
    #[serde(default)]
    pub(super) fork: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(super) struct Run {
    pub(super) id: u64,
    pub(super) run_attempt: u64,
    pub(super) workflow_id: u64,
    pub(super) event: String,
    pub(super) head_sha: String,
    pub(super) status: String,
    pub(super) conclusion: Option<String>,
    pub(super) html_url: Option<String>,
    pub(super) repository: Repository,
    pub(super) head_repository: Option<Repository>,
    pub(super) created_at: Option<String>,
    pub(super) updated_at: Option<String>,
    pub(super) run_started_at: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(super) struct Workflow {
    pub(super) id: u64,
    pub(super) path: String,
    pub(super) state: String,
    pub(super) html_url: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(super) struct Job {
    pub(super) id: u64,
    pub(super) run_id: Option<u64>,
    pub(super) run_attempt: Option<u64>,
    pub(super) head_sha: Option<String>,
    pub(super) name: String,
    pub(super) status: String,
    pub(super) conclusion: Option<String>,
    pub(super) html_url: Option<String>,
    pub(super) started_at: Option<String>,
    pub(super) completed_at: Option<String>,
}

#[derive(Debug, Clone)]
pub(super) struct Collected {
    pub(super) run: Run,
    pub(super) workflow: Workflow,
    pub(super) jobs: Vec<Job>,
}

#[derive(Debug, Deserialize)]
struct JobsPage {
    total_count: usize,
    jobs: Vec<Job>,
}

#[derive(Debug)]
pub(super) struct Collector {
    client: reqwest::Client,
    origin: Url,
    token: Option<SecretString>,
}

impl Collector {
    pub(super) fn github() -> anyhow::Result<Self> {
        let token = std::env::var("GH_TOKEN")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .or_else(|| {
                std::env::var("GITHUB_TOKEN")
                    .ok()
                    .filter(|value| !value.trim().is_empty())
            })
            .map(SecretString::from);
        Self::new(Url::parse(API)?, token)
    }

    fn new(origin: Url, token: Option<SecretString>) -> anyhow::Result<Self> {
        let client = crate::api::client_builder()
            .connect_timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("proofline-checkpoint/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self {
            client,
            origin,
            token,
        })
    }

    pub(super) async fn collect(
        &self,
        repository: &str,
        run_id: u64,
        attempt: u64,
    ) -> Result<Collected, CollectError> {
        tokio::time::timeout(
            COLLECTION_DEADLINE,
            self.collect_within_deadline(repository, run_id, attempt),
        )
        .await
        .unwrap_or_else(|_| {
            Err(CollectError::Unavailable(
                "GitHub evidence collection exceeded 30 seconds".to_owned(),
            ))
        })
    }

    async fn collect_within_deadline(
        &self,
        repository: &str,
        run_id: u64,
        attempt: u64,
    ) -> Result<Collected, CollectError> {
        let run: Run = self
            .get(self.url(&[
                "repos",
                repository.split('/').next().unwrap_or_default(),
                repository.split('/').nth(1).unwrap_or_default(),
                "actions",
                "runs",
                &run_id.to_string(),
                "attempts",
                &attempt.to_string(),
            ])?)
            .await?;
        if run.id != run_id || run.run_attempt != attempt {
            return Err(CollectError::Rejected(format!(
                "GitHub returned run {} attempt {} for requested run {run_id} attempt {attempt}",
                run.id, run.run_attempt
            )));
        }
        let workflow: Workflow = self
            .get(self.url(&[
                "repos",
                repository.split('/').next().unwrap_or_default(),
                repository.split('/').nth(1).unwrap_or_default(),
                "actions",
                "workflows",
                &run.workflow_id.to_string(),
            ])?)
            .await?;
        if workflow.id != run.workflow_id {
            return Err(CollectError::Rejected(format!(
                "GitHub returned workflow {} for run workflow {}",
                workflow.id, run.workflow_id
            )));
        }

        let mut jobs = Vec::new();
        let mut job_ids = BTreeSet::new();
        let mut expected_total = None;
        for page in 1..=PAGE_LIMIT {
            let mut url = self.url(&[
                "repos",
                repository.split('/').next().unwrap_or_default(),
                repository.split('/').nth(1).unwrap_or_default(),
                "actions",
                "runs",
                &run_id.to_string(),
                "attempts",
                &attempt.to_string(),
                "jobs",
            ])?;
            url.query_pairs_mut()
                .append_pair("per_page", &PAGE_SIZE.to_string())
                .append_pair("page", &page.to_string());
            let response: JobsPage = self.get(url).await?;
            if let Some(total) = expected_total {
                if total != response.total_count {
                    return Err(CollectError::Unavailable(
                        "GitHub changed the job count during pagination".to_owned(),
                    ));
                }
            } else {
                expected_total = Some(response.total_count);
            }
            let count = response.jobs.len();
            for job in response.jobs {
                if !job_ids.insert(job.id) {
                    return Err(CollectError::Rejected(format!(
                        "GitHub returned job {} more than once",
                        job.id
                    )));
                }
                if job.run_id.is_some_and(|id| id != run_id)
                    || job.run_attempt.is_some_and(|value| value != attempt)
                    || job
                        .head_sha
                        .as_deref()
                        .is_some_and(|sha| !sha.eq_ignore_ascii_case(&run.head_sha))
                {
                    return Err(CollectError::Rejected(format!(
                        "GitHub job {} does not belong to the selected run identity",
                        job.id
                    )));
                }
                jobs.push(job);
            }
            let total = expected_total.unwrap_or_default();
            if jobs.len() >= total {
                if jobs.len() != total {
                    return Err(CollectError::Rejected(
                        "GitHub returned more jobs than its declared total".to_owned(),
                    ));
                }
                break;
            }
            if count < PAGE_SIZE {
                return Err(CollectError::Unavailable(
                    "GitHub ended job pagination before the declared total".to_owned(),
                ));
            }
        }
        if jobs.len() != expected_total.unwrap_or_default() {
            return Err(CollectError::Unavailable(format!(
                "GitHub job pagination exceeded the {PAGE_LIMIT}-page limit"
            )));
        }
        Ok(Collected {
            run,
            workflow,
            jobs,
        })
    }

    fn url(&self, segments: &[&str]) -> Result<Url, CollectError> {
        let mut url = self.origin.clone();
        let mut path = url.path_segments_mut().map_err(|()| {
            CollectError::Rejected("GitHub API origin cannot contain path segments".to_owned())
        })?;
        path.clear();
        path.extend(segments);
        drop(path);
        Ok(url)
    }

    async fn get<T: DeserializeOwned>(&self, url: Url) -> Result<T, CollectError> {
        for request_attempt in 0..ATTEMPTS {
            let mut request = self
                .client
                .get(url.clone())
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28");
            if let Some(token) = &self.token {
                request = request.bearer_auth(token.expose_secret());
            }
            let response = match request.send().await {
                Ok(response) => response,
                Err(error) if request_attempt + 1 < ATTEMPTS => {
                    retry_delay(request_attempt, None).await;
                    if error.is_builder() {
                        return Err(CollectError::Rejected(
                            "GitHub request could not be constructed".to_owned(),
                        ));
                    }
                    continue;
                }
                Err(error) => {
                    return Err(CollectError::Unavailable(if error.is_timeout() {
                        "GitHub request timed out".to_owned()
                    } else {
                        "GitHub could not be reached".to_owned()
                    }));
                }
            };
            let status = response.status();
            if status.is_success() {
                let bytes = bounded_body(response).await?;
                return serde_json::from_slice(&bytes).map_err(|_| {
                    CollectError::Rejected("GitHub returned malformed metadata".to_owned())
                });
            }
            let rate_limited = status == StatusCode::TOO_MANY_REQUESTS
                || status == StatusCode::FORBIDDEN
                    && (response.headers().get("retry-after").is_some()
                        || response
                            .headers()
                            .get("x-ratelimit-remaining")
                            .is_some_and(|value| value == "0"));
            let temporary = rate_limited || status.is_server_error();
            if temporary && request_attempt + 1 < ATTEMPTS {
                let retry_after = response
                    .headers()
                    .get("retry-after")
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| value.parse::<u64>().ok());
                retry_delay(request_attempt, retry_after).await;
                continue;
            }
            if temporary {
                return Err(CollectError::Unavailable(if rate_limited {
                    "GitHub rate limited evidence collection".to_owned()
                } else {
                    format!("GitHub evidence service returned HTTP {status}")
                }));
            }
            return Err(CollectError::Rejected(match status {
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                    "GitHub refused the evidence credential".to_owned()
                }
                StatusCode::NOT_FOUND => {
                    "GitHub could not find the selected repository, run, attempt or workflow"
                        .to_owned()
                }
                _ => format!("GitHub refused evidence collection with HTTP {status}"),
            }));
        }
        Err(CollectError::Unavailable(
            "GitHub evidence collection exhausted its retry budget".to_owned(),
        ))
    }
}

async fn bounded_body(mut response: reqwest::Response) -> Result<Vec<u8>, CollectError> {
    if response
        .content_length()
        .is_some_and(|length| length > RESPONSE_LIMIT as u64)
    {
        return Err(CollectError::Rejected(
            "GitHub metadata response exceeded 1 MiB".to_owned(),
        ));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|error| {
        CollectError::Unavailable(if error.is_timeout() {
            "GitHub metadata body timed out".to_owned()
        } else {
            "GitHub metadata body could not be read".to_owned()
        })
    })? {
        if body.len().saturating_add(chunk.len()) > RESPONSE_LIMIT {
            return Err(CollectError::Rejected(
                "GitHub metadata response exceeded 1 MiB".to_owned(),
            ));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

async fn retry_delay(attempt: usize, retry_after: Option<u64>) {
    let fallback = 200_u64.saturating_mul(1_u64 << attempt);
    let milliseconds = retry_after
        .map_or(fallback, |seconds| seconds.saturating_mul(1_000))
        .min(2_000);
    tokio::time::sleep(Duration::from_millis(milliseconds)).await;
}

pub(super) fn safe_link(value: Option<&str>) -> Option<String> {
    let url = Url::parse(value?).ok()?;
    (url.scheme() == "https" && url.host_str() == Some("github.com")).then(|| url.to_string())
}

#[cfg(test)]
impl Collector {
    pub(super) fn test(origin: Url) -> anyhow::Result<Self> {
        Self::new(origin, None)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;

    #[tokio::test]
    async fn attempt_specific_collection_keeps_run_workflow_and_job_identity() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = vec![0_u8; 8_192];
                let read = stream.read(&mut request).await.unwrap();
                let request = String::from_utf8_lossy(&request[..read]);
                let first = request.lines().next().unwrap_or_default();
                let body = if first.contains("/jobs?") {
                    serde_json::json!({
                        "total_count": 1,
                        "jobs": [{
                            "id": 30,
                            "run_id": 10,
                            "run_attempt": 2,
                            "head_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                            "name": "acceptance / tests",
                            "status": "completed",
                            "conclusion": "success",
                            "html_url": "https://github.com/acme/demo/actions/runs/10/job/30",
                            "started_at": "2026-11-30T00:00:00Z",
                            "completed_at": "2026-11-30T00:01:00Z"
                        }]
                    })
                } else if first.contains("/workflows/") {
                    serde_json::json!({
                        "id": 20,
                        "path": ".github/workflows/check.yml",
                        "state": "active",
                        "html_url": "https://github.com/acme/demo/actions/workflows/check.yml"
                    })
                } else {
                    serde_json::json!({
                        "id": 10,
                        "run_attempt": 2,
                        "workflow_id": 20,
                        "event": "push",
                        "head_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                        "status": "completed",
                        "conclusion": "success",
                        "html_url": "https://github.com/acme/demo/actions/runs/10",
                        "repository": {"id": 7, "full_name": "acme/demo", "fork": false},
                        "head_repository": {"id": 7, "full_name": "acme/demo", "fork": false},
                        "created_at": "2026-11-30T00:00:00Z",
                        "updated_at": "2026-11-30T00:01:00Z",
                        "run_started_at": "2026-11-30T00:00:00Z"
                    })
                };
                let body = serde_json::to_vec(&body).unwrap();
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                stream.write_all(response.as_bytes()).await.unwrap();
                stream.write_all(&body).await.unwrap();
            }
        });
        let collector =
            Collector::test(Url::parse(&format!("http://{address}/")).unwrap()).unwrap();
        let collected = collector.collect("acme/demo", 10, 2).await.unwrap();
        assert_eq!(collected.run.head_sha, "a".repeat(40));
        assert_eq!(collected.workflow.id, 20);
        assert_eq!(collected.jobs.len(), 1);
        server.await.unwrap();
    }
}
