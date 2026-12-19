//! The review API over HTTP: bearer authentication, bounded bodies, explicit
//! timeouts, no redirects, and bounded retries for reads.

use std::sync::Arc;
use std::time::Duration;

use reqwest::{Method, StatusCode, header};
use secrecy::{ExposeSecret as _, SecretString};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use url::Url;
use uuid::Uuid;

use crate::RepositoryRead;
use crate::github_actions::Renewal;
use crate::model::{
    CommitDeployVerifications, CommitReviewRequest, CommitReviewResponse, CoverageUploadRequest,
    CoverageUploadResponse, FileReviewRequest, FileReviewResponse, PatchReviewRequest,
    PatchReviewResponse, RepositoryNames, ReviewDetail, ReviewFilters, ReviewPage, RunNowMode,
    RunNowRequest, RunNowResponse, ScanRequest, ScanResponse, StopResponse,
};
use crate::origin::Origin;
use crate::text::{one_line, terminal_safe};

pub const USER_AGENT: &str = concat!("proofline-cli/", env!("CARGO_PKG_VERSION"));
const MAX_BODY: usize = 8 * 1024 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MCP_REQUEST_TIMEOUT: Duration = Duration::from_secs(35);
/// Debug builds only: the bridge tests shorten [`MCP_REQUEST_TIMEOUT`] through
/// this variable rather than wait 35 seconds for it. Release builds never read it.
#[cfg(debug_assertions)]
const MCP_TEST_TIMEOUT_MS: &str = "PROOFLINE_TEST_MCP_REQUEST_TIMEOUT_MS";
const READ_ATTEMPTS: u32 = 4;
const MAX_RETRY_AFTER: u64 = 60;

fn mcp_request_timeout() -> Duration {
    #[cfg(debug_assertions)]
    if let Some(millis) = std::env::var(MCP_TEST_TIMEOUT_MS)
        .ok()
        .and_then(|millis| millis.parse().ok())
    {
        return Duration::from_millis(millis);
    }
    MCP_REQUEST_TIMEOUT
}

/// Shared by command help, human-readable beta refusals and conditional hints.
pub(crate) const PRIVATE_BETA_GUIDANCE: &str = "An organization administrator can open Settings → Workspace → General & Notifications → Private beta, \
     select “Show features in private beta” and choose “Request access” for the feature.";

/// Formats [`PRIVATE_BETA_GUIDANCE`] as a subordinate clause naming one
/// feature (for example `"Verify"`), so conditional hints reuse the same
/// request steps once without asserting admission status.
pub(crate) fn private_beta_request_for(feature: &str) -> String {
    let steps = PRIVATE_BETA_GUIDANCE
        .strip_prefix("An ")
        .and_then(|rest| rest.strip_suffix(" for the feature."))
        .expect("PRIVATE_BETA_GUIDANCE starts with `An ` and ends with ` for the feature.`");
    format!("an {steps} for {feature}.")
}

/// Formats a `private_beta_required` refusal so it always tells an organization
/// administrator where to request access, without duplicating guidance the
/// server already supplied.
pub(crate) fn format_private_beta_message(detail: &str) -> String {
    const WORKSPACE_PATH: &str = "Settings → Workspace → General & Notifications → Private beta";
    let cleaned = one_line(detail);
    let trimmed = cleaned.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("forbidden") {
        return format!(
            "This feature is in private beta for this organization. {PRIVATE_BETA_GUIDANCE}"
        );
    }
    if trimmed.contains(WORKSPACE_PATH)
        || trimmed.contains("Settings -> Workspace -> General & Notifications -> Private beta")
    {
        return trimmed.to_owned();
    }
    for legacy_suffix in [
        "An organization administrator can request access in Settings → Organization → Private beta.",
        "An organization administrator can request access in Settings -> Organization -> Private beta.",
        "An organization administrator can request access in Settings → Private beta.",
        "An organization administrator can request access in Settings -> Private beta.",
        "An organization administrator can request access in the console.",
        "An organization administrator can request access on the Private beta page of the organization's settings.",
        "An organization administrator can request access on the Private beta page of the organization's settings in the Proofline console.",
        "An organization administrator can ask for them on the Private beta page of the organization's settings in the Proofline console.",
    ] {
        if let Some(prefix) = trimmed.strip_suffix(legacy_suffix) {
            let prefix = prefix.trim_end();
            return if prefix.is_empty() {
                PRIVATE_BETA_GUIDANCE.to_owned()
            } else {
                format!("{prefix} {PRIVATE_BETA_GUIDANCE}")
            };
        }
    }
    // Keep instructions phrased differently by the server, updating only the path.
    for old_path in [
        "Settings → Organization → Private beta",
        "Settings -> Organization -> Private beta",
    ] {
        if trimmed.contains(old_path) {
            return trimmed.replace(old_path, WORKSPACE_PATH);
        }
    }
    if trimmed.ends_with(['.', '!', '?']) {
        format!("{trimmed} {PRIVATE_BETA_GUIDANCE}")
    } else {
        format!("{trimmed}. {PRIVATE_BETA_GUIDANCE}")
    }
}

/// Returns the actionable refusal line for an MCP tool result whose structured
/// error code is `PRIVATE_BETA_REQUIRED`.
pub(crate) fn private_beta_tool_refusal(value: &serde_json::Value) -> Option<String> {
    let is_error = value.get("isError").and_then(serde_json::Value::as_bool) == Some(true);
    if !is_error {
        return None;
    }
    if value
        .pointer("/structuredContent/error/code")
        .and_then(serde_json::Value::as_str)
        != Some("PRIVATE_BETA_REQUIRED")
    {
        return None;
    }
    let detail = value
        .pointer("/structuredContent/error/message")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    Some(format_private_beta_message(detail))
}

#[derive(Debug)]
pub enum ApiError {
    Problem {
        origin: String,
        status: u16,
        detail: String,
        /// The problem's `code` extension member, the cause the server
        /// names for a refusal a caller acts on.
        code: Option<String>,
        /// The RFC 9457 `type`, such as `urn:proofline:api:v2:key_locked`.
        problem_type: Option<String>,
        /// The recovery members of a recognized API v2 configuration
        /// problem. `None` when the type is another one or its members are
        /// missing or malformed.
        configuration: Option<Box<ConfigurationProblem>>,
    },
    Transport {
        origin: String,
        reason: String,
    },
    Protocol {
        origin: String,
        reason: String,
    },
    /// A CI job's credential could not be renewed before a request: the
    /// runner issued no identity, or the exchange named another organization.
    Renewal {
        reason: String,
        transient: bool,
    },
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Problem {
                status: 403,
                detail,
                code: Some(code),
                ..
            } if code == "private_beta_required" => {
                write!(f, "{}", format_private_beta_message(detail))
            }
            Self::Problem {
                origin,
                status,
                detail,
                ..
            } => write!(f, "{origin} returned HTTP {status}: {detail}"),
            Self::Transport { origin, reason } => write!(f, "could not reach {origin}: {reason}"),
            Self::Protocol { origin, reason } => {
                write!(f, "{origin} sent a response this CLI cannot read: {reason}")
            }
            Self::Renewal { reason, .. } => {
                write!(f, "could not renew this job's credential: {reason}")
            }
        }
    }
}

impl std::error::Error for ApiError {}

impl ApiError {
    /// Whether another read could succeed: the request did not reach
    /// Proofline or timed out, Proofline answered with a 5xx status, or an
    /// issuer transport or server failure interrupted credential renewal.
    /// A refusal or an unreadable answer is not transient.
    pub(crate) const fn transient(&self) -> bool {
        match self {
            Self::Transport { .. } => true,
            Self::Problem { status, .. } => *status >= 500,
            Self::Protocol { .. } => false,
            Self::Renewal { transient, .. } => *transient,
        }
    }
}

/// Closed transport failures for the stdio bridge. Upstream bodies and client
/// diagnostics never become a JSON-RPC error or a terminal message.
#[derive(Debug, thiserror::Error)]
pub(crate) enum McpHttpError {
    #[error("the MCP server refused the request with HTTP {0}")]
    Http(u16),
    #[error("the MCP request timed out")]
    Timeout,
    #[error("the MCP server could not be reached")]
    Transport,
    #[error("the MCP server changed the JSON-only stateless transport")]
    Protocol,
    #[error("the MCP response body exceeds 8 MiB")]
    TooLarge,
}

impl McpHttpError {
    fn transport(error: &reqwest::Error) -> Self {
        if error.is_timeout() {
            Self::Timeout
        } else {
            Self::Transport
        }
    }
}

#[derive(Debug)]
enum BodyError {
    Transport(reqwest::Error),
    TooLarge,
}

async fn read_body(mut response: reqwest::Response) -> Result<Vec<u8>, BodyError> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(BodyError::Transport)? {
        if chunk.len() > MAX_BODY - body.len() {
            return Err(BodyError::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn json_content_type(headers: &header::HeaderMap) -> bool {
    let mut values = headers.get_all(header::CONTENT_TYPE).iter();
    let Some(value) = values.next() else {
        return false;
    };
    values.next().is_none()
        && value.to_str().is_ok_and(|value| {
            value
                .split(';')
                .next()
                .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json"))
        })
}

impl ApiError {
    pub const fn status(&self) -> Option<u16> {
        match self {
            Self::Problem { status, .. } => Some(*status),
            Self::Transport { .. } | Self::Protocol { .. } | Self::Renewal { .. } => None,
        }
    }

    /// The refusal's `code`, such as `repository_write_access_required`.
    pub fn code(&self) -> Option<&str> {
        match self {
            Self::Problem { code, .. } => code.as_deref(),
            Self::Transport { .. } | Self::Protocol { .. } | Self::Renewal { .. } => None,
        }
    }

    /// Whether the server refused the request with `403` and problem code `private_beta_required`.
    pub fn is_private_beta_required(&self) -> bool {
        matches!(
            self,
            Self::Problem {
                status: 403,
                code: Some(code),
                ..
            } if code == "private_beta_required"
        )
    }

    /// The problem's RFC 9457 `type`. Branch on this, not on the detail.
    pub fn problem_type(&self) -> Option<&str> {
        match self {
            Self::Problem { problem_type, .. } => problem_type.as_deref(),
            Self::Transport { .. } | Self::Protocol { .. } | Self::Renewal { .. } => None,
        }
    }

    /// The recovery members of an API v2 configuration refusal.
    pub fn configuration(&self) -> Option<&ConfigurationProblem> {
        match self {
            Self::Problem { configuration, .. } => configuration.as_deref(),
            Self::Transport { .. } | Self::Protocol { .. } | Self::Renewal { .. } => None,
        }
    }
}

/// The validation route's answer to a draft configuration file.
pub(crate) enum FileValidation {
    /// 200: the body names the file's status and its notices.
    Answered(serde_json::Value),
    /// 422 `invalid_configuration`: the server refused the file, with or
    /// without located errors.
    Refused(serde_json::Value),
}

#[derive(Deserialize)]
struct Problem {
    #[serde(rename = "type")]
    problem_type: Option<String>,
    title: Option<String>,
    detail: Option<String>,
    code: Option<String>,
}

const PROBLEM_TYPE_PREFIX: &str = "urn:proofline:api:v2:";
const INVALID_CONFIGURATION: &str = "urn:proofline:api:v2:invalid_configuration";

/// The typed recovery members of an API v2 configuration refusal, as the
/// public contract's problem types define them. Every string is
/// terminal-safe. The command decides what to do.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "type")]
pub enum ConfigurationProblem {
    /// A repository file owns `key`; change the file instead.
    #[serde(rename = "urn:proofline:api:v2:key_owned_by_file")]
    KeyOwnedByFile { key: String, owner: FileOwner },
    /// A layer locks `key`; change the lock at that layer.
    #[serde(rename = "urn:proofline:api:v2:key_locked")]
    KeyLocked { key: String, owner: LockOwner },
    /// The write waits for a human decision; do not retry it.
    #[serde(rename = "urn:proofline:api:v2:approval_required")]
    ApprovalRequired {
        approval_id: String,
        approval_url: String,
        approval_categories: Vec<String>,
    },
    /// Registry validation refused these keys.
    #[serde(rename = "urn:proofline:api:v2:invalid_configuration")]
    InvalidConfiguration { errors: Vec<ConfigurationViolation> },
}

/// The repository file, pinned commit and line that own a key.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct FileOwner {
    pub path: String,
    pub commit_sha: String,
    pub line: u64,
}

/// The layer and resource that lock a key.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct LockOwner {
    pub layer: String,
    pub resource_id: String,
}

/// One refused key and why.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ConfigurationViolation {
    pub key: String,
    pub reason: String,
}

impl ConfigurationProblem {
    /// Read the typed members of a configuration problem. Another type, or a
    /// recognized one whose members do not match, yields `None`.
    fn parse(problem_type: &str, body: &[u8]) -> Option<Self> {
        if !problem_type.starts_with(PROBLEM_TYPE_PREFIX) {
            return None;
        }
        serde_json::from_slice::<Self>(body)
            .ok()
            .map(Self::terminal_safe)
    }

    fn terminal_safe(self) -> Self {
        let safe = |text: String| terminal_safe(&text);
        match self {
            Self::KeyOwnedByFile { key, owner } => Self::KeyOwnedByFile {
                key: safe(key),
                owner: FileOwner {
                    path: safe(owner.path),
                    commit_sha: safe(owner.commit_sha),
                    line: owner.line,
                },
            },
            Self::KeyLocked { key, owner } => Self::KeyLocked {
                key: safe(key),
                owner: LockOwner {
                    layer: safe(owner.layer),
                    resource_id: safe(owner.resource_id),
                },
            },
            Self::ApprovalRequired {
                approval_id,
                approval_url,
                approval_categories,
            } => Self::ApprovalRequired {
                approval_id: safe(approval_id),
                approval_url: safe(approval_url),
                approval_categories: approval_categories.into_iter().map(safe).collect(),
            },
            Self::InvalidConfiguration { errors } => Self::InvalidConfiguration {
                errors: errors
                    .into_iter()
                    .map(|error| ConfigurationViolation {
                        key: safe(error.key),
                        reason: safe(error.reason),
                    })
                    .collect(),
            },
        }
    }
}

/// A response that arrived with an HTTP status, and its bounded body.
pub struct Reply {
    pub headers: header::HeaderMap,
    pub status: StatusCode,
    pub body: Vec<u8>,
}

impl std::fmt::Debug for Reply {
    // A token response body carries a credential, so only its size is shown.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reply")
            .field("status", &self.status)
            .field("body_bytes", &self.body.len())
            .finish()
    }
}

/// A client builder on rustls with the *ring* provider. reqwest's own default
/// provider, aws-lc-rs, is a C build the cross-compiled release avoids, so the
/// CLI installs *ring* as the process default before any client is built.
///
/// Certificates verify against the operating system's roots. On Linux the
/// client also trusts Mozilla's roots, so a container without a CA bundle
/// still reaches Proofline.
#[expect(
    deprecated,
    reason = "ring is the only rustls provider this workspace builds"
)]
pub(crate) fn client_builder() -> reqwest::ClientBuilder {
    if rustls::crypto::ring::default_provider()
        .install_default()
        .is_err()
    {
        // A provider is already installed, which is all the client needs.
    }
    crate::tls::apply(with_bundled_roots(reqwest::Client::builder()))
}

#[cfg(all(unix, not(target_vendor = "apple")))]
fn with_bundled_roots(builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    builder.tls_certs_merge(
        webpki_root_certs::TLS_SERVER_ROOT_CERTS
            .iter()
            .filter_map(|root| reqwest::Certificate::from_der(root).ok()),
    )
}

#[cfg(not(all(unix, not(target_vendor = "apple"))))]
const fn with_bundled_roots(builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    builder
}

#[derive(Debug, Clone)]
pub struct Http {
    client: reqwest::Client,
    origin: Origin,
}

impl Http {
    pub fn new(origin: Origin) -> Result<Self, ApiError> {
        let client = client_builder()
            .user_agent(USER_AGENT)
            .timeout(REQUEST_TIMEOUT)
            .connect_timeout(Duration::from_secs(10))
            // A redirect would carry the credential to another origin.
            .redirect(reqwest::redirect::Policy::none())
            // Api::get owns the read retry budget; the client never replays a POST.
            .retry(reqwest::retry::never())
            .build()
            .map_err(|error| ApiError::Transport {
                origin: origin.to_string(),
                reason: error.to_string(),
            })?;
        Ok(Self { client, origin })
    }

    pub const fn origin(&self) -> &Origin {
        &self.origin
    }

    pub fn transport(&self, error: &reqwest::Error) -> ApiError {
        ApiError::Transport {
            origin: self.origin.to_string(),
            // reqwest's message names the URL, which carries no secret here.
            reason: error.to_string(),
        }
    }

    pub fn protocol(&self, reason: impl Into<String>) -> ApiError {
        ApiError::Protocol {
            origin: self.origin.to_string(),
            reason: reason.into(),
        }
    }

    /// Sends one request and reads at most 8 MiB of its body.
    pub async fn send(
        &self,
        request: reqwest::RequestBuilder,
    ) -> Result<(Reply, Option<u64>), ApiError> {
        let response = request
            .send()
            .await
            .map_err(|error| self.transport(&error))?;
        let status = response.status();
        let headers = response.headers().clone();
        let retry_after = response.headers().get(header::RETRY_AFTER).map(|value| {
            value
                .to_str()
                .ok()
                .and_then(|text| text.trim().parse::<u64>().ok())
        });
        let body = read_body(response).await.map_err(|error| match error {
            BodyError::Transport(error) => self.transport(&error),
            BodyError::TooLarge => self.protocol("the response body exceeds 8 MiB"),
        })?;
        // A present but unreadable Retry-After is refused rather than guessed.
        let retry_after = match retry_after {
            None => None,
            Some(Some(seconds)) => Some(seconds),
            Some(None) => Some(u64::MAX),
        };
        Ok((
            Reply {
                status,
                body,
                headers,
            },
            retry_after,
        ))
    }

    /// Sends one MCP POST to this origin. Check the transport metadata before
    /// reading a body, and never follow a redirect or retry a refused request.
    pub(crate) async fn mcp(
        &self,
        token: &SecretString,
        body: Vec<u8>,
        protocol: Option<&str>,
        notification: bool,
    ) -> Result<Vec<u8>, McpHttpError> {
        let mut request = self
            .client
            .post(self.origin.join(["mcp"]))
            .timeout(mcp_request_timeout())
            .bearer_auth(token.expose_secret())
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, text/event-stream")
            .header(header::ORIGIN, self.origin.as_key())
            .body(body);
        if let Some(protocol) = protocol {
            request = request.header("mcp-protocol-version", protocol);
        }
        let response = request
            .send()
            .await
            .map_err(|error| McpHttpError::transport(&error))?;
        let status = response.status();
        if !status.is_success() {
            return Err(McpHttpError::Http(status.as_u16()));
        }
        let expected_status = if notification {
            StatusCode::ACCEPTED
        } else {
            StatusCode::OK
        };
        if status != expected_status
            || response.headers().contains_key("mcp-session-id")
            || (!notification && !json_content_type(response.headers()))
        {
            return Err(McpHttpError::Protocol);
        }
        let body = read_body(response).await.map_err(|error| match error {
            BodyError::Transport(error) => McpHttpError::transport(&error),
            BodyError::TooLarge => McpHttpError::TooLarge,
        })?;
        if notification && !body.is_empty() {
            return Err(McpHttpError::Protocol);
        }
        Ok(body)
    }

    pub fn problem(&self, reply: &Reply) -> ApiError {
        let parsed = serde_json::from_slice::<Problem>(&reply.body).ok();
        let code = parsed.as_ref().and_then(|problem| problem.code.clone());
        let problem_type = parsed
            .as_ref()
            .and_then(|problem| problem.problem_type.as_deref())
            .map(terminal_safe);
        let configuration = parsed
            .as_ref()
            .and_then(|problem| problem.problem_type.as_deref())
            .and_then(|kind| ConfigurationProblem::parse(kind, &reply.body))
            .map(Box::new);
        let detail = parsed
            .and_then(|problem| problem.detail.or(problem.title))
            .map_or_else(
                || {
                    reply
                        .status
                        .canonical_reason()
                        .unwrap_or("unexpected status")
                        .to_owned()
                },
                |text| terminal_safe(&text),
            );
        ApiError::Problem {
            origin: self.origin.to_string(),
            status: reply.status.as_u16(),
            detail,
            code,
            problem_type,
            configuration,
        }
    }

    pub fn post(&self, url: Url) -> reqwest::RequestBuilder {
        self.client.post(url)
    }

    pub(crate) fn delete(&self, url: Url) -> reqwest::RequestBuilder {
        self.client.delete(url)
    }

    pub(crate) fn request(&self, method: Method, url: Url) -> reqwest::RequestBuilder {
        self.client.request(method, url)
    }

    pub fn get(&self, url: Url) -> reqwest::RequestBuilder {
        self.client.get(url)
    }
}

/// The `setup:write` and `org:configure` grants a token holds, and whether
/// the browser session that approved them still lets the token use them.
#[derive(Debug, Deserialize)]
pub(crate) struct AgentDelegation {
    pub scopes: Vec<String>,
    pub state: Option<DelegationState>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(crate) enum DelegationState {
    Active,
    Ended,
}

/// The review API, authorized by one token in one organization.
#[derive(Debug, Clone)]
pub struct Api {
    http: Http,
    credential: Credential,
    organization_id: Uuid,
}

/// The bearer of every request: a token as given, or a CI job's credential,
/// which renews itself before it expires.
#[derive(Debug, Clone)]
enum Credential {
    Fixed(SecretString),
    Renewed(Arc<Renewal>),
}

include!(concat!(env!("OUT_DIR"), "/routes.rs"));

impl Api {
    pub const fn new(http: Http, token: SecretString, organization_id: Uuid) -> Self {
        Self {
            http,
            credential: Credential::Fixed(token),
            organization_id,
        }
    }

    pub(crate) const fn renewing(http: Http, renewal: Arc<Renewal>, organization_id: Uuid) -> Self {
        Self {
            http,
            credential: Credential::Renewed(renewal),
            organization_id,
        }
    }

    pub const fn origin(&self) -> &Origin {
        self.http.origin()
    }

    pub const fn organization_id(&self) -> Uuid {
        self.organization_id
    }

    fn url(&self, tail: &[&str]) -> Url {
        self.versioned_url("v1", tail)
    }

    fn versioned_url(&self, version: &str, tail: &[&str]) -> Url {
        let organization = self.organization_id.to_string();
        let mut segments = vec!["api", version, "organizations", organization.as_str()];
        segments.extend_from_slice(tail);
        self.http.origin.join(segments)
    }

    /// A route of the `/v2` generation, which names the organization `orgs`.
    fn v2_url(&self, tail: &[&str]) -> Url {
        let organization = self.organization_id.to_string();
        let mut segments = vec!["v2", "orgs", organization.as_str()];
        segments.extend_from_slice(tail);
        self.http.origin.join(segments)
    }

    async fn request(&self, method: Method, url: Url) -> Result<reqwest::RequestBuilder, ApiError> {
        let token = match &self.credential {
            Credential::Fixed(token) => token.clone(),
            Credential::Renewed(renewal) => renewal.token().await?,
        };
        Ok(self
            .http
            .client
            .request(method, url)
            .bearer_auth(token.expose_secret())
            .header(header::ACCEPT, "application/json"))
    }

    /// GET with up to three retries on 429 and 503, honoring `Retry-After` up
    /// to 60 seconds and doubling from one second without it.
    async fn read(&self, url: Url, accept: &str) -> Result<Reply, ApiError> {
        let mut delay = 1;
        for attempt in 1..=READ_ATTEMPTS {
            let (reply, retry_after) = self
                .http
                .send(
                    self.request(Method::GET, url.clone())
                        .await?
                        .header(header::ACCEPT, accept),
                )
                .await?;
            if reply.status.is_success() {
                return Ok(reply);
            }
            let retryable = matches!(
                reply.status,
                StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE
            );
            let wait = retry_after.unwrap_or(delay);
            if !retryable || attempt == READ_ATTEMPTS || wait > MAX_RETRY_AFTER {
                return Err(self.http.problem(&reply));
            }
            tokio::time::sleep(Duration::from_secs(wait)).await;
            delay = (delay * 2).min(MAX_RETRY_AFTER);
        }
        Err(self
            .http
            .protocol("the retry budget ended without a response"))
    }

    pub(crate) async fn get(&self, url: Url) -> Result<serde_json::Value, ApiError> {
        let reply = self.read(url, "application/json").await?;
        self.decode(&reply.body)
    }

    pub(crate) async fn tool_post(
        &self,
        url: Url,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ApiError> {
        let (reply, _) = self
            .http
            .send(self.request(Method::POST, url).await?.json(body))
            .await?;
        if !reply.status.is_success() {
            return Err(self.http.problem(&reply));
        }
        self.decode(&reply.body)
    }

    /// Validate a draft repository configuration file at the generated API v2
    /// route. A valid file answers 200 with its status and notices;
    /// an invalid one answers a 422 `invalid_configuration` problem that
    /// carries the located errors, which is the command's result, not its
    /// failure. The refusal stands even when its error list is empty.
    pub(crate) async fn validate_repository_file(
        &self,
        url: Url,
        yaml: &str,
    ) -> Result<FileValidation, ApiError> {
        let body = serde_json::json!({ "yaml": yaml });
        let (reply, _) = self
            .http
            .send(self.request(Method::POST, url).await?.json(&body))
            .await?;
        if reply.status.is_success() {
            return self.decode(&reply.body).map(FileValidation::Answered);
        }
        let problem = self.http.problem(&reply);
        if reply.status == StatusCode::UNPROCESSABLE_ENTITY
            && problem.problem_type() == Some(INVALID_CONFIGURATION)
        {
            return self.decode(&reply.body).map(FileValidation::Refused);
        }
        Err(problem)
    }

    /// The open pull requests a first review can run on, at most 20.
    pub(crate) async fn list_review_candidates(
        &self,
        search: Option<&str>,
    ) -> Result<serde_json::Value, ApiError> {
        let mut url = self.url_list_review_candidates();
        if let Some(search) = search {
            url.query_pairs_mut().append_pair("search", search);
        }
        self.get(url).await
    }

    /// One repository's newest reviews that match the filters, at most 20.
    pub(crate) async fn find_repository_reviews(
        &self,
        repository: Uuid,
        pull_request_number: Option<u64>,
        head_sha: Option<&str>,
    ) -> Result<serde_json::Value, ApiError> {
        let mut url = self.url_find_repository_reviews(&repository.to_string());
        {
            let mut query = url.query_pairs_mut();
            if let Some(number) = pull_request_number {
                query.append_pair("pull_request_number", &number.to_string());
            }
            if let Some(head_sha) = head_sha {
                query.append_pair("head_sha", head_sha);
            }
        }
        self.get(url).await
    }

    pub(crate) async fn list_page(
        &self,
        repository: Option<Uuid>,
        search: Option<&str>,
        cursor: Option<&str>,
    ) -> Result<serde_json::Value, ApiError> {
        let mut url = self.url_list_reviews();
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("limit", "50");
            if let Some(repository) = repository {
                query.append_pair("repository", &repository.to_string());
            }
            // `query`, as the console's Reviews search sends it, parses
            // qualifiers such as `type:scan`; `search` matches text alone.
            if let Some(search) = search {
                query.append_pair("query", search);
            }
            if let Some(cursor) = cursor {
                query.append_pair("cursor", cursor);
            }
        }
        self.get(url).await
    }

    /// One page of a repository's pull requests, each at its latest review,
    /// without the collection's filter choices.
    pub(crate) async fn pull_request_reviews_page(
        &self,
        repository: Uuid,
        cursor: Option<&str>,
    ) -> Result<serde_json::Value, ApiError> {
        let mut url = self.url_list_reviews();
        {
            let mut query = url.query_pairs_mut();
            query
                .append_pair("limit", "50")
                .append_pair("repository", &repository.to_string())
                .append_pair("kind", "PULL_REQUEST")
                .append_pair("include_filters", "false");
            if let Some(cursor) = cursor {
                query.append_pair("cursor", cursor);
            }
        }
        self.get(url).await
    }

    pub(crate) async fn history(
        &self,
        repository: &str,
        number: u64,
        cursor: Option<&str>,
    ) -> Result<serde_json::Value, ApiError> {
        let mut url = self.url_list_pull_request_reviews(repository, &number.to_string());
        if let Some(cursor) = cursor {
            url.query_pairs_mut().append_pair("cursor", cursor);
        }
        self.get(url).await
    }

    pub(crate) async fn scoped_history(
        &self,
        name: &str,
        number: u64,
        repository_id: Uuid,
        cursor: Option<&str>,
    ) -> Result<serde_json::Value, ApiError> {
        let mut url = self.url_list_pull_request_reviews(name, &number.to_string());
        url.query_pairs_mut()
            .append_pair("repository", &repository_id.to_string());
        if let Some(cursor) = cursor {
            url.query_pairs_mut().append_pair("cursor", cursor);
        }
        self.get(url).await
    }

    /// One pull request's review runs as received, with the review
    /// collection's filter choices read from them. The route matches the
    /// name without its owner.
    pub(crate) async fn pull_request_reviews(
        &self,
        repository: &str,
        number: u64,
        cursor: Option<&str>,
    ) -> Result<(serde_json::Value, ReviewFilters), ApiError> {
        let raw = self.history(repository, number, cursor).await?;
        let filters = ReviewFilters::deserialize(&raw["filters"])
            .map_err(|error| self.http.protocol(error.to_string()))?;
        Ok((raw, filters))
    }

    /// The review collection's filter choices, which name every repository
    /// with a review the token can read. They do not depend on the page, so
    /// this asks for one review.
    pub(crate) async fn review_filters(&self) -> Result<ReviewFilters, ApiError> {
        let mut url = self.url_list_reviews();
        url.query_pairs_mut().append_pair("limit", "1");
        let raw = self.get(url).await?;
        serde_json::from_value::<ReviewPage>(raw)
            .map(|page| page.filters)
            .map_err(|error| self.http.protocol(error.to_string()))
    }

    pub(crate) async fn guidance(&self, repository: Uuid) -> Result<serde_json::Value, ApiError> {
        self.get(self.url_get_review_guidance(&repository.to_string()))
            .await
    }

    pub(crate) async fn fix_prompt(&self, finding: Uuid) -> Result<serde_json::Value, ApiError> {
        self.get(self.url_get_finding_fix_prompt(&finding.to_string()))
            .await
    }

    pub(crate) async fn rerun(&self, review: Uuid) -> Result<serde_json::Value, ApiError> {
        let (reply, _) = self
            .http
            .send(
                self.request(Method::POST, self.url_rerun_review(&review.to_string()))
                    .await?,
            )
            .await?;
        if !reply.status.is_success() {
            return Err(self.http.problem(&reply));
        }
        self.decode(&reply.body)
    }

    /// Checks a finding or a fix again, or converges on the re-check already
    /// recorded for the same input.
    pub(crate) async fn recheck(
        &self,
        route: &[String],
        subject: &str,
        id: Uuid,
        commit_sha: Option<&str>,
    ) -> Result<serde_json::Value, ApiError> {
        let mut body = serde_json::json!({ "subject": subject, "id": id });
        if let Some(commit_sha) = commit_sha {
            body["commit_sha"] = commit_sha.into();
        }
        let (reply, _) = self
            .http
            .send(
                self.request(
                    Method::POST,
                    self.http.origin.join(route.iter().map(String::as_str)),
                )
                .await?
                .json(&body),
            )
            .await?;
        if !reply.status.is_success() {
            return Err(self.http.problem(&reply));
        }
        self.decode(&reply.body)
    }

    pub(crate) async fn rechecks(
        &self,
        route: &[String],
        subject: &str,
        id: Uuid,
    ) -> Result<serde_json::Value, ApiError> {
        let mut url = self.http.origin.join(route.iter().map(String::as_str));
        url.query_pairs_mut()
            .append_pair("subject", subject)
            .append_pair("id", &id.to_string());
        self.get(url).await
    }

    /// Stores a secret value. The request body is the only place the value
    /// goes: the server answers with the name alone, and a refusal names no value.
    /// `route` holds the path segments of the generated `secret set` binding.
    pub(crate) async fn put_secret(
        &self,
        route: &[String],
        value: &SecretString,
    ) -> Result<(), ApiError> {
        let url = self.http.origin.join(route.iter().map(String::as_str));
        let (reply, _) = self
            .http
            .send(
                self.request(Method::PUT, url)
                    .await?
                    .json(&serde_json::json!({ "value": value.expose_secret() })),
            )
            .await?;
        if !reply.status.is_success() {
            return Err(self.http.problem(&reply));
        }
        Ok(())
    }

    pub(crate) async fn export(
        &self,
        dataset: &str,
        query: &[(&str, String)],
        accept: &str,
    ) -> Result<Reply, ApiError> {
        let mut url = self.url_export_reviews(dataset);
        url.query_pairs_mut()
            .extend_pairs(query.iter().map(|(key, value)| (*key, value.as_str())));
        self.read(url, accept).await
    }

    fn decode<T: DeserializeOwned>(&self, body: &[u8]) -> Result<T, ApiError> {
        serde_json::from_slice(body).map_err(|error| self.http.protocol(error.to_string()))
    }

    /// Fetches a review as the raw document and its typed reading.
    pub async fn review(
        &self,
        review_id: Uuid,
    ) -> Result<(serde_json::Value, ReviewDetail), ApiError> {
        let id = review_id.to_string();
        let raw = self.get(self.url_get_review(&id)).await?;
        let typed = serde_json::from_value(raw.clone())
            .map_err(|error| self.http.protocol(error.to_string()))?;
        Ok((raw, typed))
    }

    /// One page of the review collection, newest first.
    pub async fn reviews(
        &self,
        repository_id: Option<Uuid>,
        search: Option<&str>,
        cursor: Option<&str>,
    ) -> Result<ReviewPage, ApiError> {
        let mut url = self.url_list_reviews();
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("limit", "50");
            if let Some(repository) = repository_id {
                query.append_pair("repository", &repository.to_string());
            }
            if let Some(search) = search {
                query.append_pair("search", search);
            }
            if let Some(cursor) = cursor {
                query.append_pair("cursor", cursor);
            }
        }
        let raw = self.get(url).await?;
        serde_json::from_value(raw).map_err(|error| self.http.protocol(error.to_string()))
    }

    /// The organization's connected repositories that the token may read,
    /// including those with no review yet.
    pub async fn repository_names(&self) -> Result<RepositoryNames, ApiError> {
        let raw = self.get(self.url_list_repositories()).await?;
        serde_json::from_value(raw).map_err(|error| self.http.protocol(error.to_string()))
    }

    /// Resolve a current repository link by full name inside the token's grant.
    pub(crate) async fn review_repository_by_name(&self, name: &str) -> Result<Uuid, ApiError> {
        let mut url = self.url(&["review-repository-source"]);
        url.query_pairs_mut().append_pair("full_name", name);
        self.repository_address(url).await
    }

    /// Resolve a clone URL within this token's organization and repository scope.
    pub(crate) async fn resolve_source(
        &self,
        provider: &str,
        remote: &crate::git::RemoteRepository,
        read: RepositoryRead,
    ) -> Result<(String, Uuid), ApiError> {
        let mut url = if read == RepositoryRead::Scan {
            self.url(&["scan-repository-source"])
        } else {
            self.url(&["review-repository-source"])
        };
        url.query_pairs_mut()
            .append_pair("provider", provider)
            .append_pair("host", &remote.host)
            .append_pair("full_name", &remote.full_name);
        if read == RepositoryRead::History {
            url.query_pairs_mut().append_pair("history", "true");
        }
        let repository_id = self.repository_address(url).await?;
        Ok((remote.full_name.clone(), repository_id))
    }

    async fn repository_address(&self, url: Url) -> Result<Uuid, ApiError> {
        #[derive(Deserialize)]
        struct Address {
            repository_id: Uuid,
        }
        let reply = self.read(url, "application/json").await?;
        let address: Address = self.decode(&reply.body)?;
        Ok(address.repository_id)
    }

    /// The same repositories for a token that may request scans, which need
    /// not read reviews. The route belongs to the first-party CLI contract.
    pub(crate) async fn scan_repository_names(&self) -> Result<RepositoryNames, ApiError> {
        let raw = self.get(self.url(&["scan-repository-names"])).await?;
        serde_json::from_value(raw).map_err(|error| self.http.protocol(error.to_string()))
    }

    /// A finding's recorded coding-agent sessions, oldest first. The route
    /// belongs to the first-party CLI contract, not the public one.
    pub(crate) async fn finding_agent_sessions(
        &self,
        finding_id: Uuid,
    ) -> Result<serde_json::Value, ApiError> {
        self.get(self.url(&["findings", &finding_id.to_string(), "agent-sessions"]))
            .await
    }

    /// The token's browser-delegated grants and whether they still work. The
    /// route belongs to the first-party CLI contract, not the public one.
    /// Asks an environment question under a personal token (#59521).
    pub(crate) async fn ask_environment_question(
        &self,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ApiError> {
        self.tool_post(self.url(&["investigations", "questions"]), body)
            .await
    }

    /// The investigation an environment question started, as its asker reads it.
    pub(crate) async fn environment_question(
        &self,
        investigation: &str,
    ) -> Result<serde_json::Value, ApiError> {
        self.get(self.url(&["investigations", "questions", investigation]))
            .await
    }

    pub(crate) async fn agent_delegation(&self) -> Result<AgentDelegation, ApiError> {
        let raw = self.get(self.url(&["agent-delegation"])).await?;
        serde_json::from_value(raw).map_err(|error| self.http.protocol(error.to_string()))
    }

    /// Requests a review of an open pull request's current head. One attempt:
    /// repeating a mutation could start another review.
    pub async fn request_review(
        &self,
        repository_id: Uuid,
        number: u64,
    ) -> Result<RunNowResponse, ApiError> {
        self.request_review_mode(repository_id, number, None).await
    }

    /// Requests a fresh full review after settlement. The server may return an
    /// active review unchanged; the caller must follow its returned identity.
    pub async fn request_full_review(
        &self,
        repository_id: Uuid,
        number: u64,
    ) -> Result<RunNowResponse, ApiError> {
        self.request_review_mode(repository_id, number, Some(RunNowMode::Full))
            .await
    }

    async fn request_review_mode(
        &self,
        repository_id: Uuid,
        number: u64,
        mode: Option<RunNowMode>,
    ) -> Result<RunNowResponse, ApiError> {
        let repository = repository_id.to_string();
        let number = number.to_string();
        let url = self.url_request_pull_review(&repository, &number);
        let request = self.request(Method::POST, url).await?;
        let request = match mode {
            Some(mode) => request.json(&RunNowRequest { mode }),
            None => request,
        };
        let (reply, _) = self.http.send(request).await?;
        if reply.status.is_success() {
            return self.decode(&reply.body);
        }
        Err(self.http.problem(&reply))
    }

    /// Requests a review of a patch on a base commit. One attempt; the server
    /// returns the existing review when it has seen this patch on this base.
    pub async fn request_patch_review(
        &self,
        repository_id: Uuid,
        request: &PatchReviewRequest,
    ) -> Result<PatchReviewResponse, ApiError> {
        let repository = repository_id.to_string();
        let url = self.url_request_patch_review(&repository);
        let (reply, _) = self
            .http
            .send(self.request(Method::POST, url).await?.json(request))
            .await?;
        if reply.status.is_success() {
            return self.decode(&reply.body);
        }
        Err(self.http.problem(&reply))
    }

    /// Uploads reports for one exact tested commit. Both a new report and an
    /// identical upload return the recorded report. One HTTP attempt.
    pub async fn upload_coverage_reports(
        &self,
        repository_id: Uuid,
        request: &CoverageUploadRequest,
    ) -> Result<CoverageUploadResponse, ApiError> {
        let repository = repository_id.to_string();
        let url = self.url_upload_coverage_reports(&repository);
        let (reply, _) = self
            .http
            .send(self.request(Method::POST, url).await?.json(request))
            .await?;
        if matches!(reply.status, StatusCode::OK | StatusCode::CREATED) {
            return self.decode(&reply.body);
        }
        Err(self.http.problem(&reply))
    }

    /// Requests whole-file review of a selection at one pushed commit.
    pub async fn request_file_review(
        &self,
        repository_id: Uuid,
        request: &FileReviewRequest,
    ) -> Result<FileReviewResponse, ApiError> {
        let repository = repository_id.to_string();
        let url = self.url_request_file_review(&repository);
        let (reply, _) = self
            .http
            .send(self.request(Method::POST, url).await?.json(request))
            .await?;
        if reply.status.is_success() {
            return self.decode(&reply.body);
        }
        Err(self.http.problem(&reply))
    }

    /// Requests a review of the change from one pushed commit to another. One
    /// attempt; the server returns the existing review of the same commits.
    pub async fn request_commit_review(
        &self,
        repository_id: Uuid,
        request: &CommitReviewRequest,
    ) -> Result<CommitReviewResponse, ApiError> {
        let repository = repository_id.to_string();
        let url = self.url_request_commit_review(&repository);
        let (reply, _) = self
            .http
            .send(self.request(Method::POST, url).await?.json(request))
            .await?;
        if reply.status.is_success() {
            return self.decode(&reply.body);
        }
        Err(self.http.problem(&reply))
    }

    /// Each recorded deploy of `commit` in the repository, as the raw document
    /// and its typed reading.
    pub async fn commit_deploy_verifications(
        &self,
        repository_id: Uuid,
        commit: &str,
    ) -> Result<(serde_json::Value, CommitDeployVerifications), ApiError> {
        let repository = repository_id.to_string();
        let raw = self
            .get(self.url_get_commit_deploy_verifications(&repository, commit))
            .await?;
        let typed = serde_json::from_value(raw.clone())
            .map_err(|error| self.http.protocol(error.to_string()))?;
        Ok((raw, typed))
    }

    /// Requests a scan of one ref or commit. One attempt: the client never
    /// repeats a POST, and the caller's `request_id` makes a deliberate retry
    /// return the first resolution instead of scanning again.
    pub async fn request_scan(
        &self,
        repository_id: Uuid,
        request: &ScanRequest,
    ) -> Result<ScanResponse, ApiError> {
        let repository = repository_id.to_string();
        let url = self.url_request_scan(&repository);
        let (reply, _) = self
            .http
            .send(self.request(Method::POST, url).await?.json(request))
            .await?;
        if reply.status.is_success() {
            return self.decode(&reply.body);
        }
        Err(self.http.problem(&reply))
    }

    /// Stops the holder's own local review in one bounded attempt. A refusal
    /// starts no replacement review, and the client never repeats the POST.
    pub async fn stop_review(
        &self,
        review_id: Uuid,
    ) -> Result<(serde_json::Value, StopResponse), ApiError> {
        let id = review_id.to_string();
        let (reply, _) = self
            .http
            .send(
                self.request(Method::POST, self.url_stop_review(&id))
                    .await?,
            )
            .await?;
        if !reply.status.is_success() {
            return Err(self.http.problem(&reply));
        }
        let raw: serde_json::Value = self.decode(&reply.body)?;
        let stopped: StopResponse = serde_json::from_value(raw.clone())
            .map_err(|error| self.http.protocol(error.to_string()))?;
        if stopped.review_id != review_id || stopped.status != "STOPPED" {
            return Err(self
                .http
                .protocol("the stop response does not confirm this review is STOPPED"));
        }
        Ok((raw, stopped))
    }

    /// The console page for a review, which resolves the organization and
    /// review IDs to the current display names after sign-in.
    pub fn review_url(&self, review_id: Uuid) -> Url {
        let organization = self.organization_id.to_string();
        let review = review_id.to_string();
        self.http
            .origin
            .join(["orgs", "by-id", &organization, "reviews", &review])
    }

    /// The console page of an investigation, such as the one deciding a fix re-check.
    pub fn investigation_url(&self, investigation_id: Uuid) -> Url {
        let organization = self.organization_id.to_string();
        let investigation = investigation_id.to_string();
        self.http.origin.join([
            "orgs",
            "by-id",
            &organization,
            "investigations",
            &investigation,
        ])
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{
        ApiError, PRIVATE_BETA_GUIDANCE, format_private_beta_message, private_beta_request_for,
        private_beta_tool_refusal,
    };

    fn problem(status: u16, detail: &str, code: Option<&str>) -> ApiError {
        ApiError::Problem {
            origin: "https://proofline.example".to_owned(),
            status,
            detail: detail.to_owned(),
            code: code.map(str::to_owned),
            problem_type: None,
            configuration: None,
        }
    }

    #[test]
    fn private_beta_message_appends_settings_path_without_duplicating_existing_guidance() {
        assert_eq!(
            format_private_beta_message("Walkthroughs are in private beta."),
            format!("Walkthroughs are in private beta. {PRIVATE_BETA_GUIDANCE}")
        );
        assert_eq!(
            format_private_beta_message("Fixes require private beta admission"),
            format!("Fixes require private beta admission. {PRIVATE_BETA_GUIDANCE}")
        );
        for old_path in [
            "Settings → Organization → Private beta",
            "Settings -> Organization -> Private beta",
        ] {
            let detail = format!(
                "Slack is in private beta. An organization administrator can request access in {old_path}."
            );
            assert_eq!(
                format_private_beta_message(&detail),
                "Slack is in private beta. An organization administrator can open Settings → Workspace → General & Notifications → Private beta, select “Show features in private beta” and choose “Request access” for the feature."
            );
            let detail = format!("Fixes are in private beta. Open {old_path} to request access.");
            assert_eq!(
                format_private_beta_message(&detail),
                "Fixes are in private beta. Open Settings → Workspace → General & Notifications → Private beta to request access."
            );
        }
        for current_path in [
            "Settings → Workspace → General & Notifications → Private beta",
            "Settings -> Workspace -> General & Notifications -> Private beta",
        ] {
            let detail =
                format!("Fixes are in private beta. Open {current_path} to request access.");
            assert_eq!(format_private_beta_message(&detail), detail);
        }
        assert_eq!(
            format_private_beta_message(
                "Investigations are in private beta for this organization. An organization administrator can request access in the console."
            ),
            format!(
                "Investigations are in private beta for this organization. {PRIVATE_BETA_GUIDANCE}"
            )
        );
        assert_eq!(
            format_private_beta_message(
                "Scans and audits are in private beta. An organization administrator can request access in Settings → Private beta."
            ),
            format!("Scans and audits are in private beta. {PRIVATE_BETA_GUIDANCE}")
        );
        assert_eq!(
            format_private_beta_message(
                "Verify is in private beta, and this organization has not joined it. An organization administrator can request access on the Private beta page of the organization's settings."
            ),
            format!(
                "Verify is in private beta, and this organization has not joined it. {PRIVATE_BETA_GUIDANCE}"
            )
        );
        for bare in ["", "   ", "Forbidden", "forbidden"] {
            assert_eq!(
                format_private_beta_message(bare),
                format!(
                    "This feature is in private beta for this organization. {PRIVATE_BETA_GUIDANCE}"
                )
            );
        }
        assert_eq!(
            format_private_beta_message("Fixes\u{1b}[2J\nare in private beta."),
            format!("Fixes\u{FFFD}[2J are in private beta. {PRIVATE_BETA_GUIDANCE}")
        );
        assert_eq!(
            private_beta_request_for("Verify"),
            "an organization administrator can open Settings → Workspace → General & Notifications → Private beta, select “Show features in private beta” and choose “Request access” for Verify."
        );
    }

    #[test]
    fn api_error_display_formats_coded_private_beta_refusals_cleanly() {
        let beta = problem(
            403,
            "Fixes are in private beta.",
            Some("private_beta_required"),
        );
        assert!(beta.is_private_beta_required());
        assert_eq!(
            beta.to_string(),
            format!("Fixes are in private beta. {PRIVATE_BETA_GUIDANCE}")
        );

        let other_403 = problem(403, "missing scope", Some("scope_required"));
        assert!(!other_403.is_private_beta_required());
        assert_eq!(
            other_403.to_string(),
            "https://proofline.example returned HTTP 403: missing scope"
        );

        let wrong_status = problem(404, "not found", Some("private_beta_required"));
        assert!(!wrong_status.is_private_beta_required());
        assert_eq!(
            wrong_status.to_string(),
            "https://proofline.example returned HTTP 404: not found"
        );
    }

    #[test]
    fn mcp_private_beta_refusal_formats_only_private_beta_tool_errors() {
        let refused = json!({
            "isError": true,
            "structuredContent": {
                "ok": false,
                "error": {
                    "code": "PRIVATE_BETA_REQUIRED",
                    "message": "Fixes are in private beta.",
                    "retryable": false
                }
            }
        });
        assert_eq!(
            private_beta_tool_refusal(&refused),
            Some(format!(
                "Fixes are in private beta. {PRIVATE_BETA_GUIDANCE}"
            ))
        );

        let non_error = json!({
            "isError": false,
            "structuredContent": {
                "error": {
                    "code": "PRIVATE_BETA_REQUIRED",
                    "message": "Fixes are in private beta."
                }
            }
        });
        assert_eq!(private_beta_tool_refusal(&non_error), None);

        let auth_error = json!({
            "isError": true,
            "structuredContent": {
                "ok": false,
                "error": {
                    "code": "NOT_AUTHORIZED",
                    "message": "Missing scope."
                }
            }
        });
        assert_eq!(private_beta_tool_refusal(&auth_error), None);
    }
}
