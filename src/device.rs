//! Browser-approved sign-in (RFC 8628). The person approves the code, the
//! organization, the scopes and the repositories in a signed-in browser; the
//! CLI never sees a password or a copied token.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use secrecy::{ExposeSecret as _, SecretString};
use serde::Deserialize;
use uuid::Uuid;

use crate::api::{ApiError, Http, Reply};
use crate::credentials::{Credential, Source};
use crate::text::terminal_safe;

pub mod clerk;

const GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
const SLOW_DOWN_SECONDS: u64 = 5;

/// What the person needs to approve this sign-in.
#[derive(Debug)]
pub struct Challenge {
    device_code: SecretString,
    pub user_code: SecretString,
    pub verification_uri: String,
    /// The approval page with the code filled in, when the server offers it.
    pub verification_uri_complete: Option<SecretString>,
    pub expires_in: u64,
    pub interval: u64,
}

#[derive(Deserialize)]
struct ChallengeBody {
    device_code: String,
    user_code: String,
    verification_uri: String,
    verification_uri_complete: Option<String>,
    expires_in: u64,
    interval: u64,
}

#[derive(Deserialize)]
struct TokenBody {
    access_token: String,
    expires_in: Option<u64>,
    scope: Option<String>,
    organization_id: Option<Uuid>,
}

#[derive(Deserialize)]
struct OAuthError {
    error: String,
    /// Any JSON, so a description that is not text never hides the code.
    error_description: Option<serde_json::Value>,
}

impl OAuthError {
    /// The refusal in the server's own words: its description, else its code,
    /// else the status text when both are blank. `sent`, a secret this request
    /// sent, never prints.
    fn refusal(self, http: &Http, reply: &Reply, sent: Option<&str>) -> ApiError {
        let hide = |text: &str| match sent {
            Some(secret) if !secret.is_empty() => text.replace(secret, "[device code]"),
            _ => text.to_owned(),
        };
        let description = self
            .error_description
            .as_ref()
            .and_then(|value| value.as_str());
        let Some(detail) = [description, Some(&self.error)]
            .into_iter()
            .flatten()
            .find(|text| !text.trim().is_empty())
            .map(|text| terminal_safe(&hide(text)))
        else {
            return http.problem(reply);
        };
        ApiError::Problem {
            origin: http.origin().to_string(),
            status: reply.status.as_u16(),
            detail,
            code: Some(hide(&self.error)),
            problem_type: None,
            configuration: None,
        }
    }
}

/// Sign-in refusals use OAuth's error body (RFC 6749 section 5.2), not the
/// API's problem details.
fn refused(http: &Http, reply: &Reply, sent: Option<&str>) -> ApiError {
    serde_json::from_slice::<OAuthError>(&reply.body).map_or_else(
        |_| http.problem(reply),
        |error| error.refusal(http, reply, sent),
    )
}

#[derive(Debug, thiserror::Error)]
pub enum DeviceError {
    #[error(transparent)]
    Api(#[from] ApiError),
    #[error(
        "the sign-in code expired before it was approved; rerun the same command for a new code"
    )]
    Expired,
    #[error("the approval was refused: {0}")]
    Refused(String),
    #[error("{0} does not say which organization it approved; pass --org with the organization ID")]
    OrganizationUnknown(String),
    #[error("{0} does not offer device sign-in, so this sign-in needs a browser on this machine")]
    DeviceGrantUnsupported(String),
}

/// What one request to a token endpoint settled.
enum Attempt<T> {
    Done(T),
    Pending,
    SlowDown,
}

/// Runs `attempt` every `interval` seconds, five seconds further apart after
/// each `SlowDown` (RFC 8628, section 3.5), until it settles or fails.
/// Returns `None` once `expires_in` seconds have passed without an answer.
async fn poll<T, E>(
    expires_in: u64,
    mut interval: u64,
    mut attempt: impl AsyncFnMut() -> Result<Attempt<T>, E>,
) -> Result<Option<T>, E> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(expires_in);
    loop {
        tokio::time::sleep(Duration::from_secs(interval)).await;
        if tokio::time::Instant::now() >= deadline {
            return Ok(None);
        }
        match attempt().await? {
            Attempt::Done(value) => return Ok(Some(value)),
            Attempt::Pending => {}
            Attempt::SlowDown => interval += SLOW_DOWN_SECONDS,
        }
    }
}

/// The OAuth error code of a refused token request, when the body names one.
fn oauth_error(reply: &Reply) -> Option<String> {
    serde_json::from_slice::<OAuthError>(&reply.body)
        .ok()
        .map(|body| body.error)
}

/// Asks the server for a sign-in code with `scopes`, or its defaults when
/// empty. `organization`, as `github/<login>` or `gitlab/<group path>`,
/// makes the approval grant only that organization.
pub async fn start(
    http: &Http,
    scopes: &[String],
    organization: Option<&str>,
) -> Result<Challenge, DeviceError> {
    let url = http.origin().join(["auth", "device", "code"]);
    let mut body = serde_json::Map::new();
    if !scopes.is_empty() {
        body.insert("scopes".to_owned(), serde_json::json!(scopes));
    }
    if let Some(organization) = organization {
        body.insert("organization".to_owned(), serde_json::json!(organization));
    }
    let (reply, _) = http.send(http.post(url).json(&body)).await?;
    if !reply.status.is_success() {
        return Err(refused(http, &reply, None).into());
    }
    let body: ChallengeBody =
        serde_json::from_slice(&reply.body).map_err(|error| http.protocol(error.to_string()))?;
    Ok(Challenge {
        device_code: SecretString::from(body.device_code),
        user_code: SecretString::from(body.user_code),
        verification_uri: body.verification_uri,
        verification_uri_complete: body.verification_uri_complete.map(SecretString::from),
        expires_in: body.expires_in,
        interval: body.interval.max(1),
    })
}

/// Polls until the person approves, refuses or the code expires.
/// A reported organization must match the requested ID. Older servers may
/// omit it, in which case the caller must supply the ID.
pub async fn finish(
    http: &Http,
    challenge: &Challenge,
    organization: Option<Uuid>,
) -> Result<Credential, DeviceError> {
    let url = http.origin().join(["auth", "device", "token"]);
    let body = serde_json::json!({
        "grant_type": GRANT,
        "device_code": challenge.device_code.expose_secret(),
    });
    poll(challenge.expires_in, challenge.interval, async || {
        let (reply, _) = http.send(http.post(url.clone()).json(&body)).await?;
        if reply.status.is_success() {
            return issued(http, &reply, organization).map(Attempt::Done);
        }
        match oauth_error(&reply).as_deref() {
            Some("authorization_pending") => Ok(Attempt::Pending),
            Some("slow_down") => Ok(Attempt::SlowDown),
            Some("expired_token") => Err(DeviceError::Expired),
            Some("access_denied") => Err(DeviceError::Refused(
                "the approving user no longer has access to that organization".to_owned(),
            )),
            _ => Err(refused(http, &reply, Some(challenge.device_code.expose_secret())).into()),
        }
    })
    .await?
    .ok_or(DeviceError::Expired)
}

/// Reads the token a successful `/auth/device/token` answer issued, which
/// the Clerk token exchange answers with too.
pub(crate) fn issued(
    http: &Http,
    reply: &Reply,
    organization: Option<Uuid>,
) -> Result<Credential, DeviceError> {
    let token: TokenBody = serde_json::from_slice(&reply.body)
        .map_err(|_| http.protocol("the token response is malformed"))?;
    let organization_id = token
        .organization_id
        .or(organization)
        .ok_or_else(|| DeviceError::OrganizationUnknown(http.origin().to_string()))?;
    if let Some(requested) = organization
        && organization_id != requested
    {
        return Err(DeviceError::Refused(format!(
            "the approved organization {organization_id} differs from the requested organization {requested}"
        )));
    }
    Ok(Credential {
        token: SecretString::from(token.access_token),
        organization_id,
        scope: token.scope,
        expires_at: token.expires_in.map(|seconds| now() + seconds),
        source: Source::Keychain,
    })
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}
