//! Browser-approved sign-in (RFC 8628). The person approves the code, the
//! organization, the scopes and the repositories in a signed-in browser; the
//! CLI never sees a password or a copied token.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use secrecy::{ExposeSecret as _, SecretString};
use serde::Deserialize;
use uuid::Uuid;

use crate::api::{ApiError, Http};
use crate::credentials::{Credential, Source};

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
}

#[derive(Debug, thiserror::Error)]
pub enum DeviceError {
    #[error(transparent)]
    Api(#[from] ApiError),
    #[error("the sign-in code expired before it was approved; run `proofline login` again")]
    Expired,
    #[error("the approval was refused: {0}")]
    Refused(String),
    #[error("{0} does not say which organization it approved; pass --org with the organization ID")]
    OrganizationUnknown(String),
}

/// Asks the server for a sign-in code with `scopes`, or its defaults when
/// empty. `organization`, as `github/<login>`, makes the approval grant only
/// that organization.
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
        return Err(http.problem(&reply).into());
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
/// `organization` names the organization when the server does not report it.
pub async fn finish(
    http: &Http,
    challenge: &Challenge,
    organization: Option<Uuid>,
) -> Result<Credential, DeviceError> {
    let url = http.origin().join(["auth", "device", "token"]);
    let start = tokio::time::Instant::now();
    let deadline = start
        .checked_add(Duration::from_secs(challenge.expires_in))
        .unwrap_or_else(|| start + Duration::from_secs(86_400));
    let mut interval = challenge.interval.max(1);
    loop {
        let current = tokio::time::Instant::now();
        if current >= deadline {
            return Err(DeviceError::Expired);
        }
        let wake = current
            .checked_add(Duration::from_secs(interval))
            .map_or(deadline, |next| deadline.min(next));
        tokio::time::sleep_until(wake).await;
        let body = serde_json::json!({
            "grant_type": GRANT,
            "device_code": challenge.device_code.expose_secret(),
        });
        let (reply, _) = http.send(http.post(url.clone()).json(&body)).await?;
        if reply.status.is_success() {
            let token: TokenBody = serde_json::from_slice(&reply.body)
                .map_err(|_| http.protocol("the token response is malformed"))?;
            let organization_id = token
                .organization_id
                .or(organization)
                .ok_or_else(|| DeviceError::OrganizationUnknown(http.origin().to_string()))?;
            return Ok(Credential {
                token: SecretString::from(token.access_token),
                organization_id,
                scope: token.scope,
                expires_at: token.expires_in.map(|seconds| now() + seconds),
                source: Source::Keychain,
            });
        }
        let Ok(OAuthError { error }) = serde_json::from_slice::<OAuthError>(&reply.body) else {
            return Err(http.problem(&reply).into());
        };
        match error.as_str() {
            "authorization_pending" => {}
            "slow_down" => interval += SLOW_DOWN_SECONDS,
            "expired_token" => return Err(DeviceError::Expired),
            "access_denied" => {
                return Err(DeviceError::Refused(
                    "the approving user no longer has access to that organization".to_owned(),
                ));
            }
            _ => return Err(http.problem(&reply).into()),
        }
    }
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use axum::http::StatusCode;
    use axum::response::IntoResponse as _;
    use axum::routing::post;
    use axum::{Json, Router};
    use serde_json::json;

    use super::*;
    use crate::origin::Origin;

    async fn token_server(approve_on_poll: usize) -> (Http, Arc<AtomicUsize>) {
        let polls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&polls);
        let app = Router::new().route(
            "/auth/device/token",
            post(move || {
                let counter = Arc::clone(&counter);
                async move {
                    let poll = counter.fetch_add(1, Ordering::SeqCst) + 1;
                    if poll >= approve_on_poll {
                        Json(json!({
                            "access_token": "pld_final_window",
                            "expires_in": 3600,
                            "scope": "reviews:read",
                            "organization_id": "0190f3a0-0000-7000-8000-000000000001",
                        }))
                        .into_response()
                    } else {
                        (
                            StatusCode::BAD_REQUEST,
                            Json(json!({ "error": "authorization_pending" })),
                        )
                            .into_response()
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = Origin::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (Http::new(origin).unwrap(), polls)
    }

    fn challenge(expires_in: u64, interval: u64) -> Challenge {
        Challenge {
            device_code: SecretString::from("dev-code"),
            user_code: SecretString::from("ABCD-EFGH"),
            verification_uri: "https://proofline.sh/device".to_owned(),
            verification_uri_complete: None,
            expires_in,
            interval,
        }
    }

    /// When remaining lifetime before `expires_in` is shorter than `interval`,
    /// `finish` caps its final sleep at the deadline and still polls once
    /// instead of expiring without checking the late approval.
    #[tokio::test(start_paused = true)]
    async fn finish_polls_at_deadline_instead_of_sleeping_past_expiry() {
        let ticker = tokio::spawn(async {
            for _ in 0..10_000_000 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });

        // 7s expiry with 5s interval: poll 1 at 5s is pending, poll 2 at 7s succeeds.
        let (http, polls) = token_server(2).await;
        let start = tokio::time::Instant::now();
        let credential = finish(&http, &challenge(7, 5), None).await.unwrap();
        let elapsed = start.elapsed();
        assert_eq!(polls.load(Ordering::SeqCst), 2);
        assert_eq!(credential.token.expose_secret(), "pld_final_window");
        assert!(
            elapsed >= Duration::from_secs(7) && elapsed < Duration::from_secs(8),
            "{elapsed:?}"
        );

        // If still pending at the final 7s poll, it expires without a third poll.
        let (http, polls) = token_server(usize::MAX).await;
        let start = tokio::time::Instant::now();
        let err = finish(&http, &challenge(7, 5), None).await.unwrap_err();
        let elapsed = start.elapsed();
        assert!(matches!(err, DeviceError::Expired), "{err}");
        assert_eq!(polls.load(Ordering::SeqCst), 2);
        assert!(
            elapsed >= Duration::from_secs(7) && elapsed < Duration::from_secs(8),
            "{elapsed:?}"
        );

        // Already-expired challenge stops immediately with zero polls.
        let (http, polls) = token_server(1).await;
        let err = finish(&http, &challenge(0, 5), None).await.unwrap_err();
        assert!(matches!(err, DeviceError::Expired), "{err}");
        assert_eq!(polls.load(Ordering::SeqCst), 0);

        ticker.abort();
    }
}
