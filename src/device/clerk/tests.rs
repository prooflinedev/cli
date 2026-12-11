//! A local authorization server that answers as Clerk documents its device
//! grant: form-encoded requests, a public client and RFC 8628 error codes.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use secrecy::ExposeSecret as _;
use serde_json::{Value, json};

use super::{Metadata, MetadataError, discover, finish, start};
use crate::api::{ApiError, Http};
use crate::device::{DeviceError, GRANT};
use crate::origin::Origin;

const CLIENT: &str = "public-cli-client";
const DEVICE_CODE: &str = "5FZ4RVGZ8QW3HJ7KM2NP9TXC6BD1YS0AE5RGH4KJVQW";
const ACCESS: &str = "access-token-issued-by-the-fixture";
const REFRESH: &str = "refresh-token-issued-by-the-fixture";
const RESOURCE: &str = "https://proofline.example/api";

/// One issuer: the answers its token endpoint gives in order, and what it
/// received.
#[derive(Clone, Default)]
struct Issuer {
    answers: Arc<Mutex<VecDeque<(StatusCode, Value)>>>,
    polls: Arc<Mutex<Vec<Instant>>>,
    authorizations: Arc<Mutex<Vec<HashMap<String, String>>>>,
    /// Replaces members of the metadata document.
    metadata: Value,
    expires_in: u64,
}

impl Issuer {
    fn answering(answers: impl IntoIterator<Item = (StatusCode, Value)>) -> Self {
        Self {
            answers: Arc::new(Mutex::new(answers.into_iter().collect())),
            expires_in: 600,
            ..Self::default()
        }
    }

    fn with_metadata(self, members: Value) -> Self {
        Self {
            metadata: members,
            ..self
        }
    }

    async fn serve(&self) -> Http {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let mut document = json!({
            "issuer": origin,
            "token_endpoint": format!("{origin}/oauth/token"),
            "device_authorization_endpoint": format!("{origin}/oauth/device_authorization"),
            "grant_types_supported": ["authorization_code", "refresh_token", GRANT],
        });
        if let Value::Object(members) = self.metadata.clone() {
            for (name, value) in members {
                if value.is_null() {
                    document.as_object_mut().unwrap().remove(&name);
                } else {
                    document[name] = value;
                }
            }
        }
        let authorize = {
            let issuer = self.clone();
            move |headers: HeaderMap, Form(form): Form<HashMap<String, String>>| async move {
                assert_form(&headers);
                issuer.authorizations.lock().unwrap().push(form);
                Json(json!({
                    "device_code": DEVICE_CODE,
                    "user_code": "BCDF-GHJK",
                    "verification_uri": "https://accounts.example.com/device",
                    "verification_uri_complete":
                        "https://accounts.example.com/device?user_code=BCDF-GHJK",
                    "expires_in": issuer.expires_in,
                    "interval": 1,
                }))
            }
        };
        let token = {
            let issuer = self.clone();
            move |headers: HeaderMap, Form(form): Form<HashMap<String, String>>| async move {
                assert_form(&headers);
                assert_eq!(form["grant_type"], GRANT);
                assert_eq!(form["device_code"], DEVICE_CODE);
                assert_eq!(form["client_id"], CLIENT);
                assert_eq!(form["resource"], RESOURCE);
                assert_eq!(form.len(), 4, "a public client sends no secret: {form:?}");
                issuer.polls.lock().unwrap().push(Instant::now());
                let (status, body) = issuer.answers.lock().unwrap().pop_front().unwrap();
                (status, Json(body)).into_response()
            }
        };
        let app = Router::new()
            .route(
                "/.well-known/oauth-authorization-server",
                get(move || async move { Json(document) }),
            )
            .route("/oauth/device_authorization", post(authorize))
            .route("/oauth/token", post(token));
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Http::new(Origin::parse(&origin).unwrap()).unwrap()
    }

    fn polls(&self) -> Vec<Instant> {
        self.polls.lock().unwrap().clone()
    }
}

fn resource() -> url::Url {
    url::Url::parse(RESOURCE).unwrap()
}

fn assert_form(headers: &HeaderMap) {
    assert_eq!(
        headers[header::CONTENT_TYPE],
        "application/x-www-form-urlencoded"
    );
    assert!(!headers.contains_key(header::AUTHORIZATION));
}

fn refused(error: &str) -> (StatusCode, Value) {
    (StatusCode::BAD_REQUEST, json!({ "error": error }))
}

fn issued() -> (StatusCode, Value) {
    (
        StatusCode::OK,
        json!({
            "access_token": ACCESS,
            "refresh_token": REFRESH,
            "token_type": "Bearer",
            "expires_in": 3600,
            "scope": "openid profile",
            "org_id": "org_2clerkorganization",
        }),
    )
}

async fn sign_in(issuer: &Issuer) -> (Http, Result<super::Tokens, DeviceError>) {
    let http = issuer.serve().await;
    let metadata = discover(&http).await.unwrap();
    let challenge = start(&http, &metadata, CLIENT, &[], &resource())
        .await
        .unwrap();
    let tokens = finish(&http, &metadata, CLIENT, &challenge, &resource()).await;
    (http, tokens)
}

#[tokio::test]
async fn a_sign_in_presents_the_code_and_completes_after_a_pending_poll() {
    let issuer = Issuer::answering([refused("authorization_pending"), issued()]);
    let http = issuer.serve().await;
    let metadata = discover(&http).await.unwrap();
    let scopes = ["openid".to_owned(), "profile".to_owned()];
    let challenge = start(&http, &metadata, CLIENT, &scopes, &resource())
        .await
        .unwrap();
    assert_eq!(
        *issuer.authorizations.lock().unwrap(),
        [HashMap::from([
            ("client_id".to_owned(), CLIENT.to_owned()),
            ("resource".to_owned(), RESOURCE.to_owned()),
            ("scope".to_owned(), "openid profile".to_owned()),
        ])]
    );
    assert_eq!(challenge.user_code.expose_secret(), "BCDF-GHJK");
    assert_eq!(
        challenge.verification_uri,
        "https://accounts.example.com/device"
    );
    assert_eq!(
        challenge
            .verification_uri_complete
            .as_ref()
            .unwrap()
            .expose_secret(),
        "https://accounts.example.com/device?user_code=BCDF-GHJK"
    );
    let shown = format!("{challenge:?}");
    assert!(
        !shown.contains(DEVICE_CODE) && !shown.contains("BCDF"),
        "{shown}"
    );

    let before = crate::device::now();
    let tokens = finish(&http, &metadata, CLIENT, &challenge, &resource())
        .await
        .unwrap();
    assert_eq!(issuer.polls().len(), 2);
    assert_eq!(tokens.access_token.expose_secret(), ACCESS);
    assert_eq!(tokens.refresh_token.unwrap().expose_secret(), REFRESH);
    assert!(tokens.id_token.is_none());
    assert_eq!(tokens.scope.as_deref(), Some("openid profile"));
    assert!(tokens.expires_at.unwrap() >= before + 3600);
}

#[tokio::test]
async fn the_issued_tokens_are_redacted_and_name_no_organization() {
    let issuer = Issuer::answering([issued()]);
    let (_, tokens) = sign_in(&issuer).await;
    let shown = format!("{:?}", tokens.unwrap());
    assert!(
        !shown.contains(ACCESS) && !shown.contains(REFRESH),
        "{shown}"
    );
    assert!(!shown.contains("org"), "{shown}");
}

#[tokio::test]
async fn slow_down_adds_five_seconds_to_the_polling_interval() {
    let issuer = Issuer::answering([refused("slow_down"), issued()]);
    let (_, tokens) = sign_in(&issuer).await;
    tokens.unwrap();
    let polls = issuer.polls();
    assert_eq!(polls.len(), 2);
    let waited = polls[1].duration_since(polls[0]);
    assert!(waited >= Duration::from_secs(6), "{waited:?}");
}

#[tokio::test]
async fn a_denied_sign_in_stops_polling() {
    let issuer = Issuer::answering([refused("access_denied"), issued()]);
    let (_, tokens) = sign_in(&issuer).await;
    assert!(
        matches!(&tokens, Err(DeviceError::Refused(reason)) if reason.contains("denied")),
        "{tokens:?}"
    );
    assert_eq!(issuer.polls().len(), 1);
}

#[tokio::test]
async fn a_code_the_issuer_expired_stops_polling() {
    let issuer = Issuer::answering([refused("expired_token"), issued()]);
    let (_, tokens) = sign_in(&issuer).await;
    assert!(matches!(tokens, Err(DeviceError::Expired)), "{tokens:?}");
    assert_eq!(issuer.polls().len(), 1);
}

#[tokio::test]
async fn a_code_past_its_lifetime_is_not_polled_again() {
    let issuer = Issuer {
        expires_in: 1,
        ..Issuer::answering([issued()])
    };
    let (_, tokens) = sign_in(&issuer).await;
    assert!(matches!(tokens, Err(DeviceError::Expired)), "{tokens:?}");
    assert!(issuer.polls().is_empty());
}

#[tokio::test]
async fn an_issuer_without_the_device_grant_is_refused_before_any_code() {
    for members in [
        json!({ "grant_types_supported": ["authorization_code", "refresh_token"] }),
        json!({ "grant_types_supported": null }),
        json!({ "device_authorization_endpoint": null }),
    ] {
        let issuer = Issuer::answering([]).with_metadata(members);
        let http = issuer.serve().await;
        let error = discover(&http).await.unwrap_err();
        assert!(
            matches!(&error, DeviceError::DeviceGrantUnsupported(origin) if *origin == http.origin().to_string()),
            "{error:?}"
        );
        assert!(issuer.authorizations.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn metadata_for_another_issuer_or_origin_is_refused() {
    for members in [
        json!({ "issuer": "https://clerk.elsewhere.example" }),
        json!({ "token_endpoint": "https://clerk.elsewhere.example/oauth/token" }),
        json!({ "device_authorization_endpoint": "https://clerk.elsewhere.example/oauth/device_authorization" }),
        json!({ "token_endpoint": null }),
    ] {
        let issuer = Issuer::answering([]).with_metadata(members);
        let http = issuer.serve().await;
        let error = discover(&http).await.unwrap_err();
        assert!(
            matches!(error, DeviceError::Api(ApiError::Protocol { .. })),
            "{error:?}"
        );
    }
}

#[test]
fn metadata_reads_only_endpoints_on_the_issuer_origin() {
    let issuer = Origin::parse("https://clerk.example.com").unwrap();
    let document = |token: &str| {
        json!({
            "issuer": "https://clerk.example.com",
            "token_endpoint": token,
            "device_authorization_endpoint": "https://clerk.example.com/oauth/device_authorization",
            "grant_types_supported": [GRANT],
        })
        .to_string()
    };
    let metadata = Metadata::read(
        &issuer,
        document("https://clerk.example.com/oauth/token").as_bytes(),
    )
    .unwrap();
    assert_eq!(
        metadata.token_endpoint.as_str(),
        "https://clerk.example.com/oauth/token"
    );
    let browser = json!({
        "issuer": "https://clerk.example.com",
        "authorization_endpoint": "https://clerk.example.com/oauth/authorize",
        "token_endpoint": "https://clerk.example.com/oauth/token",
    })
    .to_string();
    let (authorization, token) = super::browser_endpoints(&issuer, browser.as_bytes()).unwrap();
    assert_eq!(
        authorization.as_str(),
        "https://clerk.example.com/oauth/authorize"
    );
    assert_eq!(token.as_str(), "https://clerk.example.com/oauth/token");
    assert_eq!(
        super::browser_endpoints(
            &issuer,
            browser
                .replace("com/oauth/authorize", "net/oauth/authorize")
                .as_bytes()
        )
        .unwrap_err(),
        MetadataError::OtherOrigin
    );
    for other in [
        "http://clerk.example.com/oauth/token",
        "https://clerk.example.com:8443/oauth/token",
        "https://clerk.example.com.elsewhere.example/oauth/token",
    ] {
        assert_eq!(
            Metadata::read(&issuer, document(other).as_bytes()).unwrap_err(),
            MetadataError::OtherOrigin,
            "{other}"
        );
    }
}

#[tokio::test]
async fn a_failed_poll_reports_the_error_code_without_the_codes_or_tokens() {
    let echoing = (
        StatusCode::BAD_REQUEST,
        json!({
            "error": "invalid_grant",
            "error_description": format!("device code {DEVICE_CODE} was already used"),
        }),
    );
    let unreadable = (
        StatusCode::OK,
        json!({ "token": ACCESS, "refresh_token": REFRESH }),
    );
    for (answer, expected) in [(echoing, "invalid_grant"), (unreadable, "malformed")] {
        let issuer = Issuer::answering([answer]);
        let (_, tokens) = sign_in(&issuer).await;
        let error = tokens.unwrap_err();
        let shown = format!("{error} {error:?}");
        assert!(shown.contains(expected), "{shown}");
        for secret in [DEVICE_CODE, ACCESS, REFRESH] {
            assert!(!shown.contains(secret), "{shown}");
        }
    }
}
