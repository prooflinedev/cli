//! `proofline credits` against a loopback stand-in for the API v2 billing
//! route: the spend, the limit and the remainder, the service's own document,
//! an organization without a limit, and the refusals and failures a read can
//! meet.

use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{Value, json};

const ORG: &str = "0190f3a0-0000-7000-8000-000000000001";
const TOKEN: &str = "pld_secretsecretsecret";

type Reply = Arc<dyn Fn() -> Response + Send + Sync>;

/// One request the stand-in received.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Request {
    method: String,
    path: String,
    query: String,
}

#[derive(Clone)]
struct Fake {
    requests: Arc<Mutex<Vec<Request>>>,
    reply: Reply,
}

async fn billing(State(fake): State<Fake>, headers: HeaderMap) -> Response {
    assert_eq!(headers[header::AUTHORIZATION], format!("Bearer {TOKEN}"));
    (fake.reply)()
}

async fn serve(reply: Reply) -> (String, Fake) {
    let requests: Arc<Mutex<Vec<Request>>> = Arc::default();
    let fake = Fake {
        requests: Arc::clone(&requests),
        reply,
    };
    let recorded = Arc::clone(&requests);
    let app = Router::new()
        .route(&format!("/v2/orgs/{ORG}/billing"), get(billing))
        .layer(axum::middleware::from_fn(
            move |request: axum::extract::Request, next: axum::middleware::Next| {
                let recorded = Arc::clone(&recorded);
                async move {
                    let uri = request.uri().clone();
                    recorded.lock().unwrap().push(Request {
                        method: request.method().to_string(),
                        path: uri.path().to_owned(),
                        query: uri.query().unwrap_or_default().to_owned(),
                    });
                    next.run(request).await
                }
            },
        ))
        .with_state(fake.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{address}"), fake)
}

fn answer(body: Value) -> Reply {
    Arc::new(move || Json(body.clone()).into_response())
}

/// A refusal the service answers with a problem document.
fn refusal(status: StatusCode, code: &str, detail: &str) -> Reply {
    let code = code.to_owned();
    let detail = detail.to_owned();
    Arc::new(move || {
        (
            status,
            Json(json!({
                "title": "forbidden",
                "status": status.as_u16(),
                "code": code,
                "detail": detail,
            })),
        )
            .into_response()
    })
}

/// How the command is run. Every run keeps the token out of the stored
/// sign-in and off the keychain, and names the organization unless the test
/// is about the organization it does not name.
#[derive(Clone)]
struct Run {
    origin: String,
    args: Vec<String>,
    token: Option<String>,
    /// The organization the environment names, when the test does not pass
    /// `--org`.
    organization: Option<String>,
}

impl Run {
    fn new(origin: &str) -> Self {
        Self {
            origin: origin.to_owned(),
            args: vec!["credits".to_owned()],
            token: Some(TOKEN.to_owned()),
            organization: None,
        }
    }

    /// Names the organization in the environment instead of on the command
    /// line.
    fn with_organization_in_the_environment(mut self) -> Self {
        self.organization = Some(ORG.to_owned());
        self
    }

    /// Adds arguments to the command.
    fn with(mut self, args: &[&str]) -> Self {
        self.args.extend(args.iter().map(|arg| (*arg).to_owned()));
        self
    }

    /// Names the organization on the command line.
    fn with_organization(mut self) -> Self {
        self.args.push("--org".to_owned());
        self.args.push(ORG.to_owned());
        self
    }

    fn without_token(mut self) -> Self {
        self.token = None;
        self
    }

    async fn run(&self) -> std::process::Output {
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"));
        command
            .args(["--base-url", &self.origin])
            .args(&self.args)
            .env(
                "DBUS_SESSION_BUS_ADDRESS",
                "unix:path=/proofline-test-unavailable-bus",
            )
            .env("PROOFLINE_NO_UPDATE_CHECK", "1")
            .env_remove("NO_COLOR")
            .env_remove("CLICOLOR_FORCE")
            .env("TERM", "xterm")
            .env_remove("PROOFLINE_SOURCE_PROVIDER");
        match &self.token {
            Some(token) => command.env("PROOFLINE_TOKEN", token),
            None => command.env_remove("PROOFLINE_TOKEN"),
        };
        match &self.organization {
            Some(organization) => command.env("PROOFLINE_ORGANIZATION_ID", organization),
            None => command.env_remove("PROOFLINE_ORGANIZATION_ID"),
        };
        tokio::time::timeout(
            std::time::Duration::from_secs(15),
            command.kill_on_drop(true).output(),
        )
        .await
        .unwrap()
        .unwrap()
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// The document the service answers with when the organization has spent
/// 12.345678 credits of a hundred.
fn spent() -> Value {
    json!({
        "period_start": "2026-12-01T00:00:00Z",
        "used_microcredits": 12_345_678,
        "monthly_credit_limit": 100,
    })
}

#[tokio::test]
async fn credits_names_the_spend_the_limit_and_the_remainder() {
    let (origin, _) = serve(answer(spent())).await;
    let output = Run::new(&origin).with_organization().run().await;
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert_eq!(
        text(&output.stdout),
        "period_start: 2026-12-01T00:00:00Z\n\
         credits_used: 12.345678\n\
         monthly_limit: 100\n\
         remaining: 87.654322\n"
    );
}

#[tokio::test]
async fn credits_reads_one_route_with_a_get_and_no_query() {
    let (origin, fake) = serve(answer(spent())).await;
    let output = Run::new(&origin).with_organization().run().await;
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert_eq!(
        *fake.requests.lock().unwrap(),
        [Request {
            method: "GET".to_owned(),
            path: "/v2/orgs/0190f3a0-0000-7000-8000-000000000001/billing".to_owned(),
            query: String::new(),
        }]
    );
}

#[tokio::test]
async fn credits_json_prints_the_service_document() {
    let (origin, _) = serve(answer(spent())).await;
    let output = Run::new(&origin)
        .with_organization()
        .with(&["--json"])
        .run()
        .await;
    assert!(output.status.success(), "{}", text(&output.stderr));
    let printed: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(printed, spent());
}

#[tokio::test]
async fn credits_json_keeps_the_fields_it_does_not_read() {
    let document = json!({
        "period_start": "2026-12-01T00:00:00Z",
        "used_microcredits": 1,
        "monthly_credit_limit": null,
        "something_new": {"a": 1},
    });
    let (origin, _) = serve(answer(document.clone())).await;
    let output = Run::new(&origin)
        .with_organization()
        .with(&["--json"])
        .run()
        .await;
    assert!(output.status.success(), "{}", text(&output.stderr));
    let printed: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(printed, document);
}

#[tokio::test]
async fn an_organization_without_a_limit_has_no_remainder() {
    let (origin, _) = serve(answer(json!({
        "period_start": "2026-12-01T00:00:00Z",
        "used_microcredits": 12_345_678,
        "monthly_credit_limit": null,
    })))
    .await;
    let output = Run::new(&origin).with_organization().run().await;
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert_eq!(
        text(&output.stdout),
        "period_start: 2026-12-01T00:00:00Z\n\
         credits_used: 12.345678\n\
         monthly_limit: none\n"
    );
}

/// A limit the service leaves out says nothing; a limit it sends as `null`
/// says the organization has none. The two must not read alike.
#[tokio::test]
async fn a_limit_the_service_omits_is_unknown_and_not_none() {
    let (origin, _) = serve(answer(json!({
        "period_start": "2026-12-01T00:00:00Z",
        "used_microcredits": 12_345_678,
    })))
    .await;
    let output = Run::new(&origin).with_organization().run().await;
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert_eq!(
        text(&output.stdout),
        "period_start: 2026-12-01T00:00:00Z\n\
         credits_used: 12.345678\n\
         monthly_limit: unknown\n\
         remaining: unknown\n"
    );
}

#[tokio::test]
async fn a_spend_over_the_limit_stays_negative() {
    let (origin, _) = serve(answer(json!({
        "period_start": "2026-12-01T00:00:00Z",
        "used_microcredits": 102_500_000,
        "monthly_credit_limit": 100,
    })))
    .await;
    let output = Run::new(&origin).with_organization().run().await;
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert!(
        text(&output.stdout).contains("remaining: -2.5\n"),
        "{}",
        text(&output.stdout)
    );
}

#[tokio::test]
async fn a_limit_of_zero_leaves_a_negative_remainder() {
    let (origin, _) = serve(answer(json!({
        "period_start": "2026-12-01T00:00:00Z",
        "used_microcredits": 500_000,
        "monthly_credit_limit": 0,
    })))
    .await;
    let output = Run::new(&origin).with_organization().run().await;
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert_eq!(
        text(&output.stdout),
        "period_start: 2026-12-01T00:00:00Z\n\
         credits_used: 0.5\n\
         monthly_limit: 0\n\
         remaining: -0.5\n"
    );
}

#[tokio::test]
async fn a_spend_the_service_omits_is_unknown_and_not_zero() {
    let (origin, _) = serve(answer(json!({
        "period_start": "2026-12-01T00:00:00Z",
        "monthly_credit_limit": 100,
    })))
    .await;
    let output = Run::new(&origin).with_organization().run().await;
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert_eq!(
        text(&output.stdout),
        "period_start: 2026-12-01T00:00:00Z\n\
         credits_used: unknown\n\
         monthly_limit: 100\n\
         remaining: unknown\n"
    );
}

#[tokio::test]
async fn credits_names_the_scope_a_refused_credential_lacks() {
    let (origin, _) = serve(refusal(
        StatusCode::FORBIDDEN,
        "scope_required",
        "this API token needs the org:read scope",
    ))
    .await;
    let output = Run::new(&origin).with_organization().run().await;
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = text(&output.stderr);
    assert!(
        stderr.contains("this API token needs the org:read scope"),
        "{stderr}"
    );
    assert!(stderr.contains("org:read"), "{stderr}");
}

#[tokio::test]
async fn a_credential_restricted_to_some_repositories_is_refused() {
    let (origin, _) = serve(refusal(
        StatusCode::FORBIDDEN,
        "repository_restricted",
        "this token cannot read every repository",
    ))
    .await;
    let output = Run::new(&origin).with_organization().run().await;
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = text(&output.stderr);
    assert!(
        stderr.contains(
            "requires access to every repository in the organization; use an unrestricted sign-in or token instead of a repository-restricted credential"
        ),
        "{stderr}"
    );
}

#[tokio::test]
async fn a_route_the_service_does_not_serve_is_reported() {
    let (origin, _) = serve(refusal(StatusCode::NOT_FOUND, "not_found", "no such route")).await;
    let output = Run::new(&origin).with_organization().run().await;
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(
        text(&output.stderr).contains("returned HTTP 404: no such route"),
        "{}",
        text(&output.stderr)
    );
}

#[tokio::test]
async fn credits_sends_one_request_and_never_retries_it() {
    let (origin, fake) = serve(refusal(
        StatusCode::SERVICE_UNAVAILABLE,
        "unavailable",
        "try later",
    ))
    .await;
    let output = Run::new(&origin).with_organization().run().await;
    assert_eq!(output.status.code(), Some(1));
    assert!(
        text(&output.stderr).contains("returned HTTP 503: try later"),
        "{}",
        text(&output.stderr)
    );
    assert_eq!(fake.requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn credits_refuses_a_document_it_cannot_read() {
    let (origin, _) = serve(answer(json!({
        "used_microcredits": "many",
        "monthly_credit_limit": 100,
    })))
    .await;
    let output = Run::new(&origin).with_organization().run().await;
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(
        text(&output.stderr)
            .contains("the service's billing document is not the published document"),
        "{}",
        text(&output.stderr)
    );
}

#[tokio::test]
async fn credits_without_an_organization_refuses_before_any_request() {
    let (origin, fake) = serve(answer(spent())).await;
    let output = Run::new(&origin).run().await;
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(
        text(&output.stderr)
            .contains("`credits` with PROOFLINE_TOKEN needs the organization: pass --org ORGANIZATION_ID or set PROOFLINE_ORGANIZATION_ID"),
        "{}",
        text(&output.stderr)
    );
    assert!(fake.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn credits_reads_the_organization_the_environment_names() {
    let (origin, fake) = serve(answer(spent())).await;
    let output = Run::new(&origin)
        .with_organization_in_the_environment()
        .run()
        .await;
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert_eq!(
        *fake.requests.lock().unwrap(),
        [Request {
            method: "GET".to_owned(),
            path: "/v2/orgs/0190f3a0-0000-7000-8000-000000000001/billing".to_owned(),
            query: String::new(),
        }]
    );
}

#[tokio::test]
async fn credits_without_a_sign_in_names_the_login() {
    let (origin, fake) = serve(answer(spent())).await;
    let output = Run::new(&origin)
        .with_organization()
        .without_token()
        .run()
        .await;
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = text(&output.stderr);
    assert!(stderr.contains("could not sign in for"), "{stderr}");
    assert!(
        stderr.contains("proofline login --add-scope org:read"),
        "{stderr}"
    );
    assert!(fake.requests.lock().unwrap().is_empty());
}

/// Two reads of the same month report the same figure: the command reads the
/// organization, it does not keep a counter of its own.
#[tokio::test]
async fn two_reads_report_the_same_figure() {
    let (origin, fake) = serve(answer(spent())).await;
    let mut readings = Vec::new();
    for _ in 0..2 {
        let output = Run::new(&origin).with_organization().run().await;
        assert!(output.status.success(), "{}", text(&output.stderr));
        readings.push(text(&output.stdout));
    }
    assert_eq!(readings[0], readings[1]);
    assert_eq!(fake.requests.lock().unwrap().len(), 2);
}

/// The command reads the organization, never a repository, so a repository
/// selector is refused before any request.
#[tokio::test]
async fn credits_refuses_a_repository_selector() {
    let (origin, fake) = serve(answer(spent())).await;
    let output = Run::new(&origin)
        .with_organization()
        .with(&["--repo", "acme/web"])
        .run()
        .await;
    // The binary keeps exit 2 for a review without a complete result, so a
    // refused command line exits 1.
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(
        text(&output.stderr).contains("unexpected argument '--repo' found"),
        "{}",
        text(&output.stderr)
    );
    assert!(fake.requests.lock().unwrap().is_empty());
}
