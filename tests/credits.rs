//! `proofline credits` against a loopback stand-in for the API v2 billing
//! route: the spend, the limit and the remainder, the service's own document,
//! an organization without a limit, and a refused credential.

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

#[derive(Clone)]
struct Fake {
    paths: Arc<Mutex<Vec<String>>>,
    reply: Reply,
}

async fn billing(State(fake): State<Fake>, headers: HeaderMap) -> Response {
    assert_eq!(headers[header::AUTHORIZATION], format!("Bearer {TOKEN}"));
    (fake.reply)()
}

async fn serve(reply: Reply) -> (String, Fake) {
    let paths: Arc<Mutex<Vec<String>>> = Arc::default();
    let fake = Fake {
        paths: Arc::clone(&paths),
        reply,
    };
    let recorded = Arc::clone(&paths);
    let app = Router::new()
        .route(&format!("/v2/orgs/{ORG}/billing"), get(billing))
        .layer(axum::middleware::from_fn(
            move |request: axum::extract::Request, next: axum::middleware::Next| {
                let recorded = Arc::clone(&recorded);
                async move {
                    recorded
                        .lock()
                        .unwrap()
                        .push(request.uri().path().to_owned());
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

/// Runs `credits` against `origin`.
async fn credits(origin: &str, args: &[&str]) -> std::process::Output {
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"));
    command
        .args(["--base-url", origin, "--org", ORG, "credits"])
        .args(args)
        .env("PROOFLINE_TOKEN", TOKEN)
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/proofline-test-unavailable-bus",
        )
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .env_remove("NO_COLOR")
        .env_remove("CLICOLOR_FORCE")
        .env("TERM", "xterm")
        .env_remove("PROOFLINE_SOURCE_PROVIDER");
    tokio::time::timeout(
        std::time::Duration::from_secs(15),
        command.kill_on_drop(true).output(),
    )
    .await
    .unwrap()
    .unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[tokio::test]
async fn credits_names_the_spend_the_limit_and_the_remainder() {
    let (origin, fake) = serve(answer(json!({
        "period_start": "2026-12-01T00:00:00Z",
        "used_microcredits": 12_345_678,
        "monthly_credit_limit": 100,
    })))
    .await;
    let output = credits(&origin, &[]).await;
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert_eq!(
        text(&output.stdout),
        "period_start: 2026-12-01T00:00:00Z\n\
         credits_used: 12.345678\n\
         monthly_limit: 100\n\
         remaining: 87.654322\n"
    );
    assert_eq!(
        *fake.paths.lock().unwrap(),
        ["/v2/orgs/0190f3a0-0000-7000-8000-000000000001/billing"]
    );
}

#[tokio::test]
async fn credits_json_prints_the_service_document() {
    let document = json!({
        "period_start": "2026-12-01T00:00:00Z",
        "used_microcredits": 12_345_678,
        "monthly_credit_limit": 100,
    });
    let (origin, _) = serve(answer(document.clone())).await;
    let output = credits(&origin, &["--json"]).await;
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
    let output = credits(&origin, &[]).await;
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert_eq!(
        text(&output.stdout),
        "period_start: 2026-12-01T00:00:00Z\n\
         credits_used: 12.345678\n\
         monthly_limit: none\n"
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
    let output = credits(&origin, &[]).await;
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert!(
        text(&output.stdout).contains("remaining: -2.5\n"),
        "{}",
        text(&output.stdout)
    );
}

#[tokio::test]
async fn credits_names_the_scope_a_refused_credential_lacks() {
    let (origin, _) = serve(Arc::new(|| {
        (
            StatusCode::FORBIDDEN,
            Json(json!({
                "title": "forbidden",
                "status": 403,
                "code": "scope_required",
                "detail": "this API token needs the org:read scope",
            })),
        )
            .into_response()
    }))
    .await;
    let output = credits(&origin, &[]).await;
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = text(&output.stderr);
    assert!(
        stderr.contains("this API token needs the org:read scope"),
        "{stderr}"
    );
    assert!(stderr.contains("org:read"), "{stderr}");
}
