//! `proofline doctor` against a loopback stand-in for the validate route:
//! invalid keys, a valid file, no file and a refused credential.

use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};

const ORG: &str = "0190f3a0-0000-7000-8000-000000000001";
const TOKEN: &str = "pld_secretsecretsecret";
const REPOSITORY: &str = "0190f3a0-0000-7000-8000-000000000022";
const YAML: &str = "version: 2\nreview:\n  depth: deepest\n";

type Reply = Arc<dyn Fn() -> Response + Send + Sync>;

#[derive(Clone)]
struct Fake {
    bodies: Arc<Mutex<Vec<Value>>>,
    reply: Reply,
}

async fn validate(
    State(fake): State<Fake>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    assert_eq!(headers[header::AUTHORIZATION], format!("Bearer {TOKEN}"));
    fake.bodies.lock().unwrap().push(body);
    (fake.reply)()
}

fn answer(body: Value) -> Reply {
    Arc::new(move || Json(body.clone()).into_response())
}

async fn serve(reply: Reply) -> (String, Fake) {
    let fake = Fake {
        bodies: Arc::default(),
        reply,
    };
    let app = Router::new()
        .route(
            &format!("/api/v1/organizations/{ORG}/repository-names"),
            get(|| async {
                Json(json!({ "repositories": [{ "id": REPOSITORY, "full_name": "acme/web" }] }))
            }),
        )
        .route(
            &format!(
                "/api/v1/organizations/{ORG}/repositories/{REPOSITORY}/configuration:validate"
            ),
            post(validate),
        )
        .with_state(fake.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{address}"), fake)
}

/// Runs `doctor` from a subdirectory of a checkout holding `yaml`, if any.
async fn doctor(origin: &str, yaml: Option<&str>, args: &[&str]) -> std::process::Output {
    let checkout = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(checkout.path().join(".git")).unwrap();
    if let Some(yaml) = yaml {
        std::fs::write(checkout.path().join(".proofline.yaml"), yaml).unwrap();
    }
    let nested = checkout.path().join("src");
    std::fs::create_dir_all(&nested).unwrap();
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"));
    command
        .args([
            "--base-url",
            origin,
            "--org",
            ORG,
            "doctor",
            "--repo",
            "acme/web",
        ])
        .args(args)
        .env("PROOFLINE_TOKEN", TOKEN)
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/proofline-test-unavailable-bus",
        )
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .env("PATH", "")
        .current_dir(&nested);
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

fn invalid() -> Value {
    json!({
        "status": "INVALID",
        "effective": null,
        "errors": [
            {"path": "review.depth", "line": 3, "message": "unknown variant `deepest`"},
            {"path": "review.mode", "line": null, "message": "an organization rule locks this key"},
        ],
        "notices": [],
    })
}

#[tokio::test]
async fn doctor_prints_each_invalid_key_and_exits_nonzero() {
    let (origin, fake) = serve(answer(invalid())).await;
    let output = doctor(&origin, Some(YAML), &[]).await;
    assert_eq!(output.status.code(), Some(1), "{}", text(&output.stderr));
    assert_eq!(*fake.bodies.lock().unwrap(), [json!({"yaml": YAML})]);
    assert_eq!(
        text(&output.stdout),
        ".proofline.yaml:3: review.depth: unknown variant `deepest`\n\
         .proofline.yaml: review.mode: an organization rule locks this key\n"
    );
}

#[tokio::test]
async fn doctor_json_lists_the_same_diagnostics() {
    let (origin, _) = serve(answer(invalid())).await;
    let output = doctor(&origin, Some(YAML), &["--json"]).await;
    assert_eq!(output.status.code(), Some(1), "{}", text(&output.stderr));
    let printed: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        printed,
        json!({
            "file": ".proofline.yaml",
            "status": "INVALID",
            "errors": [
                {"file": ".proofline.yaml", "line": 3, "key": "review.depth", "message": "unknown variant `deepest`"},
                {"file": ".proofline.yaml", "line": null, "key": "review.mode", "message": "an organization rule locks this key"},
            ],
            "notices": [],
        })
    );
}

#[tokio::test]
async fn doctor_accepts_a_valid_file() {
    let (origin, _) = serve(answer(
        json!({"status": "VALID", "effective": null, "errors": [], "notices": []}),
    ))
    .await;
    let output = doctor(&origin, Some("version: 2\n"), &[]).await;
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert_eq!(
        text(&output.stdout),
        ".proofline.yaml has no invalid keys.\n"
    );
}

#[tokio::test]
async fn doctor_without_a_file_names_the_stored_settings_and_sends_nothing() {
    let (origin, fake) = serve(answer(invalid())).await;
    let output = doctor(&origin, None, &[]).await;
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert!(text(&output.stdout).contains("uses its stored settings"));
    assert!(fake.bodies.lock().unwrap().is_empty());
    let json = doctor(&origin, None, &["--json"]).await;
    assert!(json.status.success());
    let printed: Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(printed["status"], "ABSENT");
    assert_eq!(printed["file"], Value::Null);
}

#[tokio::test]
async fn doctor_names_the_permission_a_refused_credential_lacks() {
    let (origin, _) = serve(Arc::new(|| {
        (
            StatusCode::FORBIDDEN,
            Json(json!({
                "title": "forbidden",
                "status": 403,
                "detail": "this API token needs the guidance:read scope",
            })),
        )
            .into_response()
    }))
    .await;
    let output = doctor(&origin, Some(YAML), &[]).await;
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = text(&output.stderr);
    assert!(
        stderr.contains("this API token needs the guidance:read scope"),
        "{stderr}"
    );
    assert!(stderr.contains("--scope guidance:read"), "{stderr}");
}
