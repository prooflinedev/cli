#![cfg(target_os = "linux")]
//! Integration tests for #193: a Clerk token refresh in one process must not
//! undo a concurrent `logout` or overwrite a newer sign-in.

use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use tokio::process::Command;
use tokio::sync::oneshot;

const ORG_A: &str = "0190f3a0-0000-7000-8000-0000000000a1";
const ORG_B: &str = "0190f3a0-0000-7000-8000-0000000000b2";
const OTHER_ORIGIN_KEY: &str = "https://other.example#clerk-api";
const WAIT_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone)]
struct ServerState {
    origin: String,
    started: Arc<Mutex<Option<oneshot::Sender<()>>>>,
    release: Arc<Mutex<Option<oneshot::Receiver<()>>>>,
    api_calls: Arc<Mutex<Vec<(String, String)>>>,
}

struct MockIssuer {
    origin: String,
    started: oneshot::Receiver<()>,
    release: oneshot::Sender<()>,
    api_calls: Arc<Mutex<Vec<(String, String)>>>,
}

async fn start_mock_issuer() -> MockIssuer {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let (started_tx, started_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    let api_calls = Arc::new(Mutex::new(Vec::new()));
    let state = ServerState {
        origin: origin.clone(),
        started: Arc::new(Mutex::new(Some(started_tx))),
        release: Arc::new(Mutex::new(Some(release_rx))),
        api_calls: Arc::clone(&api_calls),
    };

    let app = Router::new()
        .route(
            "/.well-known/oauth-authorization-server",
            get(|State(state): State<ServerState>| async move {
                Json(json!({
                    "issuer": state.origin,
                    "token_endpoint": format!("{}/oauth/token", state.origin),
                }))
            }),
        )
        .route(
            "/oauth/token",
            post(|State(state): State<ServerState>| async move {
                let started = state.started.lock().unwrap().take();
                if let Some(started) = started {
                    let _ = started.send(());
                }
                let release = state.release.lock().unwrap().take();
                if let Some(release) = release {
                    let _ = tokio::time::timeout(WAIT_TIMEOUT, release).await;
                }
                (
                    StatusCode::OK,
                    Json(json!({
                        "access_token": "renewed",
                        "refresh_token": "renewed-refresh",
                        "token_type": "Bearer",
                        "expires_in": 3600,
                    })),
                )
                    .into_response()
            }),
        )
        .route(
            "/v2/orgs/{org_id}/connections",
            get(
                |State(state): State<ServerState>,
                 AxumPath(org_id): AxumPath<String>,
                 headers: HeaderMap| async move {
                    let auth = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or_default()
                        .to_owned();
                    state.api_calls.lock().unwrap().push((org_id, auth));
                    Json(json!({ "items": [] }))
                },
            ),
        )
        .with_state(state);

    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    MockIssuer {
        origin,
        started: started_rx,
        release: release_tx,
        api_calls,
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn credentials_path(home: &Path) -> PathBuf {
    home.join("proofline").join("credentials.json")
}

fn clerk_entry(
    token: &str,
    refresh_token: &str,
    org: &str,
    issuer: &str,
    expires_at: u64,
) -> Value {
    json!({
        "token": token,
        "organization_id": org,
        "scope": null,
        "expires_at": expires_at,
        "renewal": {
            "refresh_token": refresh_token,
            "issuer": issuer,
            "client_id": "cli",
        },
    })
}

fn write_credentials_atomic(home: &Path, entries: &Value) {
    let dir = home.join("proofline");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut temp = tempfile::Builder::new()
        .prefix(".credentials-test")
        .permissions(std::fs::Permissions::from_mode(0o600))
        .tempfile_in(&dir)
        .unwrap();
    serde_json::to_writer(&mut temp, entries).unwrap();
    temp.as_file().sync_all().unwrap();
    temp.persist(credentials_path(home)).unwrap();
}

fn read_credentials(home: &Path) -> Value {
    let raw = std::fs::read_to_string(credentials_path(home)).unwrap();
    serde_json::from_str(&raw).unwrap()
}

fn file_mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn cli(home: &Path, origin: &str, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_proofline"));
    command
        .args(["--base-url", origin])
        .args(args)
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home)
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/proofline-test-unavailable-bus",
        )
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .env("PROOFLINE_CLERK_ISSUER", origin)
        .env("PROOFLINE_CLERK_CLIENT_ID", "cli")
        .env_remove("PROOFLINE_TOKEN")
        .env_remove("PROOFLINE_ORGANIZATION_ID")
        .env_remove("PROOFLINE_CLERK_DISCOVERY")
        .kill_on_drop(true)
        .current_dir(home);
    command
}

async fn wait_for_refresh(started: oneshot::Receiver<()>) {
    tokio::time::timeout(WAIT_TIMEOUT, started)
        .await
        .expect("timed out waiting for token refresh to start")
        .expect("refresh signal channel closed before starting");
}

#[tokio::test]
async fn refresh_racing_logout_keeps_credentials_removed() {
    let home = tempfile::tempdir().unwrap();
    let issuer = start_mock_issuer().await;
    let slot_key = format!("{}#clerk-api", issuer.origin);
    write_credentials_atomic(
        home.path(),
        &json!({ slot_key: clerk_entry("old", "old-refresh", ORG_A, &issuer.origin, 1) }),
    );

    let refreshing = cli(home.path(), &issuer.origin, &["connections", "list"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_refresh(issuer.started).await;

    let logout = cli(home.path(), &issuer.origin, &["logout"])
        .output()
        .await
        .unwrap();
    assert!(
        logout.status.success(),
        "logout failed: {}",
        String::from_utf8_lossy(&logout.stderr)
    );
    assert!(!credentials_path(home.path()).exists());

    let _ = issuer.release.send(());
    let output = tokio::time::timeout(WAIT_TIMEOUT, refreshing.wait_with_output())
        .await
        .expect("timed out waiting for connections list")
        .unwrap();
    assert!(
        !output.status.success(),
        "expected refresh to fail after logout, stdout={}, stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !credentials_path(home.path()).exists(),
        "refresh restored credentials after logout"
    );
    assert!(issuer.api_calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn refresh_racing_newer_same_org_sign_in_preserves_and_uses_newer() {
    let home = tempfile::tempdir().unwrap();
    let issuer = start_mock_issuer().await;
    let slot_key = format!("{}#clerk-api", issuer.origin);
    write_credentials_atomic(
        home.path(),
        &json!({ &slot_key: clerk_entry("old", "old-refresh", ORG_A, &issuer.origin, 1) }),
    );

    let refreshing = cli(home.path(), &issuer.origin, &["connections", "list"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_refresh(issuer.started).await;

    let newer_expiry = now_secs() + 3600;
    write_credentials_atomic(
        home.path(),
        &json!({
            &slot_key: clerk_entry("newer", "newer-refresh", ORG_A, &issuer.origin, newer_expiry)
        }),
    );

    let _ = issuer.release.send(());
    let output = tokio::time::timeout(WAIT_TIMEOUT, refreshing.wait_with_output())
        .await
        .expect("timed out waiting for connections list")
        .unwrap();
    assert!(
        output.status.success(),
        "expected newer same-org sign-in to be used: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stored = read_credentials(home.path());
    assert_eq!(stored[&slot_key]["token"], "newer");
    assert_eq!(
        stored[&slot_key]["renewal"]["refresh_token"],
        "newer-refresh"
    );
    assert_eq!(file_mode(&credentials_path(home.path())), 0o600);
    assert_eq!(
        *issuer.api_calls.lock().unwrap(),
        vec![(ORG_A.to_owned(), "Bearer newer".to_owned())]
    );
}

#[tokio::test]
async fn refresh_racing_newer_different_org_sign_in_preserves_newer_and_refuses() {
    let home = tempfile::tempdir().unwrap();
    let issuer = start_mock_issuer().await;
    let slot_key = format!("{}#clerk-api", issuer.origin);
    write_credentials_atomic(
        home.path(),
        &json!({ &slot_key: clerk_entry("old", "old-refresh", ORG_A, &issuer.origin, 1) }),
    );

    let refreshing = cli(home.path(), &issuer.origin, &["connections", "list"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_refresh(issuer.started).await;

    let newer_expiry = now_secs() + 3600;
    write_credentials_atomic(
        home.path(),
        &json!({
            &slot_key: clerk_entry("other-org-newer", "other-org-refresh", ORG_B, &issuer.origin, newer_expiry)
        }),
    );

    let _ = issuer.release.send(());
    let output = tokio::time::timeout(WAIT_TIMEOUT, refreshing.wait_with_output())
        .await
        .expect("timed out waiting for connections list")
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "expected refresh to refuse different org sign-in, stderr={stderr}"
    );
    assert!(stderr.contains(ORG_B), "stderr={stderr}");

    let stored = read_credentials(home.path());
    assert_eq!(stored[&slot_key]["token"], "other-org-newer");
    assert_eq!(stored[&slot_key]["organization_id"], ORG_B);
    assert_eq!(
        stored[&slot_key]["renewal"]["refresh_token"],
        "other-org-refresh"
    );
    assert!(issuer.api_calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn refresh_racing_logout_preserves_other_origins_in_credential_file() {
    let home = tempfile::tempdir().unwrap();
    let issuer = start_mock_issuer().await;
    let slot_key = format!("{}#clerk-api", issuer.origin);
    let other_expiry = now_secs() + 3600;
    write_credentials_atomic(
        home.path(),
        &json!({
            &slot_key: clerk_entry("old", "old-refresh", ORG_A, &issuer.origin, 1),
            OTHER_ORIGIN_KEY: clerk_entry("keep", "keep-refresh", ORG_B, "https://other.example", other_expiry),
        }),
    );

    let refreshing = cli(home.path(), &issuer.origin, &["connections", "list"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_refresh(issuer.started).await;

    let logout = cli(home.path(), &issuer.origin, &["logout"])
        .output()
        .await
        .unwrap();
    assert!(
        logout.status.success(),
        "logout failed: {}",
        String::from_utf8_lossy(&logout.stderr)
    );
    let after_logout = read_credentials(home.path());
    assert!(after_logout.get(&slot_key).is_none());
    assert_eq!(after_logout[OTHER_ORIGIN_KEY]["token"], "keep");

    let _ = issuer.release.send(());
    let output = tokio::time::timeout(WAIT_TIMEOUT, refreshing.wait_with_output())
        .await
        .expect("timed out waiting for connections list")
        .unwrap();
    assert!(
        !output.status.success(),
        "expected refresh to fail after logout, stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(issuer.api_calls.lock().unwrap().is_empty());

    let after_refresh = read_credentials(home.path());
    assert!(
        after_refresh.get(&slot_key).is_none(),
        "refresh restored logged-out origin: {after_refresh}"
    );
    assert_eq!(after_refresh[OTHER_ORIGIN_KEY]["token"], "keep");
    assert_eq!(
        after_refresh[OTHER_ORIGIN_KEY]["renewal"]["refresh_token"],
        "keep-refresh"
    );
}

#[tokio::test]
async fn refresh_without_race_updates_credential_file() {
    let home = tempfile::tempdir().unwrap();
    let issuer = start_mock_issuer().await;
    let slot_key = format!("{}#clerk-api", issuer.origin);
    write_credentials_atomic(
        home.path(),
        &json!({ &slot_key: clerk_entry("old", "old-refresh", ORG_A, &issuer.origin, 1) }),
    );

    let refreshing = cli(home.path(), &issuer.origin, &["connections", "list"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_refresh(issuer.started).await;
    let _ = issuer.release.send(());

    let output = tokio::time::timeout(WAIT_TIMEOUT, refreshing.wait_with_output())
        .await
        .expect("timed out waiting for connections list")
        .unwrap();
    assert!(
        output.status.success(),
        "connections list failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stored = read_credentials(home.path());
    assert_eq!(stored[&slot_key]["token"], "renewed");
    assert_eq!(
        stored[&slot_key]["renewal"]["refresh_token"],
        "renewed-refresh"
    );
    assert_eq!(file_mode(&credentials_path(home.path())), 0o600);
    assert_eq!(
        *issuer.api_calls.lock().unwrap(),
        vec![(ORG_A.to_owned(), "Bearer renewed".to_owned())]
    );
}
