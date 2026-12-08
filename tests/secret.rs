//! `proofline secret set` against a loopback stand-in: one PUT carries the
//! value, and no output repeats it.

use std::path::Path;
use std::process::Output;
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::http::{HeaderMap, Method, StatusCode, Uri, header};
use axum::{Json, Router};
use serde_json::{Value, json};
use tokio::process::Command;

const ORG: &str = "0190f3a0-0000-7000-8000-000000000001";
const TOKEN: &str = "pld_secretsecretsecret";
const VALUE: &str = "sk-live value with spaces";
const FROM_ENV: [&str; 5] = ["secret", "set", "MODEL_KEY", "--from-env", "MODEL_KEY"];
const MAX_VALUE_BYTES: usize = 32_768;

#[derive(Debug)]
struct Request {
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
}

type Received = Arc<Mutex<Vec<Request>>>;

async fn serve(status: StatusCode, reply: Value) -> (String, Received) {
    let received = Received::default();
    let seen = Arc::clone(&received);
    let app = Router::new().fallback(
        move |method: Method, uri: Uri, headers: HeaderMap, body: Bytes| {
            let seen = Arc::clone(&seen);
            let reply = reply.clone();
            async move {
                seen.lock().unwrap().push(Request {
                    method,
                    uri,
                    headers,
                    body,
                });
                (status, Json(reply))
            }
        },
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (origin, received)
}

fn cli(origin: &str, directory: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_proofline"));
    command
        .args(["--base-url", origin])
        .env_remove("PROOFLINE_ORGANIZATION_ID")
        .env_remove("PROOFLINE_CLERK_DISCOVERY")
        .env_remove("PROOFLINE_CLERK_CLIENT_ID")
        .env_remove("PROOFLINE_CLERK_ISSUER")
        .env("PROOFLINE_TOKEN", TOKEN)
        .env("XDG_CONFIG_HOME", directory)
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/proofline-test-unavailable-bus",
        )
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .env("PATH", "")
        .env_remove("MODEL_KEY")
        .current_dir(directory);
    command
}

fn silent_about_the_value(output: &Output) {
    for stream in [&output.stdout, &output.stderr] {
        assert!(!String::from_utf8_lossy(stream).contains(VALUE));
        assert!(!String::from_utf8_lossy(stream).contains(TOKEN));
    }
}

fn assert_one_put(received: &Received, value: &str) {
    let requests = received.lock().unwrap();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert_eq!(request.method, Method::PUT);
    assert_eq!(
        request.uri.to_string(),
        format!("/v2/orgs/{ORG}/secrets/MODEL_KEY")
    );
    assert_eq!(
        request.headers[header::AUTHORIZATION],
        format!("Bearer {TOKEN}")
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&request.body).unwrap(),
        json!({ "value": value })
    );
}

fn assert_success(output: &Output, received: &Received, value: &str) {
    silent_about_the_value(output);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(String::from_utf8_lossy(&output.stdout), "MODEL_KEY\n");
    assert_one_put(received, value);
}

#[tokio::test]
async fn set_sends_the_value_once_from_the_environment_or_a_file_and_never_prints_it() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("key.txt");
    std::fs::write(&file, format!("{VALUE}\n")).unwrap();
    let variable_value = format!("{VALUE}\r\n");
    let (origin, received) = serve(StatusCode::OK, json!({ "name": "MODEL_KEY" })).await;
    let output = cli(&origin, directory.path())
        .args(["--org", ORG])
        .args(FROM_ENV)
        .env("MODEL_KEY", &variable_value)
        .output()
        .await
        .unwrap();
    assert_success(&output, &received, &variable_value);

    let (origin, received) = serve(StatusCode::OK, json!({ "name": "MODEL_KEY" })).await;
    let output = cli(&origin, directory.path())
        .env("PROOFLINE_ORGANIZATION_ID", ORG)
        .args(["secret", "set", "MODEL_KEY", "--from-file"])
        .arg(file)
        .output()
        .await
        .unwrap();
    assert_success(&output, &received, VALUE);
}

#[tokio::test]
async fn set_accepts_a_file_at_the_byte_limit_after_removing_crlf() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("key.txt");
    let value = format!("{VALUE}{}\n", "x".repeat(MAX_VALUE_BYTES - VALUE.len() - 1));
    std::fs::write(&file, format!("{value}\r\n")).unwrap();
    let (origin, received) = serve(StatusCode::OK, json!({ "name": "MODEL_KEY" })).await;
    let output = cli(&origin, directory.path())
        .args(["--org", ORG, "secret", "set", "MODEL_KEY", "--from-file"])
        .arg(file)
        .output()
        .await
        .unwrap();
    assert_success(&output, &received, &value);
}

#[tokio::test]
async fn set_rejects_oversized_values_from_a_file_or_environment_before_any_request() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("key.txt");
    let value = format!(
        "{VALUE}{}",
        "é".repeat((MAX_VALUE_BYTES - VALUE.len()).div_ceil(2))
    );
    assert_eq!(value.len(), MAX_VALUE_BYTES + 1);
    std::fs::write(&file, format!("{value}\r\n")).unwrap();
    let (origin, received) = serve(StatusCode::OK, json!({ "name": "MODEL_KEY" })).await;
    let from_file = cli(&origin, directory.path())
        .args(["--org", ORG, "secret", "set", "MODEL_KEY", "--from-file"])
        .arg(file)
        .output()
        .await
        .unwrap();
    let from_env = cli(&origin, directory.path())
        .args(["--org", ORG])
        .args(FROM_ENV)
        .env("MODEL_KEY", value)
        .output()
        .await
        .unwrap();
    assert_eq!(received.lock().unwrap().len(), 0);
    for output in [from_file, from_env] {
        silent_about_the_value(&output);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            "proofline: the secret value must be at most 32768 bytes\n"
        );
    }
}

#[tokio::test]
async fn environment_token_without_an_organization_stops_before_any_request() {
    let directory = tempfile::tempdir().unwrap();
    // A fresh cache lets the test detect updater startup without contacting the release host.
    let cache = directory.path().join("proofline");
    std::fs::create_dir_all(&cache).unwrap();
    let checked = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    std::fs::write(
        cache.join("update.json"),
        json!({"checked": checked}).to_string(),
    )
    .unwrap();
    let (origin, received) = serve(StatusCode::NOT_FOUND, json!({})).await;
    let output = cli(&origin, directory.path())
        .env_remove("PROOFLINE_NO_UPDATE_CHECK")
        .env("XDG_CACHE_HOME", directory.path())
        .env("LOCALAPPDATA", directory.path())
        .args(FROM_ENV)
        .env("MODEL_KEY", VALUE)
        .output()
        .await
        .unwrap();
    silent_about_the_value(&output);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert_eq!(received.lock().unwrap().len(), 0);
    assert!(!cache.join("update.lock").exists());
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("pass --org ORGANIZATION_ID or set PROOFLINE_ORGANIZATION_ID")
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn stored_sign_in_writes_once_to_its_approved_organization() {
    use std::os::unix::fs::PermissionsExt as _;

    let directory = tempfile::tempdir().unwrap();
    let (origin, received) = serve(StatusCode::OK, json!({ "name": "MODEL_KEY" })).await;
    let config = directory.path().join("proofline");
    std::fs::create_dir_all(&config).unwrap();
    let file = config.join("credentials.json");
    std::fs::write(
        &file,
        json!({(&origin): {
            "token": TOKEN, "organization_id": ORG, "scope":"org:configure"
        }})
        .to_string(),
    )
    .unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();

    let output = cli(&origin, directory.path())
        .env_remove("PROOFLINE_TOKEN")
        .args(FROM_ENV)
        .env("MODEL_KEY", VALUE)
        .output()
        .await
        .unwrap();
    assert_success(&output, &received, VALUE);

    let other = "0190f3a0-0000-7000-8000-000000000002";
    let refused = cli(&origin, directory.path())
        .env_remove("PROOFLINE_TOKEN")
        .args(["--org", other])
        .args(FROM_ENV)
        .env("MODEL_KEY", VALUE)
        .output()
        .await
        .unwrap();
    silent_about_the_value(&refused);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains(ORG));
    assert_one_put(&received, VALUE);
}

#[tokio::test]
async fn set_reports_a_refusal_and_a_missing_source_without_the_value() {
    let directory = tempfile::tempdir().unwrap();
    let (origin, received) = serve(
        StatusCode::FORBIDDEN,
        json!({ "detail": "org:configure is required" }),
    )
    .await;
    let refused = cli(&origin, directory.path())
        .args(["--org", ORG])
        .args(FROM_ENV)
        .env("MODEL_KEY", VALUE)
        .output()
        .await
        .unwrap();
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("org:configure is required"));
    assert_one_put(&received, VALUE);
    silent_about_the_value(&refused);

    // An unset variable, a bad name and a missing source stop before any request.
    for args in [
        FROM_ENV.as_slice(),
        &[
            "secret",
            "set",
            "9-bad/name",
            "--from-env",
            "PROOFLINE_TOKEN",
        ],
        &["secret", "set", "MODEL_KEY"],
    ] {
        let output = cli(&origin, directory.path())
            .args(["--org", ORG])
            .args(args)
            .output()
            .await
            .unwrap();
        silent_about_the_value(&output);
        assert!(!output.status.success(), "{output:?}");
    }
    assert_eq!(received.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn set_renders_a_typed_problem_by_its_code_without_the_value() {
    let directory = tempfile::tempdir().unwrap();
    let (origin, received) = serve(
        StatusCode::FORBIDDEN,
        json!({
            "type": "urn:proofline:api:v2:private_beta_required",
            "title": "Forbidden",
            "status": 403,
            "detail": "Forbidden",
            "code": "private_beta_required",
        }),
    )
    .await;
    let output = cli(&origin, directory.path())
        .args(["--org", ORG])
        .args(FROM_ENV)
        .env("MODEL_KEY", VALUE)
        .output()
        .await
        .unwrap();
    assert!(!output.status.success(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("This feature is in private beta for this organization."),
        "{stderr}"
    );
    assert!(!stderr.contains("returned HTTP 403"), "{stderr}");
    assert_one_put(&received, VALUE);
    silent_about_the_value(&output);
}
