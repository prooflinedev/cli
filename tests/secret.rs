//! `proofline secret set` against a loopback stand-in: one PUT carries the
//! value, and no output repeats it.

use std::sync::{Arc, Mutex};

use axum::extract::Path;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse as _;
use axum::routing::put;
use axum::{Json, Router};
use serde_json::{Value, json};

const ORG: &str = "0190f3a0-0000-7000-8000-000000000001";
const TOKEN: &str = "pld_secretsecretsecret";
const VALUE: &str = "sk-live value with spaces";

type Received = Arc<Mutex<Vec<(String, Value)>>>;

async fn serve(status: StatusCode, reply: Value) -> (String, Received) {
    let received = Received::default();
    let seen = Arc::clone(&received);
    let app = Router::new().route(
        &format!("/api/v2/organizations/{ORG}/secrets/{{name}}"),
        put(
            move |Path(name): Path<String>, headers: HeaderMap, Json(body): Json<Value>| {
                let seen = Arc::clone(&seen);
                let reply = reply.clone();
                async move {
                    assert_eq!(headers[header::AUTHORIZATION], format!("Bearer {TOKEN}"));
                    seen.lock().unwrap().push((name, body));
                    (status, Json(reply)).into_response()
                }
            },
        ),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (origin, received)
}

async fn cli(origin: &str, args: &[&str], variable: Option<&str>) -> std::process::Output {
    let directory = tempfile::tempdir().unwrap();
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"));
    command
        .args(["--base-url", origin, "--org", ORG])
        .args(args)
        .env("PROOFLINE_TOKEN", TOKEN)
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/proofline-test-unavailable-bus",
        )
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .env("PATH", "")
        .env_remove("MODEL_KEY")
        .current_dir(directory.path());
    if let Some(value) = variable {
        command.env("MODEL_KEY", value);
    }
    command.output().await.unwrap()
}

fn silent_about_the_value(output: &std::process::Output) {
    for stream in [&output.stdout, &output.stderr] {
        assert!(
            !String::from_utf8_lossy(stream).contains(VALUE),
            "{output:?}"
        );
    }
}

#[tokio::test]
async fn set_sends_the_value_once_from_the_environment_or_a_file_and_never_prints_it() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("key.txt");
    std::fs::write(&file, format!("{VALUE}\n")).unwrap();
    let file = file.to_str().unwrap();
    for (args, variable) in [
        (
            vec!["secret", "set", "MODEL_KEY", "--from-env", "MODEL_KEY"],
            Some(VALUE),
        ),
        (
            vec!["secret", "set", "MODEL_KEY", "--from-file", file],
            None,
        ),
    ] {
        let (origin, received) = serve(StatusCode::OK, json!({ "name": "MODEL_KEY" })).await;
        let output = cli(&origin, &args, variable).await;
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            *received.lock().unwrap(),
            [("MODEL_KEY".to_owned(), json!({ "value": VALUE }))]
        );
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            "Stored secret MODEL_KEY.\n"
        );
        silent_about_the_value(&output);
    }
}

#[tokio::test]
async fn set_reports_a_refusal_and_a_missing_source_without_the_value() {
    let (origin, received) = serve(
        StatusCode::FORBIDDEN,
        json!({ "detail": "org:configure is required" }),
    )
    .await;
    let refused = cli(
        &origin,
        &["secret", "set", "MODEL_KEY", "--from-env", "MODEL_KEY"],
        Some(VALUE),
    )
    .await;
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("org:configure is required"));
    assert_eq!(received.lock().unwrap().len(), 1);
    silent_about_the_value(&refused);

    // An unset variable, a bad name and a missing source stop before any request.
    for args in [
        vec!["secret", "set", "MODEL_KEY", "--from-env", "MODEL_KEY"],
        vec![
            "secret",
            "set",
            "9-bad/name",
            "--from-env",
            "PROOFLINE_TOKEN",
        ],
        vec!["secret", "set", "MODEL_KEY"],
    ] {
        let output = cli(&origin, &args, None).await;
        assert!(!output.status.success(), "{output:?}");
    }
    assert_eq!(received.lock().unwrap().len(), 1);
}
