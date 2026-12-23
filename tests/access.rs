use std::collections::HashMap;

use axum::extract::Query;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse as _, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{Value, json};

const ORG: &str = "0190f3a0-0000-7000-8000-000000000001";
const TOKEN: &str = "pld_secretsecretsecret";
const DEPLOY: &str = "0190f3a0-0000-7000-8000-0000000000a1";
const RETIRED: &str = "0190f3a0-0000-7000-8000-0000000000a2";
const OLD_KEY: &str = "0190f3a0-0000-7000-8000-0000000000b1";
const REPOSITORY: &str = "0190f3a0-0000-7000-8000-0000000000c1";

fn conforms(page: &Value) {
    let mut schema: Value = serde_json::from_str(include_str!(concat!(
        env!("OUT_DIR"),
        "/openapi.public.json"
    )))
    .unwrap();
    schema["$ref"] = json!("#/components/schemas/ServiceAccountInventoryPage");
    jsonschema::validate(&schema, page).unwrap();
}

async fn inventory(headers: HeaderMap, Query(query): Query<HashMap<String, String>>) -> Response {
    assert_eq!(headers[header::AUTHORIZATION], format!("Bearer {TOKEN}"));
    assert_eq!(query["limit"], "100");
    let page = match query.get("cursor").map(String::as_str) {
        None => json!({
            "items": [{
                "id": DEPLOY, "name": "deploy", "enabled": true,
                "keys": [{
                    "id": OLD_KEY, "created_at": "2020-01-01T00:00:00Z",
                    "expires_at": "2999-01-01T00:00:00Z",
                    "last_used_at": "2020-02-01T00:00:00.123456Z", "revoked_at": null,
                }],
                "repository_grants": [],
            }],
            "next_cursor": "page 2",
        }),
        Some("page 2") => json!({
            "items": [
                {
                    "id": DEPLOY, "name": "deploy", "enabled": true, "keys": [],
                    "repository_grants": [{
                        "id": OLD_KEY, "repository_id": REPOSITORY, "access": "WRITE",
                    }],
                },
                {
                    "id": RETIRED, "name": "retired", "enabled": false,
                    "keys": [], "repository_grants": [],
                },
            ],
            "next_cursor": null,
        }),
        Some(other) => panic!("unexpected cursor {other}"),
    };
    conforms(&page);
    Json(page).into_response()
}

async fn refused() -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({
            "title": "forbidden", "status": 403,
            "detail": "This inventory needs an organization administrator",
        })),
    )
        .into_response()
}

async fn serve(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    origin
}

async fn access(origin: &str, args: &[&str]) -> std::process::Output {
    let directory = tempfile::tempdir().unwrap();
    tokio::time::timeout(
        std::time::Duration::from_secs(15),
        tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"))
            .args(["--base-url", origin, "--org", ORG, "access"])
            .args(args)
            .env("PROOFLINE_TOKEN", TOKEN)
            .env(
                "DBUS_SESSION_BUS_ADDRESS",
                "unix:path=/proofline-test-unavailable-bus",
            )
            .env("PROOFLINE_NO_UPDATE_CHECK", "1")
            .env("PATH", "")
            .current_dir(directory.path())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .unwrap()
    .unwrap()
}

#[tokio::test]
async fn an_account_split_across_pages_is_audited_once() {
    let path = format!("/v2/orgs/{ORG}/service-accounts");
    let origin = serve(Router::new().route(&path, get(inventory))).await;

    let output = access(&origin, &["--json"]).await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let audit: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(audit["organization_id"], ORG);
    assert_eq!(audit["accounts_needing_attention"], 1);
    let accounts = audit["accounts"].as_array().unwrap();
    assert_eq!(accounts.len(), 2);
    assert_eq!(accounts[0]["id"], DEPLOY);
    assert_eq!(accounts[0]["live_keys"], 1);
    assert_eq!(accounts[0]["write_repository_ids"], json!([REPOSITORY]));
    assert_eq!(accounts[0]["attention"].as_array().unwrap().len(), 1);
    assert_eq!(accounts[0]["attention"][0]["reason"], "KEY_UNUSED");
    assert_eq!(accounts[0]["attention"][0]["key_id"], OLD_KEY);
    assert_eq!(accounts[1]["attention"], json!([]));

    let output = access(&origin, &["--check"]).await;
    assert_eq!(output.status.code(), Some(3));
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains(&format!("key {OLD_KEY} was last used")));
    assert!(text.ends_with("Service accounts needing attention: 1 of 2\n"));
}

#[tokio::test]
async fn a_refused_inventory_is_never_a_clean_audit() {
    let path = format!("/v2/orgs/{ORG}/service-accounts");
    let origin = serve(Router::new().route(&path, get(refused))).await;
    let output = access(&origin, &["--check"]).await;
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("This inventory needs an organization administrator")
    );
}
