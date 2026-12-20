//! `proofline env create`, `env bind` and `env status` against a loopback
//! stand-in for Proofline: the GitHub Environments a repository deploys
//! through reach the proposal as selected, and a bind that names a
//! repository without a selection keeps the one the environment stores.

use std::sync::{Arc, Mutex};

use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};

const ORG: &str = "0190f3a0-0000-7000-8000-000000000001";
const TOKEN: &str = "pld_secretsecretsecret";
const ENVIRONMENT: &str = "0190f3a0-0000-7000-8000-0000000000e1";
/// An environment the caller's sign-in may not read.
const UNREADABLE: &str = "0190f3a0-0000-7000-8000-0000000000e2";
const CHANGE: &str = "0190f3a0-0000-7000-8000-0000000000c1";
const API: &str = "0190f3a0-0000-7000-8000-0000000000a1";
const WEB: &str = "0190f3a0-0000-7000-8000-0000000000a2";
const DOCS: &str = "0190f3a0-0000-7000-8000-0000000000a3";
const WORKER: &str = "0190f3a0-0000-7000-8000-0000000000a4";
const NEW: &str = "0190f3a0-0000-7000-8000-0000000000a5";

/// Every repository the organization links, by full name.
const LINKED: [(&str, &str); 5] = [
    ("acme/api", API),
    ("acme/web", WEB),
    ("acme/docs", DOCS),
    ("acme/worker", WORKER),
    ("acme/new", NEW),
];

/// The stand-in's record of every request and every proposal body.
#[derive(Clone, Default)]
struct Seen {
    requests: Arc<Mutex<Vec<String>>>,
    proposals: Arc<Mutex<Vec<Value>>>,
}

impl Seen {
    fn requests(&self) -> Vec<String> {
        std::mem::take(&mut *self.requests.lock().unwrap())
    }

    fn proposals(&self) -> Vec<Value> {
        std::mem::take(&mut *self.proposals.lock().unwrap())
    }

    fn record(&self, headers: &HeaderMap, request: String) {
        assert_eq!(headers[header::AUTHORIZATION], format!("Bearer {TOKEN}"));
        self.requests.lock().unwrap().push(request);
    }
}

fn bound(
    repository_id: &str,
    full_name: &str,
    participation: &str,
    names: &[&str],
    workflow_only: bool,
) -> Value {
    json!({
        "repository_id": repository_id,
        "full_name": full_name,
        "provider": "github",
        "provider_host": "github.com",
        "participation": participation,
        "environment_names": names,
        "workflow_only": workflow_only,
    })
}

/// What the environment binds: `acme/api` deploys through `production`, as
/// an administrator chose in the console; `acme/docs` gives review context
/// only; `acme/worker` deploys without a GitHub Environment; and `acme/web`
/// still waits for its GitHub Environments to be chosen.
fn stored_repositories() -> Value {
    json!([
        bound(API, "acme/api", "DELIVERY", &["production"], false),
        bound(DOCS, "acme/docs", "CODE_ONLY", &[], false),
        bound(WORKER, "acme/worker", "DELIVERY", &[], true),
        bound(WEB, "acme/web", "DELIVERY", &[], false),
    ])
}

fn environment(id: &str, repositories: Value) -> Value {
    json!({
        "environment_id": id,
        "external_key": "production",
        "display_name": "Production",
        "delivery_mechanism": "GITHUB_ACTIONS",
        "cloud_connections": [],
        "repositories": repositories,
        "sync_status": {
            "status": "COMPLETE",
            "qualified_for_authority": true,
            "resource_count": 12,
            "synced_at": "2026-12-20T10:00:00Z",
            "outcome": "COMPLETE",
        },
    })
}

async fn repos(
    State(seen): State<Seen>,
    Path(org): Path<String>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Json<Value> {
    assert_eq!(org, ORG);
    let query = query.unwrap_or_default();
    seen.record(&headers, format!("GET repos?{query}"));
    let search = url::form_urlencoded::parse(query.as_bytes())
        .find(|(name, _)| name == "search")
        .map(|(_, value)| value.to_ascii_lowercase())
        .unwrap();
    let items: Vec<Value> = LINKED
        .iter()
        .filter(|(full_name, _)| full_name.contains(&search))
        .map(|(full_name, id)| json!({"repository_id": id, "full_name": full_name}))
        .collect();
    Json(json!({"items": items, "next_cursor": null}))
}

async fn sync_status(
    State(seen): State<Seen>,
    Path((org, env)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    assert_eq!(org, ORG);
    seen.record(&headers, format!("GET sync-status {env}"));
    let refusal = |status: StatusCode, kind: &str, detail: &str| {
        let body = json!({"type": format!("urn:proofline:api:v2:{kind}"), "title": kind,
            "status": status.as_u16(), "detail": detail});
        (status, Json(body)).into_response()
    };
    match env.as_str() {
        ENVIRONMENT => Json(environment(ENVIRONMENT, stored_repositories())).into_response(),
        UNREADABLE => refusal(
            StatusCode::FORBIDDEN,
            "forbidden",
            "This token lacks the org:read scope.",
        ),
        _ => refusal(StatusCode::NOT_FOUND, "not_found", "environment not found"),
    }
}

/// Apply every proposal at once, answering for the change it was sent.
async fn propose(
    State(seen): State<Seen>,
    Path(org): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    assert_eq!(org, ORG);
    seen.record(&headers, "POST proposals".to_owned());
    let answer = json!({
        "applied": true,
        "change": {
            "id": CHANGE,
            "request_id": body["request_id"],
            "operation": body["operation"],
            "state": "APPLIED",
        },
    });
    seen.proposals.lock().unwrap().push(body);
    (StatusCode::OK, Json(answer)).into_response()
}

async fn proofline() -> (String, Seen) {
    let seen = Seen::default();
    let app = Router::new()
        .route("/v2/orgs/{org}/repos", get(repos))
        .route(
            "/v2/orgs/{org}/environments/{env}/sync-status",
            get(sync_status),
        )
        .route("/v2/orgs/{org}/config/proposals", post(propose))
        .with_state(seen.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (origin, seen)
}

async fn cli(origin: &str, args: &[&str]) -> std::process::Output {
    let directory = tempfile::tempdir().unwrap();
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"));
    command
        .args(["--base-url", origin, "--org", ORG])
        .args(args)
        .env("PROOFLINE_TOKEN", TOKEN)
        .env_remove("PROOFLINE_ORGANIZATION_ID")
        // An explicit token must work without a reachable keychain bus.
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/proofline-test-unavailable-bus",
        )
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .env("PATH", "")
        .current_dir(directory.path())
        .kill_on_drop(true);
    tokio::time::timeout(std::time::Duration::from_secs(15), command.output())
        .await
        .unwrap()
        .unwrap()
}

fn scope(repository_id: &str, names: &[&str], participation: &str, workflow_only: bool) -> Value {
    json!({
        "repository_id": repository_id,
        "github_environment_names": names,
        "participation": participation,
        "workflow_only": workflow_only,
    })
}

fn search(name: &str) -> String {
    format!("GET repos?search={}&limit=100", name.replace('/', "%2F"))
}

/// The one proposal a command sent, with the request ID it chose checked
/// and removed.
fn only_proposal(seen: &Seen, operation: &str) -> Value {
    let mut proposals = seen.proposals();
    assert_eq!(proposals.len(), 1, "{proposals:?}");
    let mut proposal = proposals.remove(0);
    assert_eq!(proposal["operation"], operation);
    let request_id = proposal.as_object_mut().unwrap().remove("request_id");
    assert!(
        request_id
            .as_ref()
            .and_then(Value::as_str)
            .is_some_and(|id| uuid::Uuid::parse_str(id).is_ok()),
        "{request_id:?}"
    );
    proposal
}

#[tokio::test]
async fn create_sends_each_repositorys_github_environments_and_participation() {
    for json in [false, true] {
        let (origin, seen) = proofline().await;
        let mut args = vec![
            "env",
            "create",
            "--name",
            "Production",
            "--repo",
            "acme/api=production,staging",
            "--code-only",
            "acme/docs",
            "--repo",
            WORKER,
            "--workflow-only",
            "acme/new",
        ];
        if json {
            args.push("--json");
        }
        let output = cli(&origin, &args).await;
        assert!(output.status.success(), "{output:?}");
        if json {
            // The notes stay on stderr, so stdout is the service's document.
            assert_eq!(
                serde_json::from_slice::<Value>(&output.stdout).unwrap()["change"]["state"],
                "APPLIED"
            );
        } else {
            assert_eq!(
                String::from_utf8_lossy(&output.stdout),
                "Creating environment (Production) applied.\n"
            );
        }
        // The repository named without `=` keeps the declaration earlier
        // releases sent for every repository, and the command says what it
        // means; `--workflow-only` states it, so it needs no note.
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            format!(
                "`{WORKER}` is declared to deploy without a GitHub Environment; pass `--repo {WORKER}=ENVIRONMENT[,ENVIRONMENT]` to cover its GitHub Environments, or `--workflow-only {WORKER}` to state the declaration.\n"
            )
        );
        assert_eq!(
            only_proposal(&seen, "environment.create"),
            json!({
                "operation": "environment.create",
                "input": {
                    "external_key": "production",
                    "display_name": "Production",
                    "repositories": [
                        scope(API, &["production", "staging"], "DELIVERY", false),
                        scope(WORKER, &[], "DELIVERY", true),
                        scope(DOCS, &[], "CODE_ONLY", false),
                        scope(NEW, &[], "DELIVERY", true),
                    ],
                    "aws_connections": [],
                },
            })
        );
        // A new environment stores nothing to keep, so no environment is read.
        assert_eq!(
            seen.requests(),
            [
                search("acme/api"),
                search("acme/docs"),
                search("acme/new"),
                "POST proposals".to_owned()
            ]
        );
    }
}

#[tokio::test]
async fn bind_keeps_the_stored_selection_of_a_repository_named_without_one() {
    let (origin, seen) = proofline().await;
    // `acme/api` stores `production`; `acme/new` is new to the environment;
    // `acme/worker`, bound before, is left out and so leaves the set.
    let output = cli(
        &origin,
        &[
            "env",
            "bind",
            ENVIRONMENT,
            "--repo",
            "acme/api",
            "--repo",
            "acme/web=staging",
            "--code-only",
            DOCS,
            "--repo",
            "acme/new",
        ],
    )
    .await;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        format!("Updating environment ({ENVIRONMENT}) applied.\n")
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "Keeping the stored selection of `acme/api` (DELIVERY via production).\n\
         `acme/new` is declared to deploy without a GitHub Environment; pass `--repo acme/new=ENVIRONMENT[,ENVIRONMENT]` to cover its GitHub Environments, or `--workflow-only acme/new` to state the declaration.\n"
    );
    // Every `--repo` comes first, then `--code-only` and `--workflow-only`;
    // the contract reads the set without regard to order.
    // `environment.update` replaces the set, so the stored selection of
    // `acme/api` is sent back rather than erased, and the set the command
    // read is quoted, so an edit made since then conflicts instead of
    // being overwritten.
    assert_eq!(
        only_proposal(&seen, "environment.update"),
        json!({
            "operation": "environment.update",
            "parameters": {"env_id": ENVIRONMENT},
            "input": {
                "repositories": [
                    scope(API, &["production"], "DELIVERY", false),
                    scope(WEB, &["staging"], "DELIVERY", false),
                    scope(NEW, &[], "DELIVERY", true),
                    scope(DOCS, &[], "CODE_ONLY", false),
                ],
                "expected_repositories": [
                    scope(API, &["production"], "DELIVERY", false),
                    scope(DOCS, &[], "CODE_ONLY", false),
                    scope(WORKER, &[], "DELIVERY", true),
                    scope(WEB, &[], "DELIVERY", false),
                ],
            },
        })
    );
    assert_eq!(
        seen.requests(),
        [
            format!("GET sync-status {ENVIRONMENT}"),
            search("acme/api"),
            search("acme/web"),
            search("acme/new"),
            "POST proposals".to_owned(),
        ]
    );

    // With every selection on the command line there is nothing to keep,
    // and nothing is read.
    let output = cli(
        &origin,
        &[
            "env",
            "bind",
            ENVIRONMENT,
            "--repo",
            &format!("{API}=staging"),
            "--workflow-only",
            WORKER,
        ],
    )
    .await;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert_eq!(
        only_proposal(&seen, "environment.update")["input"],
        json!({"repositories": [
            scope(API, &["staging"], "DELIVERY", false),
            scope(WORKER, &[], "DELIVERY", true),
        ]})
    );
    assert_eq!(seen.requests(), ["POST proposals"]);
}

#[tokio::test]
async fn bind_refuses_before_proposing_when_it_cannot_send_the_set_it_was_given() {
    let (origin, seen) = proofline().await;
    let missing = "0190f3a0-0000-7000-8000-0000000000e9";
    for (environment, args, message, requests) in [
        (
            ENVIRONMENT,
            vec!["--repo", "acme/api=production", "--code-only", API],
            format!("repository `acme/api` is passed more than once (also as `{API}`)"),
            vec![search("acme/api")],
        ),
        (
            ENVIRONMENT,
            vec!["--repo", "acme/web=Staging,staging"],
            "names the GitHub Environment `staging` more than once".to_owned(),
            vec![],
        ),
        (
            ENVIRONMENT,
            vec!["--code-only", "acme/docs=production"],
            "takes no GitHub Environments".to_owned(),
            vec![],
        ),
        // A stored selection that cannot be read is never guessed.
        (
            UNREADABLE,
            vec!["--repo", "acme/api"],
            "`env bind` on the organization needs the org:read scope".to_owned(),
            vec![format!("GET sync-status {UNREADABLE}")],
        ),
        (
            missing,
            vec!["--repo", "acme/api"],
            "environment not found".to_owned(),
            vec![format!("GET sync-status {missing}")],
        ),
    ] {
        let mut command = vec!["env", "bind", environment];
        command.extend(&args);
        let output = cli(&origin, &command).await;
        assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{args:?}: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(&message), "{args:?}: {stderr}");
        assert_eq!(seen.requests(), requests, "{args:?}");
    }
    assert!(seen.proposals().is_empty());
}

#[tokio::test]
async fn status_names_each_repositorys_github_environments_or_what_an_empty_selection_means() {
    let (origin, seen) = proofline().await;
    let output = cli(&origin, &["env", "status", ENVIRONMENT]).await;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        format!(
            "Environment Production (production) [{ENVIRONMENT}]
  Kian sync: COMPLETE (12 resources)
  Synced at: 2026-12-20T10:00:00Z
  Outcome: COMPLETE
  Repositories:
    - acme/api (github/github.com, DELIVERY via production) [{API}]
    - acme/docs (github/github.com, CODE_ONLY) [{DOCS}]
    - acme/worker (github/github.com, DELIVERY, no GitHub Environment) [{WORKER}]
    - acme/web (github/github.com, DELIVERY, no GitHub Environment selected) [{WEB}]
"
        )
    );
    assert_eq!(seen.requests(), [format!("GET sync-status {ENVIRONMENT}")]);
}
