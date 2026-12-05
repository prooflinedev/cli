//! Real-binary tests for the retained-review comparison command.
//!
//! The stand-in console deliberately exposes only the two detail routes.  A
//! fallback records every accidental list, history, mutation, or credential
//! exchange so a passing comparison cannot hide an extra API read.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Output;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::{Json, Router};
use serde_json::{Value, json};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use uuid::Uuid;

const ORG: &str = "0190f3a0-0000-7000-8000-000000000001";
const OTHER_ORG: &str = "0190f3a0-0000-7000-8000-000000000002";
const REPOSITORY: &str = "0190f3a0-0000-7000-8000-000000000022";
const BASE_REVIEW: &str = "0190f3a0-0000-7000-8000-000000000033";
const TARGET_REVIEW: &str = "0190f3a0-0000-7000-8000-000000000034";
const BASE_CODE: &str = "0190f3a0-0000-7000-8000-000000000043";
const TARGET_CODE: &str = "0190f3a0-0000-7000-8000-000000000044";
const BASE_ASSESSMENT: &str = "0190f3a0-0000-7000-8000-000000000053";
const TARGET_ASSESSMENT: &str = "0190f3a0-0000-7000-8000-000000000054";
const BASE_FINDING: &str = "0190f3a0-0000-7000-8000-000000000063";
const TARGET_FINDING: &str = "0190f3a0-0000-7000-8000-000000000064";
const HEAD: &str = "0123456789abcdef0123456789abcdef01234567";
const BASE: &str = "89abcdef0123456789abcdef0123456789abcdef";
const TOKEN: &str = "pld_compare_test_token";

type ReviewMutation = fn(&mut Value);

#[derive(Clone, Debug)]
struct RequestRecord {
    method: Method,
    path: String,
    authorization: Option<String>,
}

#[derive(Clone, Debug)]
enum WireBody {
    Json(Value),
    Raw(Vec<u8>),
}

#[derive(Clone, Debug)]
struct PlannedReply {
    status: StatusCode,
    body: WireBody,
    retry_after: Option<&'static str>,
}

impl PlannedReply {
    fn json(body: Value) -> Self {
        Self {
            status: StatusCode::OK,
            body: WireBody::Json(body),
            retry_after: None,
        }
    }

    fn error(status: StatusCode) -> Self {
        Self {
            status,
            body: WireBody::Json(json!({
                "title": "stand-in refusal",
                "status": status.as_u16(),
                "detail": "synthetic comparison response",
            })),
            retry_after: None,
        }
    }

    fn retry(status: StatusCode) -> Self {
        Self {
            retry_after: Some("0"),
            ..Self::error(status)
        }
    }
}

#[derive(Clone)]
struct Console {
    reviews: Arc<BTreeMap<Uuid, Value>>,
    plans: Arc<Mutex<BTreeMap<Uuid, Vec<PlannedReply>>>>,
    requests: Arc<Mutex<Vec<RequestRecord>>>,
}

impl Console {
    fn new(reviews: impl IntoIterator<Item = (Uuid, Value)>) -> Self {
        Self {
            reviews: Arc::new(reviews.into_iter().collect()),
            plans: Arc::default(),
            requests: Arc::default(),
        }
    }

    fn plan(&self, id: Uuid, replies: Vec<PlannedReply>) {
        self.plans.lock().unwrap().insert(id, replies);
    }

    fn requests(&self) -> Vec<RequestRecord> {
        self.requests.lock().unwrap().clone()
    }
}

struct TestServer {
    origin: String,
    console: Console,
    task: JoinHandle<()>,
}

impl TestServer {
    async fn start(console: Console) -> Self {
        let app = Router::new()
            .route(
                "/api/v1/organizations/{organization}/reviews/{review}",
                any(detail),
            )
            .fallback(unexpected_route)
            .with_state(console.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Self {
            origin: format!("http://{address}"),
            console,
            task,
        }
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn detail(
    State(console): State<Console>,
    AxumPath((organization, review)): AxumPath<(Uuid, Uuid)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let authorization = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    console.requests.lock().unwrap().push(RequestRecord {
        method: method.clone(),
        path: uri.path().to_owned(),
        authorization: authorization.clone(),
    });
    let expected_path = format!("/api/v1/organizations/{ORG}/reviews/{review}");
    if organization != Uuid::parse_str(ORG).unwrap() {
        return StatusCode::NOT_FOUND.into_response();
    }
    if method != Method::GET {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    if authorization.as_deref() != Some(&format!("Bearer {TOKEN}")) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"title": "Unauthorized", "status": 401})),
        )
            .into_response();
    }
    debug_assert_eq!(uri.path(), expected_path);

    let planned = {
        let mut plans = console.plans.lock().unwrap();
        plans
            .get_mut(&review)
            .and_then(|replies| (!replies.is_empty()).then(|| replies.remove(0)))
    };
    let reply = planned.unwrap_or_else(|| {
        console.reviews.get(&review).cloned().map_or_else(
            || PlannedReply::error(StatusCode::NOT_FOUND),
            PlannedReply::json,
        )
    });
    let mut response = match reply.body {
        WireBody::Json(body) => (reply.status, Json(body)).into_response(),
        WireBody::Raw(body) => (reply.status, body).into_response(),
    };
    if let Some(retry_after) = reply.retry_after {
        response.headers_mut().insert(
            header::RETRY_AFTER,
            retry_after.parse().expect("valid test Retry-After"),
        );
    }
    response
}

async fn unexpected_route(
    State(console): State<Console>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    console.requests.lock().unwrap().push(RequestRecord {
        method,
        path: uri.path().to_owned(),
        authorization: headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned),
    });
    StatusCode::NOT_FOUND.into_response()
}

async fn cli(origin: &str, args: &[&str]) -> Output {
    let directory = tempfile::tempdir().unwrap();
    cli_in(origin, args, directory.path()).await
}

async fn cli_in(origin: &str, args: &[&str], directory: &Path) -> Output {
    timeout(
        Duration::from_secs(20),
        tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"))
            .args(["--base-url", origin, "--org", ORG])
            .args(args)
            .env("PROOFLINE_TOKEN", TOKEN)
            .env("PROOFLINE_ORGANIZATION_ID", OTHER_ORG)
            .env("PROOFLINE_NO_UPDATE_CHECK", "1")
            .env(
                "DBUS_SESSION_BUS_ADDRESS",
                "unix:path=/proofline-compare-test-unavailable-bus",
            )
            .env("PATH", "")
            .current_dir(directory)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("compare process timed out")
    .expect("compare process could not start")
}

fn uuid(text: &str) -> Uuid {
    text.parse().unwrap()
}

fn review_finding(
    id: &str,
    fingerprint: Option<&str>,
    claim: &str,
    lifecycle: &str,
    evidence_refs: Vec<Value>,
) -> Value {
    json!({
        "id": id,
        "finding_fingerprint": fingerprint,
        "severity": "WARNING",
        "risk_domain": "logic",
        "claim": claim,
        "impact": "The operation can produce an invalid result.",
        "symbols": ["process_order"],
        "lifecycle_state": lifecycle,
        "remediation": "Validate the result before continuing.",
        "evidence_refs": evidence_refs,
        "comment_reactions": [],
        "rule_refs": [],
    })
}

fn evidence(path: &str, commit: &str) -> Value {
    json!({
        "kind": "repository_file",
        "label": "verified source citation",
        "provenance_status": "VERIFIED_REPOSITORY_READ",
        "repository_path": path,
        "start_line": 10,
        "end_line": 14,
        "file_sha256": "AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899",
        "commit_sha": commit,
        "companion_repository": null,
        "url": "https://github.example/acme/web/blob/retained/src/lib.rs#L10-L14",
        "workflow_run_id": null,
        "workflow_attempt": null,
        "legacy_text": null,
        "future_evidence_extension": {"kept": true},
    })
}

fn code_review(id: &str, findings: Vec<Value>) -> Value {
    let code_id = if id == BASE_REVIEW {
        BASE_CODE
    } else {
        TARGET_CODE
    };
    json!({
        "id": id,
        "public_key": format!("rev_{}", id.replace('-', "")),
        "kind": "PULL_REQUEST",
        "status": "COMPLETED",
        "assessment_count": 0,
        "environment_display_names": [],
        "finding_count": findings.len(),
        "trigger_origin": "MANUAL",
        "publication": "WITHHELD",
        "created_at": "2026-01-01T00:00:00Z",
        "stoppable": false,
        "related_reviews": [],
        "subjects": [{
            "id": code_id,
            "kind": "GIT_REVISION",
            "role": "PRIMARY",
            "release_authorizations": [],
        }],
        "actions": {
            "rerun": false,
            "publish": false,
            "promote_findings": false,
            "stop": false,
            "validate_findings": false,
        },
        "base_commit_sha": BASE,
        "head_commit_sha": HEAD,
        "repository_id": REPOSITORY,
        "repository_full_name": "acme/web",
        "pull_request_number": 42,
        "run_number": 2,
        "assessments": [],
        "base_branch_commit_sha": BASE,
        "code_assessment": {
            "id": code_id,
            "status": "COMPLETED",
            "base_commit_sha": BASE,
            "head_commit_sha": HEAD,
            "findings": findings,
            "reason_codes": null,
            "incompleteness_kind": null,
            "compatible_code_extension": {"retained": true},
        },
        "raw_review_extension": {"source": "compare-fixture"},
    })
}

fn environment_review(id: &str, findings: Vec<Value>, status: &str) -> Value {
    let assessment_id = if id == BASE_REVIEW {
        BASE_ASSESSMENT
    } else {
        TARGET_ASSESSMENT
    };
    json!({
        "id": id,
        "public_key": format!("rev_{}", id.replace('-', "")),
        "kind": "PULL_REQUEST",
        "status": status,
        "assessment_count": 1,
        "environment_display_names": ["production"],
        "finding_count": findings.len(),
        "trigger_origin": "MANUAL",
        "publication": "WITHHELD",
        "created_at": "2026-01-01T00:00:00Z",
        "stoppable": false,
        "related_reviews": [],
        "subjects": [{
            "id": assessment_id,
            "kind": "GIT_REVISION",
            "role": "PRIMARY",
            "release_authorizations": [],
        }],
        "actions": {
            "rerun": false,
            "publish": false,
            "promote_findings": false,
            "stop": false,
            "validate_findings": false,
        },
        "base_commit_sha": BASE,
        "head_commit_sha": HEAD,
        "repository_id": REPOSITORY,
        "repository_full_name": "acme/web",
        "pull_request_number": 42,
        "assessments": [{
            "id": assessment_id,
            "environment_display_name": "production",
            "status": status,
            "domains": [],
            "findings": findings,
            "checks": {
                "receipt_recorded": true,
                "status": "READY",
                "families": [],
            },
            "reason_codes": null,
            "incompleteness_kind": null,
            "release_evidence_gap": null,
        }],
        "raw_environment_extension": {"retained": true},
    })
}

fn comparable_code_pair() -> (Value, Value) {
    let baseline = code_review(
        BASE_REVIEW,
        vec![
            review_finding(
                BASE_FINDING,
                Some("fp-persist"),
                "Baseline wording",
                "UNCHANGED",
                vec![evidence("src/orders.rs", BASE)],
            ),
            review_finding(
                "0190f3a0-0000-7000-8000-000000000065",
                Some("fp-not-reobserved"),
                "Not re-observed in target",
                "RESOLVED",
                vec![evidence("src/old.rs", BASE)],
            ),
            review_finding(
                "0190f3a0-0000-7000-8000-000000000066",
                Some("fp-resolution"),
                "Recorded resolution",
                "UNCHANGED",
                vec![evidence("src/resolution.rs", BASE)],
            ),
        ],
    );
    let target = code_review(
        TARGET_REVIEW,
        vec![
            review_finding(
                TARGET_FINDING,
                Some("fp-persist"),
                "Target wording changed",
                "REINTRODUCED",
                vec![evidence("src/orders.rs", HEAD)],
            ),
            review_finding(
                "0190f3a0-0000-7000-8000-000000000067",
                Some("fp-resolution"),
                "Recorded resolution",
                "RESOLVED",
                vec![evidence("src/resolution.rs", HEAD)],
            ),
            review_finding(
                "0190f3a0-0000-7000-8000-000000000068",
                Some("fp-new"),
                "Newly reported relative to baseline",
                "NEW",
                vec![evidence("src/new.rs", HEAD)],
            ),
        ],
    );
    (baseline, target)
}

fn comparison_schema() -> Value {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_proofline"))
        .args(["--base-url", "not-a-console", "compare", "--schema"])
        .env_remove("PROOFLINE_TOKEN")
        .env_remove("PROOFLINE_ORGANIZATION_ID")
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .env("PATH", "")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "schema stderr: {:?}",
        output.stderr
    );
    assert!(
        output.stderr.is_empty(),
        "schema stderr: {:?}",
        output.stderr
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn validate_public_review(review: &Value) {
    let public: Value = serde_json::from_str(include_str!(concat!(
        env!("OUT_DIR"),
        "/openapi.public.json"
    )))
    .unwrap();
    let schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$ref": "#/components/schemas/CustomerReviewDetail",
        "components": public["components"].clone(),
    });
    let validator = jsonschema::validator_for(&schema).unwrap();
    let errors: Vec<String> = validator
        .iter_errors(review)
        .map(|error| error.to_string())
        .collect();
    assert!(
        errors.is_empty(),
        "fixture is not CustomerReviewDetail: {errors:#?}"
    );
}

fn report_entry<'a>(report: &'a Value, fingerprint: &str) -> &'a Value {
    report["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["fingerprint"] == fingerprint)
        .unwrap_or_else(|| panic!("missing comparison entry for {fingerprint}: {report:#}"))
}

#[test]
fn synthetic_reviews_are_valid_pinned_public_documents() {
    let (baseline, target) = comparable_code_pair();
    validate_public_review(&baseline);
    validate_public_review(&target);
    assert_eq!(
        baseline["code_assessment"]["findings"][0]["symbols"],
        json!(["process_order"])
    );
    assert_eq!(
        baseline["code_assessment"]["findings"][0]["comment_reactions"],
        json!([])
    );
    assert_eq!(
        baseline["code_assessment"]["findings"][0]["rule_refs"],
        json!([])
    );
}

#[tokio::test]
async fn happy_path_compares_exact_reviews_and_preserves_raw_documents() {
    let (baseline, target) = comparable_code_pair();
    let console = Console::new([
        (uuid(BASE_REVIEW), baseline.clone()),
        (uuid(TARGET_REVIEW), target.clone()),
    ]);
    let server = TestServer::start(console).await;
    let output = cli(
        &server.origin,
        &[
            "compare",
            "--json",
            "--review",
            TARGET_REVIEW,
            "--base-review",
            BASE_REVIEW,
        ],
    )
    .await;
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["schema"], "proofline.review-comparison.v1");
    assert_eq!(report["outcome"], "COMPLETE");
    assert_eq!(report["baseline"]["review"], baseline);
    assert_eq!(report["target"]["review"], target);
    assert_eq!(report["summary"]["matched"], 2);
    assert_eq!(report["summary"]["only_in_baseline"], 1);
    assert_eq!(report["summary"]["only_in_target"], 1);
    assert_eq!(report["summary"]["resolution_recorded"], 1);
    assert_eq!(report["summary"]["baseline_occurrences_represented"], 3);
    assert_eq!(report["summary"]["target_occurrences_represented"], 3);
    assert_eq!(
        report_entry(&report, "fp-not-reobserved")["comparison_kind"],
        "ONLY_IN_BASELINE"
    );
    assert_eq!(
        report_entry(&report, "fp-not-reobserved")["lifecycle_delta"],
        "NOT_APPLICABLE"
    );
    assert_eq!(
        report_entry(&report, "fp-resolution")["lifecycle_delta"],
        "RESOLUTION_RECORDED"
    );
    assert_eq!(
        report_entry(&report, "fp-new")["comparison_kind"],
        "ONLY_IN_TARGET"
    );
    assert!(report["warnings"].as_array().is_some());

    let schema = comparison_schema();
    let validator = jsonschema::validator_for(&schema).unwrap();
    validator.validate(&report).unwrap();
    let requests = server.console.requests();
    assert_eq!(requests.len(), 2, "unexpected requests: {requests:?}");
    assert_eq!(requests[0].method, Method::GET);
    assert_eq!(requests[1].method, Method::GET);
    assert!(
        requests[0]
            .path
            .ends_with(&format!("/reviews/{BASE_REVIEW}"))
    );
    assert!(
        requests[1]
            .path
            .ends_with(&format!("/reviews/{TARGET_REVIEW}"))
    );
    assert!(
        requests.iter().all(|request| {
            request.authorization.as_deref() == Some(&format!("Bearer {TOKEN}"))
        })
    );
}

#[tokio::test]
async fn text_mode_is_safe_and_does_not_call_baseline_only_resolved() {
    let claim = "unsafe\u{1b}]8;;https://evil.example\u{7}\u{0085}\u{202e}line\nnext\tlabel";
    let baseline = code_review(
        BASE_REVIEW,
        vec![review_finding(
            BASE_FINDING,
            Some("fp-safe"),
            claim,
            "RESOLVED",
            vec![evidence("src/old.rs", BASE)],
        )],
    );
    let target = code_review(TARGET_REVIEW, Vec::new());
    let server = TestServer::start(Console::new([
        (uuid(BASE_REVIEW), baseline),
        (uuid(TARGET_REVIEW), target),
    ]))
    .await;
    let output = cli(
        &server.origin,
        &[
            "compare",
            "--base-review",
            BASE_REVIEW,
            "--review",
            TARGET_REVIEW,
        ],
    )
    .await;
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(
        text.contains("Not re-observed in target (not proof of resolution)")
            || text.contains("ONLY_IN_BASELINE"),
        "{text}"
    );
    assert!(text.contains("not proof of resolution") || text.contains("not verified"));
    assert!(!text.contains('\u{1b}'));
    assert!(!text.contains('\u{7f}'));
    assert!(!text.contains('\u{0085}'));
    assert!(!text.contains('\u{202e}'));
}

#[tokio::test]
async fn json_round_trip_preserves_untrusted_values_and_extensions() {
    let claim = "C0\u{0001}\u{007f}\u{0085}\u{202e}\u{2066} text";
    let (mut baseline, target) = comparable_code_pair();
    baseline["code_assessment"]["findings"][0]["claim"] = claim.into();
    let server = TestServer::start(Console::new([
        (uuid(BASE_REVIEW), baseline),
        (uuid(TARGET_REVIEW), target),
    ]))
    .await;
    let output = cli(
        &server.origin,
        &[
            "compare",
            "--base-review",
            BASE_REVIEW,
            "--review",
            TARGET_REVIEW,
            "--json",
        ],
    )
    .await;
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let raw = String::from_utf8(output.stdout).unwrap();
    assert!(raw.contains("\\u0001") || raw.contains("\\u001"));
    assert!(raw.contains("\\u007f"));
    assert!(raw.contains("\\u0085"));
    assert!(raw.contains("\\u202e"));
    let report: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(
        report["baseline"]["review"]["raw_review_extension"]["source"],
        "compare-fixture"
    );
    assert_eq!(
        report["baseline"]["review"]["code_assessment"]["findings"][0]["claim"],
        claim
    );
    assert_eq!(
        report["baseline"]["review"]["code_assessment"]["findings"][0]["evidence_refs"][0]["future_evidence_extension"]
            ["kept"],
        true
    );
}

#[tokio::test]
async fn wrong_response_id_aborts_in_order_without_partial_stdout() {
    let (baseline, target) = comparable_code_pair();
    let mut wrong_baseline = baseline.clone();
    wrong_baseline["id"] = json!(TARGET_REVIEW);
    let console = Console::new([
        (uuid(BASE_REVIEW), wrong_baseline),
        (uuid(TARGET_REVIEW), target.clone()),
    ]);
    let server = TestServer::start(console).await;
    let output = cli(
        &server.origin,
        &[
            "compare",
            "--base-review",
            BASE_REVIEW,
            "--review",
            TARGET_REVIEW,
            "--json",
        ],
    )
    .await;
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains(BASE_REVIEW));
    assert!(String::from_utf8_lossy(&output.stderr).contains(TARGET_REVIEW));
    let requests = server.console.requests();
    assert_eq!(
        requests.len(),
        1,
        "target must not be fetched: {requests:?}"
    );

    let mut wrong_target = target;
    wrong_target["id"] = json!(BASE_REVIEW);
    let console = Console::new([
        (uuid(BASE_REVIEW), baseline),
        (uuid(TARGET_REVIEW), wrong_target),
    ]);
    let server = TestServer::start(console).await;
    let output = cli(
        &server.origin,
        &[
            "compare",
            "--base-review",
            BASE_REVIEW,
            "--review",
            TARGET_REVIEW,
            "--json",
        ],
    )
    .await;
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains(TARGET_REVIEW));
    assert_eq!(server.console.requests().len(), 2);
}

#[tokio::test]
async fn retry_after_zero_is_bounded_to_four_attempts_per_detail_read() {
    let (baseline, target) = comparable_code_pair();
    let console = Console::new([(uuid(BASE_REVIEW), baseline), (uuid(TARGET_REVIEW), target)]);
    console.plan(
        uuid(BASE_REVIEW),
        vec![
            PlannedReply::retry(StatusCode::SERVICE_UNAVAILABLE),
            PlannedReply::retry(StatusCode::TOO_MANY_REQUESTS),
            PlannedReply::retry(StatusCode::SERVICE_UNAVAILABLE),
            PlannedReply::json(code_review(BASE_REVIEW, Vec::new())),
        ],
    );
    console.plan(
        uuid(TARGET_REVIEW),
        vec![PlannedReply::retry(StatusCode::SERVICE_UNAVAILABLE); 4],
    );
    let server = TestServer::start(console).await;
    let output = cli(
        &server.origin,
        &[
            "compare",
            "--base-review",
            BASE_REVIEW,
            "--review",
            TARGET_REVIEW,
            "--json",
        ],
    )
    .await;
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty());
    let requests = server.console.requests();
    assert_eq!(
        requests.len(),
        8,
        "retry budget or target ordering changed: {requests:?}"
    );
    assert!(
        requests[..4]
            .iter()
            .all(|request| request.path.ends_with(BASE_REVIEW))
    );
    assert!(
        requests[4..]
            .iter()
            .all(|request| request.path.ends_with(TARGET_REVIEW))
    );
}

#[tokio::test]
async fn incompatible_subjects_are_hard_errors_without_a_report() {
    let cases: [(&str, ReviewMutation); 5] = [
        ("kind", |review: &mut Value| review["kind"] = json!("PATCH")),
        ("repository", |review: &mut Value| {
            review["repository_id"] = json!("0190f3a0-0000-7000-8000-000000000099");
        }),
        ("pull request", |review: &mut Value| {
            review["pull_request_number"] = json!(43);
        }),
        ("missing repository", |review: &mut Value| {
            review["repository_id"] = Value::Null;
        }),
        ("missing pull request", |review: &mut Value| {
            review["pull_request_number"] = Value::Null;
        }),
    ];
    for (label, mutate) in cases {
        let (baseline, mut target) = comparable_code_pair();
        mutate(&mut target);
        let server = TestServer::start(Console::new([
            (uuid(BASE_REVIEW), baseline),
            (uuid(TARGET_REVIEW), target),
        ]))
        .await;
        let output = cli(
            &server.origin,
            &[
                "compare",
                "--base-review",
                BASE_REVIEW,
                "--review",
                TARGET_REVIEW,
                "--json",
            ],
        )
        .await;
        assert_eq!(output.status.code(), Some(1), "{label}: {output:?}");
        assert!(output.stdout.is_empty(), "{label}: {output:?}");
        assert!(server.console.requests().len() >= 2, "{label}: {output:?}");
    }
}

#[tokio::test]
async fn partial_code_and_unknown_statuses_exit_two_with_a_report() {
    for status in [
        "PENDING",
        "RUNNING",
        "FAILED",
        "STOPPED",
        "SUPERSEDED",
        "FUTURE_STATUS",
    ] {
        let (baseline, mut target) = comparable_code_pair();
        target["status"] = status.into();
        let server = TestServer::start(Console::new([
            (uuid(BASE_REVIEW), baseline),
            (uuid(TARGET_REVIEW), target),
        ]))
        .await;
        let output = cli(
            &server.origin,
            &[
                "compare",
                "--base-review",
                BASE_REVIEW,
                "--review",
                TARGET_REVIEW,
                "--json",
            ],
        )
        .await;
        assert_eq!(output.status.code(), Some(2), "{status}: {output:?}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["outcome"], "PARTIAL");
    }
}

#[tokio::test]
async fn fingerprint_matching_is_opaque_lane_scoped_and_conservative() {
    let base_code = code_review(
        BASE_REVIEW,
        vec![
            review_finding(
                "0190f3a0-0000-7000-8000-000000000071",
                Some("same"),
                "same",
                "NEW",
                vec![],
            ),
            review_finding(
                "0190f3a0-0000-7000-8000-000000000072",
                Some("duplicate"),
                "one",
                "NEW",
                vec![],
            ),
            review_finding(
                "0190f3a0-0000-7000-8000-000000000073",
                Some("duplicate"),
                "two",
                "NEW",
                vec![],
            ),
            review_finding(
                "0190f3a0-0000-7000-8000-000000000074",
                Some("Case"),
                "case",
                "NEW",
                vec![],
            ),
            review_finding(
                "0190f3a0-0000-7000-8000-000000000075",
                None,
                "same claim",
                "NEW",
                vec![],
            ),
        ],
    );
    let target_code = code_review(
        TARGET_REVIEW,
        vec![
            review_finding(
                "0190f3a0-0000-7000-8000-000000000076",
                Some("same"),
                "changed",
                "UNCHANGED",
                vec![],
            ),
            review_finding(
                "0190f3a0-0000-7000-8000-000000000077",
                Some("duplicate"),
                "three",
                "NEW",
                vec![],
            ),
            review_finding(
                "0190f3a0-0000-7000-8000-000000000078",
                Some("case"),
                "case",
                "NEW",
                vec![],
            ),
            review_finding(
                "0190f3a0-0000-7000-8000-000000000079",
                None,
                "same claim",
                "NEW",
                vec![],
            ),
        ],
    );
    let mut base_env = environment_review(
        BASE_REVIEW,
        vec![review_finding(
            "0190f3a0-0000-7000-8000-000000000080",
            Some("same"),
            "environment",
            "NEW",
            vec![],
        )],
        "COMPLETED",
    );
    let mut target_env = environment_review(
        TARGET_REVIEW,
        vec![review_finding(
            "0190f3a0-0000-7000-8000-000000000081",
            Some("same"),
            "environment",
            "NEW",
            vec![],
        )],
        "COMPLETED",
    );
    // Keep the code lane and environment lane in one pair, with an equal
    // fingerprint that must not cross-match. The display name is metadata.
    base_env["assessments"][0]["environment_display_name"] = "staging\nrenamed".into();
    target_env["assessments"][0]["environment_display_name"] = "production".into();
    let mut base = base_code;
    base["assessments"] = base_env["assessments"].clone();
    base["assessment_count"] = 1.into();
    base["environment_display_names"] = json!(["staging\nrenamed"]);
    base["finding_count"] = 6.into();
    let mut target = target_code;
    target["assessments"] = target_env["assessments"].clone();
    target["assessment_count"] = 1.into();
    target["environment_display_names"] = json!(["production"]);
    target["finding_count"] = 5.into();
    let server = TestServer::start(Console::new([
        (uuid(BASE_REVIEW), base),
        (uuid(TARGET_REVIEW), target),
    ]))
    .await;
    let output = cli(
        &server.origin,
        &[
            "compare",
            "--base-review",
            BASE_REVIEW,
            "--review",
            TARGET_REVIEW,
            "--json",
        ],
    )
    .await;
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["outcome"], "PARTIAL");
    let entries = report["entries"].as_array().unwrap();
    assert!(entries.iter().any(|entry| {
        entry["fingerprint"] == "same"
            && entry["lane"] == "CODE"
            && entry["comparison_kind"] == "MATCHED"
    }));
    assert!(
        entries
            .iter()
            .any(|entry| entry["comparison_kind"] == "AMBIGUOUS")
    );
    assert!(entries.iter().any(|entry| {
        entry["fingerprint"] == "Case" && entry["comparison_kind"] == "UNMATCHABLE"
    }));
    assert!(entries.iter().any(|entry| {
        entry["fingerprint"] == "case" && entry["comparison_kind"] == "UNMATCHABLE"
    }));
    assert!(entries.iter().any(|entry| {
        entry["fingerprint"] == Value::Null && entry["comparison_kind"] == "UNMATCHABLE"
    }));
    assert!(
        report["lane_reports"]
            .as_array()
            .unwrap()
            .iter()
            .any(|lane| lane["lane"] == "ENVIRONMENT" && lane["comparison_scope"] == "REVIEW_WIDE")
    );
}

#[tokio::test]
async fn lifecycle_transitions_and_evidence_deltas_keep_recorded_states() {
    let transitions = [
        ("fp-active", "NEW", "UNCHANGED", "PERSISTING"),
        ("fp-resolve", "UNCHANGED", "RESOLVED", "RESOLUTION_RECORDED"),
        ("fp-reopen", "RESOLVED", "UNCHANGED", "REOPENED"),
        ("fp-closed", "RESOLVED", "RESOLVED", "UNCHANGED_RESOLVED"),
        ("fp-unknown", "MYSTERY", "NEW", "UNKNOWN"),
    ];
    let base_findings: Vec<Value> = transitions
        .iter()
        .enumerate()
        .map(|(index, (fingerprint, lifecycle, _, _))| {
            review_finding(
                &format!("0190f3a0-0000-7000-8000-0000000001{index:02x}"),
                Some(fingerprint),
                fingerprint,
                lifecycle,
                vec![evidence("src/before.rs", BASE)],
            )
        })
        .collect();
    let target_findings: Vec<Value> = transitions
        .iter()
        .enumerate()
        .map(|(index, (fingerprint, _, lifecycle, _))| {
            review_finding(
                &format!("0190f3a0-0000-7000-8000-0000000002{index:02x}"),
                Some(fingerprint),
                fingerprint,
                lifecycle,
                vec![evidence("src/after.rs", HEAD)],
            )
        })
        .collect();
    let server = TestServer::start(Console::new([
        (uuid(BASE_REVIEW), code_review(BASE_REVIEW, base_findings)),
        (
            uuid(TARGET_REVIEW),
            code_review(TARGET_REVIEW, target_findings),
        ),
    ]))
    .await;
    let output = cli(
        &server.origin,
        &[
            "compare",
            "--base-review",
            BASE_REVIEW,
            "--review",
            TARGET_REVIEW,
            "--json",
        ],
    )
    .await;
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    for (fingerprint, _, _, delta) in transitions {
        assert_eq!(
            report_entry(&report, fingerprint)["lifecycle_delta"],
            delta,
            "{fingerprint}"
        );
        assert!(report_entry(&report, fingerprint)["baseline"][0]["finding_id"].is_string());
        assert!(report_entry(&report, fingerprint)["target"][0]["finding_id"].is_string());
        assert_eq!(
            report_entry(&report, fingerprint)["evidence_delta"]["status"],
            "CHANGED"
        );
        assert_eq!(
            report_entry(&report, fingerprint)["evidence_delta"]["added"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            report_entry(&report, fingerprint)["evidence_delta"]["removed"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }
    assert_eq!(report["summary"]["persisting"], 1);
    assert_eq!(report["summary"]["resolution_recorded"], 1);
    assert_eq!(report["summary"]["reopened"], 1);
    assert_eq!(report["summary"]["unchanged_resolved"], 1);
}

#[tokio::test]
async fn argument_errors_are_local_and_schema_is_credential_free() {
    let invalid = [
        vec!["compare"],
        vec![
            "compare",
            "--base-review",
            "not-a-uuid",
            "--review",
            TARGET_REVIEW,
        ],
        vec!["compare", "--base-review", BASE_REVIEW],
        vec![
            "compare",
            "--base-review",
            BASE_REVIEW,
            "--review",
            BASE_REVIEW,
        ],
        vec![
            "compare",
            "--base-review",
            BASE_REVIEW,
            "--review",
            TARGET_REVIEW,
            "extra",
        ],
        vec![
            "compare",
            "--base-review",
            BASE_REVIEW,
            "--review",
            TARGET_REVIEW,
            "--wait",
        ],
        vec![
            "compare",
            "--base-review",
            BASE_REVIEW,
            "--review",
            TARGET_REVIEW,
            "--timeout",
            "1",
        ],
        vec![
            "compare",
            "--base-review",
            BASE_REVIEW,
            "--review",
            TARGET_REVIEW,
            "--fail-on",
            "warning",
        ],
        vec![
            "compare",
            "--base-review",
            BASE_REVIEW,
            "--review",
            TARGET_REVIEW,
            "--sarif",
            "out.sarif",
        ],
        vec!["compare", "--schema", "--json"],
        vec!["compare", "--schema", "--review", TARGET_REVIEW],
    ];
    for args in invalid {
        let output = cli("http://127.0.0.1:1", &args).await;
        assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{args:?}: {output:?}");
    }

    let schema = comparison_schema();
    assert_eq!(
        schema["$schema"],
        "https://json-schema.org/draft/2020-12/schema"
    );
    assert_eq!(schema["title"], "proofline.review-comparison.v1");
    assert!(schema["$defs"]["CustomerReviewDetail"].is_object());
}

#[tokio::test]
async fn global_options_and_explicit_org_isolation_use_only_selected_org() {
    let (baseline, target) = comparable_code_pair();
    let console = Console::new([(uuid(BASE_REVIEW), baseline), (uuid(TARGET_REVIEW), target)]);
    let server = TestServer::start(console).await;
    let output = cli(
        &server.origin,
        &[
            "compare",
            "--base-review",
            BASE_REVIEW,
            "--review",
            TARGET_REVIEW,
            "--json",
        ],
    )
    .await;
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let requests = server.console.requests();
    assert_eq!(requests.len(), 2);
    assert!(requests.iter().all(|request| {
        request
            .path
            .starts_with(&format!("/api/v1/organizations/{ORG}/"))
    }));
    assert!(
        !requests
            .iter()
            .any(|request| request.path.contains(OTHER_ORG))
    );
}

#[tokio::test]
async fn changed_repository_display_name_is_allowed_when_uuid_matches() {
    let (baseline, mut target) = comparable_code_pair();
    target["repository_full_name"] = "renamed/new-web".into();
    let server = TestServer::start(Console::new([
        (uuid(BASE_REVIEW), baseline),
        (uuid(TARGET_REVIEW), target),
    ]))
    .await;
    let output = cli(
        &server.origin,
        &[
            "compare",
            "--base-review",
            BASE_REVIEW,
            "--review",
            TARGET_REVIEW,
            "--json",
        ],
    )
    .await;
    assert_eq!(output.status.code(), Some(0), "{output:?}");
}

#[tokio::test]
async fn malformed_json_or_transport_error_never_emits_a_partial_report() {
    let (baseline, target) = comparable_code_pair();
    let console = Console::new([(uuid(BASE_REVIEW), baseline), (uuid(TARGET_REVIEW), target)]);
    console.plan(
        uuid(TARGET_REVIEW),
        vec![PlannedReply {
            status: StatusCode::OK,
            body: WireBody::Raw(b"{ definitely not json".to_vec()),
            retry_after: None,
        }],
    );
    let server = TestServer::start(console).await;
    let output = cli(
        &server.origin,
        &[
            "compare",
            "--base-review",
            BASE_REVIEW,
            "--review",
            TARGET_REVIEW,
            "--json",
        ],
    )
    .await;
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert_eq!(server.console.requests().len(), 2);
}

fn post_retirement_environment_review(id: &str, findings: Vec<Value>) -> Value {
    let mut review = environment_review(id, findings, "COMPLETED");
    review["assessments"][0]["checks"] = json!({
        "receipt_recorded": false,
        "status": "UNAVAILABLE",
        "families": [],
    });
    review
}

fn missing_environment_review(id: &str) -> Value {
    let mut review = environment_review(id, Vec::new(), "COMPLETED");
    review["assessment_count"] = 0.into();
    review["assessments"] = json!([]);
    review["environment_display_names"] = json!([]);
    review["subjects"] = json!([]);
    review
}

fn comparison_lane<'a>(report: &'a Value, lane: &str) -> &'a Value {
    report["lane_reports"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["lane"] == lane)
        .unwrap_or_else(|| panic!("missing {lane} lane report: {report:#}"))
}

fn assert_comparison_schema(report: &Value) {
    let schema = comparison_schema();
    let validator = jsonschema::validator_for(&schema).unwrap();
    validator
        .validate(report)
        .unwrap_or_else(|error| panic!("comparison report is not schema-valid: {error}"));
}

async fn assert_partial_environment_case(
    label: &str,
    mutate: ReviewMutation,
    expected_reason: &str,
) {
    let baseline = post_retirement_environment_review(
        BASE_REVIEW,
        vec![review_finding(
            BASE_FINDING,
            Some("fp-env-gap"),
            "Baseline environment finding",
            "NEW",
            vec![evidence("src/env.rs", BASE)],
        )],
    );
    let mut target = post_retirement_environment_review(
        TARGET_REVIEW,
        vec![review_finding(
            TARGET_FINDING,
            Some("fp-env-gap"),
            "Target environment finding",
            "UNCHANGED",
            vec![evidence("src/env.rs", HEAD)],
        )],
    );
    mutate(&mut target);
    validate_public_review(&baseline);
    validate_public_review(&target);
    let server = TestServer::start(Console::new([
        (uuid(BASE_REVIEW), baseline),
        (uuid(TARGET_REVIEW), target),
    ]))
    .await;
    let output = cli(
        &server.origin,
        &[
            "compare",
            "--base-review",
            BASE_REVIEW,
            "--review",
            TARGET_REVIEW,
            "--json",
        ],
    )
    .await;
    assert_eq!(output.status.code(), Some(2), "{label}: {output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["outcome"], "PARTIAL", "{label}: {report:#}");
    assert_eq!(
        comparison_lane(&report, "ENVIRONMENT")["target"]["completeness"],
        "GAPPED",
        "{label}: {report:#}"
    );
    assert!(
        comparison_lane(&report, "ENVIRONMENT")["target"]["reason_codes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|reason| reason == expected_reason),
        "{label}: expected {expected_reason}, report {report:#}"
    );
    assert_comparison_schema(&report);
}

#[tokio::test]
async fn completed_post_retirement_environment_records_compare_without_legacy_receipts() {
    let baseline = post_retirement_environment_review(
        BASE_REVIEW,
        vec![review_finding(
            BASE_FINDING,
            Some("fp-post-retirement"),
            "Baseline environment finding",
            "NEW",
            vec![evidence("src/env.rs", BASE)],
        )],
    );
    let target = post_retirement_environment_review(
        TARGET_REVIEW,
        vec![review_finding(
            TARGET_FINDING,
            Some("fp-post-retirement"),
            "Target environment finding",
            "RESOLVED",
            vec![evidence("src/env.rs", HEAD)],
        )],
    );
    validate_public_review(&baseline);
    validate_public_review(&target);
    let server = TestServer::start(Console::new([
        (uuid(BASE_REVIEW), baseline),
        (uuid(TARGET_REVIEW), target),
    ]))
    .await;
    let output = cli(
        &server.origin,
        &[
            "compare",
            "--base-review",
            BASE_REVIEW,
            "--review",
            TARGET_REVIEW,
            "--json",
        ],
    )
    .await;
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["outcome"], "COMPLETE");
    let environment = comparison_lane(&report, "ENVIRONMENT");
    assert_eq!(environment["baseline"]["completeness"], "COMPLETE");
    assert_eq!(environment["target"]["completeness"], "COMPLETE");
    assert!(
        environment["baseline"]["reason_codes"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let entry = report_entry(&report, "fp-post-retirement");
    assert_eq!(entry["comparison_kind"], "MATCHED");
    assert_eq!(entry["lifecycle_delta"], "RESOLUTION_RECORDED");
    assert_eq!(entry["evidence_delta"]["status"], "CHANGED");
    assert!(
        !entry["reason_codes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|reason| reason == "CHECK_RECEIPT_ABSENT")
    );
    assert_comparison_schema(&report);

    for status in [
        "PENDING",
        "SUPERSEDED",
        "STOPPED",
        "NOT_ATTEMPTED",
        "UNAVAILABLE",
    ] {
        let mut empty_baseline = post_retirement_environment_review(BASE_REVIEW, Vec::new());
        let mut empty_target = post_retirement_environment_review(TARGET_REVIEW, Vec::new());
        empty_baseline["assessments"][0]["checks"]["status"] = status.into();
        empty_target["assessments"][0]["checks"]["status"] = status.into();
        validate_public_review(&empty_baseline);
        validate_public_review(&empty_target);
        let server = TestServer::start(Console::new([
            (uuid(BASE_REVIEW), empty_baseline),
            (uuid(TARGET_REVIEW), empty_target),
        ]))
        .await;
        let output = cli(
            &server.origin,
            &[
                "compare",
                "--base-review",
                BASE_REVIEW,
                "--review",
                TARGET_REVIEW,
                "--json",
            ],
        )
        .await;
        assert_eq!(output.status.code(), Some(0), "{status}: {output:?}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["outcome"], "COMPLETE");
        assert_eq!(report["entries"].as_array().unwrap().len(), 0);
        let environment = comparison_lane(&report, "ENVIRONMENT");
        assert_eq!(environment["baseline"]["completeness"], "COMPLETE");
        assert_eq!(environment["target"]["completeness"], "COMPLETE");
        assert_eq!(environment["baseline"]["visible_occurrences"], 0);
        assert_eq!(environment["target"]["visible_occurrences"], 0);
        assert_comparison_schema(&report);
    }
}

#[tokio::test]
async fn incomplete_or_contradictory_environment_records_remain_partial() {
    let cases: [(&str, ReviewMutation, &str); 10] = [
        (
            "pending assessment",
            |review: &mut Value| {
                review["assessments"][0]["status"] = "PENDING".into();
            },
            "CHECK_RECEIPT_ABSENT",
        ),
        (
            "failed assessment",
            |review: &mut Value| {
                review["assessments"][0]["status"] = "FAILED".into();
            },
            "CHECK_RECEIPT_ABSENT",
        ),
        (
            "incomplete assessment",
            |review: &mut Value| {
                review["assessments"][0]["status"] = "INCOMPLETE".into();
            },
            "CHECK_RECEIPT_ABSENT",
        ),
        (
            "assessment reason code",
            |review: &mut Value| {
                review["assessments"][0]["reason_codes"] = json!(["EVIDENCE_UNAVAILABLE"]);
            },
            "EVIDENCE_UNAVAILABLE",
        ),
        (
            "assessment incompleteness kind",
            |review: &mut Value| {
                review["assessments"][0]["incompleteness_kind"] = "POLICY_EXCLUDED".into();
            },
            "POLICY_EXCLUDED",
        ),
        (
            "release evidence gap",
            |review: &mut Value| {
                review["assessments"][0]["release_evidence_gap"] = "RELEASE_SET_UNAVAILABLE".into();
            },
            "RELEASE_SET_UNAVAILABLE",
        ),
        (
            "contradictory legacy receipt status",
            |review: &mut Value| {
                review["assessments"][0]["checks"]["status"] = "READY".into();
            },
            "CHECK_RECEIPT_ABSENT",
        ),
        (
            "unknown no-receipt status",
            |review: &mut Value| {
                review["assessments"][0]["checks"]["status"] = "FUTURE_STATUS".into();
            },
            "CHECK_RECEIPT_ABSENT",
        ),
        (
            "legacy partial receipt",
            |review: &mut Value| {
                review["assessments"][0]["checks"] = json!({
                    "receipt_recorded": true,
                    "status": "READY",
                    "families": [{
                        "name": "legacy-check",
                        "outcome": "UNRESOLVED",
                        "lifecycle": "GATING",
                        "files": [],
                    }],
                });
            },
            "CHECKS_UNRESOLVED",
        ),
        (
            "families without a receipt",
            |review: &mut Value| {
                review["assessments"][0]["checks"]["families"] = json!([{
                    "name": "legacy-check",
                    "outcome": "READY",
                    "lifecycle": "GATING",
                    "files": [],
                }]);
            },
            "CHECK_RECEIPT_ABSENT",
        ),
    ];
    for (label, mutate, expected_reason) in cases {
        assert_partial_environment_case(label, mutate, expected_reason).await;
    }
}

#[tokio::test]
async fn missing_environment_assessments_are_unavailable_in_either_direction() {
    for missing_baseline in [true, false] {
        let (baseline, target) = if missing_baseline {
            (
                missing_environment_review(BASE_REVIEW),
                post_retirement_environment_review(TARGET_REVIEW, Vec::new()),
            )
        } else {
            (
                post_retirement_environment_review(BASE_REVIEW, Vec::new()),
                missing_environment_review(TARGET_REVIEW),
            )
        };
        validate_public_review(&baseline);
        validate_public_review(&target);
        let server = TestServer::start(Console::new([
            (uuid(BASE_REVIEW), baseline),
            (uuid(TARGET_REVIEW), target),
        ]))
        .await;
        let output = cli(
            &server.origin,
            &[
                "compare",
                "--base-review",
                BASE_REVIEW,
                "--review",
                TARGET_REVIEW,
                "--json",
            ],
        )
        .await;
        assert_eq!(
            output.status.code(),
            Some(2),
            "missing_baseline={missing_baseline}: {output:?}"
        );
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["outcome"], "PARTIAL");
        let environment = comparison_lane(&report, "ENVIRONMENT");
        let expected_baseline = if missing_baseline {
            "UNAVAILABLE"
        } else {
            "COMPLETE"
        };
        let expected_target = if missing_baseline {
            "COMPLETE"
        } else {
            "UNAVAILABLE"
        };
        assert_eq!(environment["baseline"]["completeness"], expected_baseline);
        assert_eq!(environment["target"]["completeness"], expected_target);
        assert_comparison_schema(&report);
    }
}

#[tokio::test]
async fn duplicate_fingerprint_groups_do_not_poison_unrelated_one_sided_findings() {
    let baseline = code_review(
        BASE_REVIEW,
        vec![
            review_finding(
                "0190f3a0-0000-7000-8000-000000000071",
                Some("duplicate"),
                "duplicate one",
                "NEW",
                vec![],
            ),
            review_finding(
                "0190f3a0-0000-7000-8000-000000000072",
                Some("duplicate"),
                "duplicate two",
                "NEW",
                vec![],
            ),
            review_finding(
                "0190f3a0-0000-7000-8000-000000000073",
                Some("only-baseline"),
                "baseline-only",
                "NEW",
                vec![],
            ),
        ],
    );
    let target = code_review(
        TARGET_REVIEW,
        vec![
            review_finding(
                "0190f3a0-0000-7000-8000-000000000074",
                Some("duplicate"),
                "duplicate three",
                "NEW",
                vec![],
            ),
            review_finding(
                "0190f3a0-0000-7000-8000-000000000075",
                Some("duplicate"),
                "duplicate four",
                "NEW",
                vec![],
            ),
            review_finding(
                "0190f3a0-0000-7000-8000-000000000076",
                Some("only-target"),
                "target-only",
                "NEW",
                vec![],
            ),
        ],
    );
    validate_public_review(&baseline);
    validate_public_review(&target);
    let server = TestServer::start(Console::new([
        (uuid(BASE_REVIEW), baseline),
        (uuid(TARGET_REVIEW), target),
    ]))
    .await;
    let output = cli(
        &server.origin,
        &[
            "compare",
            "--base-review",
            BASE_REVIEW,
            "--review",
            TARGET_REVIEW,
            "--json",
        ],
    )
    .await;
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["outcome"], "PARTIAL");
    assert_eq!(
        report_entry(&report, "duplicate")["comparison_kind"],
        "AMBIGUOUS"
    );
    assert_eq!(
        report_entry(&report, "only-baseline")["comparison_kind"],
        "ONLY_IN_BASELINE"
    );
    assert_eq!(
        report_entry(&report, "only-target")["comparison_kind"],
        "ONLY_IN_TARGET"
    );
    assert_comparison_schema(&report);
}
