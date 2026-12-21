//! Actual CLI processes grade a retained review against a local answer key.
//! The console records every request in full, so a test can show that the
//! key stayed on the machine.

use std::sync::{Arc, Mutex};

use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::IntoResponse;
use axum::{Json, Router};
use serde_json::{Value, json};
use tokio::process::Command;

const ORG: &str = "0190f3a0-0000-7000-8000-000000000001";
const REVIEW: &str = "0190f3a0-0000-7000-8000-000000000033";
const HEAD: &str = "0123456789abcdef0123456789abcdef01234567";
const BASE: &str = "89abcdef0123456789abcdef0123456789abcdef";
const OTHER_COMMIT: &str = "fedcba9876543210fedcba9876543210fedcba98";

struct Graded {
    exit: Option<i32>,
    stdout: String,
    stderr: String,
    requests: Vec<String>,
}

impl Graded {
    fn json(&self) -> Value {
        serde_json::from_str(&self.stdout)
            .unwrap_or_else(|error| panic!("{error}: {}", self.stdout))
    }
}

/// Grades `review` against `key`, the text of a key file, as a caller who
/// names the organization, so that the review is the only read.
async fn grade(review: &Value, key: &str, flags: &[&str]) -> Graded {
    proofline(review, key, &["--org", ORG], flags).await
}

/// Runs `GLOBAL findings --review REVIEW --answer-key FILE FLAGS` against a
/// console that serves `review`.
async fn proofline(review: &Value, key: &str, global: &[&str], flags: &[&str]) -> Graded {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let (seen, review) = (requests.clone(), review.clone());
    let app = Router::new().fallback(
        move |method: Method, uri: Uri, headers: HeaderMap, body: String| async move {
            let request = format!("{method} {uri} {headers:?} {body}");
            seen.lock().unwrap().push(request);
            if uri.path() == format!("/api/v1/organizations/{ORG}/reviews/{REVIEW}") {
                Json(review).into_response()
            } else {
                StatusCode::NOT_FOUND.into_response()
            }
        },
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("key.json");
    std::fs::write(&file, key).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_proofline"))
        .args(["--base-url", &origin])
        .args(global)
        .args(["findings", "--review", REVIEW, "--answer-key"])
        .arg(&file)
        .args(flags)
        .env("PROOFLINE_TOKEN", "pld_answerkeysynthetictoken")
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .current_dir(directory.path())
        .output()
        .await
        .unwrap();
    Graded {
        exit: output.status.code(),
        stdout: String::from_utf8(output.stdout).unwrap(),
        stderr: String::from_utf8(output.stderr).unwrap(),
        requests: requests.lock().unwrap().clone(),
    }
}

/// A verified read of `path` at the reviewed commit.
fn read(path: &str, start: u32, end: Option<u32>) -> Value {
    json!({
        "kind": "repository_file",
        "label": "verified file read",
        "provenance_status": "VERIFIED_REPOSITORY_READ",
        "commit_sha": HEAD,
        "repository_path": path,
        "start_line": start,
        "end_line": end,
    })
}

fn finding(claim: &str, impact: &str, evidence_refs: Value) -> Value {
    json!({
        "id": "0190f3a0-0000-7000-8000-000000000066",
        "severity": "SERIOUS",
        "risk_domain": "edge_case",
        "claim": claim,
        "impact": impact,
        "lifecycle_state": "ACTIVE",
        "evidence_refs": evidence_refs,
    })
}

/// A complete pull-request review of `HEAD` with these CODE and environment
/// findings.
fn review(code: Value, environment: Value) -> Value {
    json!({
        "id": REVIEW,
        "kind": "PULL_REQUEST",
        "status": "COMPLETED",
        "base_commit_sha": BASE,
        "head_commit_sha": HEAD,
        "assessment_count": 1,
        "assessments": [{
            "id": "0190f3a0-0000-7000-8000-000000000044",
            "environment_display_name": "production",
            "status": "COMPLETED",
            "findings": environment,
            "checks": {"receipt_recorded": true, "status": "READY", "families": []},
        }],
        "code_assessment": {
            "id": "0190f3a0-0000-7000-8000-000000000055",
            "status": "COMPLETED",
            "base_commit_sha": BASE,
            "head_commit_sha": HEAD,
            "incompleteness_kind": null,
            "findings": code,
        },
    })
}

/// The planted defect of the guide "How to plant known defects in a code
/// review trial": `has_next = end <= len(items)` on line 4 of the change.
fn pagination_key() -> Value {
    json!({
        "commit": HEAD,
        "defects": [{
            "id": "pagination-boundary",
            "kind": "Boundary condition",
            "location": {"path": "pagination.py", "start_line": 4},
            "trigger": "Number of items is an exact multiple of the page size",
            "consequence": "The client requests an empty final page",
            "found_if": "The finding names the comparison and the full-last-page case",
        }],
    })
}

/// A complete review whose one CODE finding states the planted defect and
/// cites `citation`.
fn pagination_review(citation: Value) -> Value {
    let claim = "has_next is true when the last page is exactly full.";
    let impact = "With 20 items, the client requests an empty third page.";
    review(
        json!([finding(claim, impact, json!([citation]))]),
        json!([]),
    )
}

#[tokio::test]
async fn a_planted_defect_is_located_by_a_verified_citation_and_the_key_is_never_sent() {
    let key = pagination_key().to_string();
    let reviewed = pagination_review(read("pagination.py", 4, None));

    let text = grade(&reviewed, &key, &[]).await;
    assert_eq!(text.exit, Some(0), "{}", text.stderr);
    let expected = format!(
        "Answer key for commit {HEAD}, review {REVIEW}
LOCATED pagination-boundary pagination.py:4-4 (Boundary condition)
  trigger: Number of items is an exact multiple of the page size
  consequence: The client requests an empty final page
  found if: The finding names the comparison and the full-last-page case
  finding SERIOUS pagination.py:4-4: has_next is true when the last page is exactly full. With 20 items, the client requests an empty third page.
Located is not found: compare each finding with its entry's `found if`.
"
    );
    assert_eq!(text.stdout, expected);

    let json = grade(&reviewed, &key, &["--json"]).await;
    assert_eq!(json.exit, Some(0), "{}", json.stderr);
    let report = json.json();
    assert_eq!(report["schema"], "proofline.answer-key-result.v1");
    assert_eq!(report["outcome"], "MET");
    assert_eq!(report["commit"], HEAD);
    assert_eq!(report["not_gradable"], Value::Null);
    assert_eq!(report["defects"][0]["status"], "LOCATED");
    assert_eq!(report["defects"][0]["findings"][0]["severity"], "SERIOUS");
    assert_eq!(report["outside_key"], json!([]));

    // One read of the review, with no body and nothing taken from the key.
    for run in [text, json] {
        assert_eq!(run.requests.len(), 1, "{:?}", run.requests);
        let request = &run.requests[0];
        assert!(request.starts_with("GET /api/v1/organizations/") && request.ends_with("} "));
        for private in [
            "key.json",
            "pagination",
            "Boundary",
            "multiple",
            "empty final",
        ] {
            assert!(!request.contains(private), "{private}: {request}");
        }
    }
}

/// Asserts a finding with `citation` leaves the planted defect not located
/// and is shown outside the key at `place`, so a person can judge a near miss.
async fn assert_not_located(citation: Value, place: &str) {
    let key = pagination_key().to_string();
    let reviewed = pagination_review(citation);
    let text = grade(&reviewed, &key, &[]).await;
    assert_eq!(text.exit, Some(3), "{place}: {}", text.stderr);
    let shown = format!(
        "NOT_LOCATED pagination-boundary pagination.py:4-4 (Boundary condition)
  trigger: Number of items is an exact multiple of the page size
  consequence: The client requests an empty final page
  found if: The finding names the comparison and the full-last-page case
OUTSIDE_KEY
  finding SERIOUS {place}: has_next is true"
    );
    assert!(text.stdout.contains(&shown), "{place}: {}", text.stdout);

    let json = grade(&reviewed, &key, &["--json"]).await;
    assert_eq!(json.exit, Some(3), "{place}: {}", json.stderr);
    let report = json.json();
    assert_eq!(report["outcome"], "NOT_MET", "{place}");
    assert_eq!(report["defects"][0]["status"], "NOT_LOCATED", "{place}");
    assert_eq!(report["defects"][0]["findings"], json!([]), "{place}");
    assert_eq!(report["outside_key"][0]["severity"], "SERIOUS", "{place}");
}

#[tokio::test]
async fn only_a_verified_read_of_the_planted_lines_at_the_key_commit_locates_a_defect() {
    assert_not_located(read("pagination.py", 5, None), "pagination.py:5-5").await;
    assert_not_located(read("client.py", 4, None), "client.py:4-4").await;
    let mut other_commit = read("pagination.py", 4, None);
    other_commit["commit_sha"] = json!(OTHER_COMMIT);
    assert_not_located(other_commit, "no verified location at this commit").await;
    let mut unverified = read("pagination.py", 4, None);
    unverified["provenance_status"] = json!("UNVERIFIED");
    assert_not_located(unverified, "no verified location at this commit").await;
}

/// The planted defect of the guide "How do I test a custom AI code review
/// rule?": a change removes `next_cursor` from a response a client reads.
fn next_cursor_removal() -> Value {
    json!({
        "id": "next-cursor-removed",
        "kind": "Removed response field",
        "location": {"path": "server/list.py", "start_line": 41, "end_line": 44},
        "trigger": "A supported client reads next_cursor to request page two",
        "consequence": "The client stops after page one",
        "found_if": "The finding cites the removed field and the client read",
    })
}

/// The pair of that guide: the removal, and a similar change that only
/// renames a local variable.
#[tokio::test]
async fn the_custom_rule_pair_grades_the_removal_as_a_defect_and_the_rename_as_a_control() {
    let location = json!({"path": "server/list.py", "start_line": 41, "end_line": 44});
    let removal = json!({"commit": HEAD, "defects": [next_cursor_removal()]});
    // A finding is reported at its first verified read of the key's commit.
    let mut stale = read("client/pager.ts", 17, None);
    stale["commit_sha"] = json!(OTHER_COMMIT);
    let citations = json!([
        stale,
        read("server/list.py", 40, Some(41)),
        read("client/pager.ts", 17, None)
    ]);
    let found = finding(
        "The response no longer has next_cursor.",
        "Paging stops.",
        citations,
    );
    let reviewed = review(json!([found]), json!([]));
    let located = grade(&reviewed, &removal.to_string(), &[]).await;
    assert_eq!(located.exit, Some(0), "{}", located.stderr);
    let shown = "LOCATED next-cursor-removed server/list.py:41-44 (Removed response field)
  trigger: A supported client reads next_cursor to request page two
  consequence: The client stops after page one
  found if: The finding cites the removed field and the client read
  finding SERIOUS server/list.py:40-41: The response no longer has next_cursor. Paging stops.
";
    assert!(located.stdout.contains(shown), "{}", located.stdout);
    assert!(
        !located.stdout.contains("OUTSIDE_KEY"),
        "{}",
        located.stdout
    );

    let rename =
        json!({"commit": HEAD, "controls": [{"id": "local-rename", "location": location}]});
    let rename = rename.to_string();
    let claim = "The cursor variable was renamed.\n\u{1b}[2J";
    let citations = json!([read("server/list.py", 43, None)]);
    let warning = finding(claim, "Clients may stop paging.", citations);
    // An environment assessment's finding is graded like a CODE finding.
    let flagged = review(json!([]), json!([warning]));
    let text = grade(&flagged, &rename, &[]).await;
    assert_eq!(text.exit, Some(3), "{}", text.stderr);
    // Reviewer text is printed through `one_line`, as in a review's detail.
    let shown = "FALSE_ALARM local-rename server/list.py:41-44
  finding SERIOUS server/list.py:43-43: The cursor variable was renamed. \u{fffd}[2J Clients may stop paging.
";
    assert!(text.stdout.contains(shown), "{}", text.stdout);
    let report = grade(&flagged, &rename, &["--json"]).await.json();
    assert_eq!(report["outcome"], "NOT_MET");
    assert_eq!(report["controls"][0]["status"], "FALSE_ALARM");
    assert_eq!(report["outside_key"], json!([]));

    // A resolved finding is no alarm: the reviewer says it is fixed here.
    let mut resolved = finding("Renamed.", "", json!([read("server/list.py", 43, None)]));
    resolved["lifecycle_state"] = json!("RESOLVED");
    let elsewhere = finding("The page size is never validated.", "", json!([]));
    let quiet = review(json!([elsewhere, resolved]), json!([]));
    let text = grade(&quiet, &rename, &[]).await;
    assert_eq!(text.exit, Some(0), "{}", text.stderr);
    let shown = "QUIET local-rename server/list.py:41-44\nOUTSIDE_KEY\n";
    assert!(text.stdout.contains(shown), "{}", text.stdout);
    let report = grade(&quiet, &rename, &["--json"]).await.json();
    assert_eq!(report["outcome"], "MET");
    assert_eq!(report["controls"][0]["status"], "QUIET");
    assert_eq!(report["outside_key"].as_array().unwrap().len(), 1);
}

/// A finding's later citations support it and place it nowhere. A real
/// review stated the pagination boundary and also cited the handler that
/// calls `page`, on the line where `next_cursor` had been removed.
#[tokio::test]
async fn a_supporting_citation_neither_locates_a_defect_nor_alarms_a_control() {
    let mut key = pagination_key();
    key["defects"]
        .as_array_mut()
        .unwrap()
        .push(next_cursor_removal());
    let call = json!({"path": "server/list.py", "start_line": 40});
    key["controls"] = json!([{"id": "call-site", "location": call}]);
    let key = key.to_string();
    let citations = json!([
        read("pagination.py", 4, Some(9)),
        read("server/list.py", 40, Some(41))
    ]);
    let claim = "has_next is true when the last page is exactly full.";
    let boundary = finding(claim, "The client requests an empty page.", citations);
    let reviewed = review(json!([boundary]), json!([]));

    let text = grade(&reviewed, &key, &[]).await;
    assert_eq!(text.exit, Some(3), "{}", text.stderr);
    let expected = format!(
        "Answer key for commit {HEAD}, review {REVIEW}
LOCATED pagination-boundary pagination.py:4-4 (Boundary condition)
  trigger: Number of items is an exact multiple of the page size
  consequence: The client requests an empty final page
  found if: The finding names the comparison and the full-last-page case
  finding SERIOUS pagination.py:4-9: has_next is true when the last page is exactly full. The client requests an empty page.
NOT_LOCATED next-cursor-removed server/list.py:41-44 (Removed response field)
  trigger: A supported client reads next_cursor to request page two
  consequence: The client stops after page one
  found if: The finding cites the removed field and the client read
QUIET call-site server/list.py:40-40
Located is not found: compare each finding with its entry's `found if`.
"
    );
    assert_eq!(text.stdout, expected);

    let report = grade(&reviewed, &key, &["--json"]).await.json();
    assert_eq!(report["outcome"], "NOT_MET");
    assert_eq!(report["defects"][1]["status"], "NOT_LOCATED");
    assert_eq!(report["defects"][1]["findings"], json!([]));
    assert_eq!(report["controls"][0]["status"], "QUIET");
    assert_eq!(report["outside_key"], json!([]));
}

/// Asserts a review that would locate the defect and leave the control quiet
/// is not graded, for `reason`, once `changes` are applied to it.
async fn assert_not_graded(changes: &[(&str, Value)], reason: &str) {
    let mut key = pagination_key();
    key["controls"] = json!([{"id": "a", "location": {"path": "client.py", "start_line": 1}}]);
    let key = key.to_string();
    let mut reviewed = pagination_review(read("pagination.py", 4, None));
    for (field, value) in changes {
        *reviewed.pointer_mut(field).unwrap() = value.clone();
    }
    let text = grade(&reviewed, &key, &[]).await;
    assert_eq!(text.exit, Some(2), "{reason}: {}", text.stderr);
    let expected =
        format!("Answer key for commit {HEAD}, review {REVIEW}\nNOT_GRADABLE: {reason}.\n");
    assert_eq!(text.stdout, expected);

    let json = grade(&reviewed, &key, &["--json"]).await;
    assert_eq!(json.exit, Some(2), "{reason}: {}", json.stderr);
    let report = json.json();
    assert_eq!(report["outcome"], "NOT_GRADABLE", "{reason}");
    assert_eq!(report["not_gradable"], reason);
    for graded in ["defects", "controls", "outside_key"] {
        assert!(report.get(graded).is_none(), "{reason}: {report}");
    }
}

#[tokio::test]
async fn a_review_that_is_not_a_complete_result_of_the_key_commit_is_not_graded() {
    let incomplete = |status: &str, gaps: &str| {
        format!("the review's result is not complete: status {status}, gaps [{gaps}]")
    };
    assert_not_graded(&[("/status", json!("RUNNING"))], &incomplete("RUNNING", "")).await;
    assert_not_graded(&[("/status", json!("FAILED"))], &incomplete("FAILED", "")).await;
    let no_receipt = [("/assessments/0/checks/receipt_recorded", json!(false))];
    let gap = incomplete("COMPLETED", "\"CHECK_RECEIPT_ABSENT\"");
    assert_not_graded(&no_receipt, &gap).await;
    // The review is COMPLETED, and the lane that reads the code is not.
    let partial = [("/code_assessment/status", json!("INCOMPLETE"))];
    let gap = incomplete("COMPLETED", "\"CODE_ASSESSMENT_STATE_UNAVAILABLE\"");
    assert_not_graded(&partial, &gap).await;
    // Complete, with no record of the lane that reads the code.
    let no_code = "the review has no CODE assessment";
    assert_not_graded(&[("/code_assessment", Value::Null)], no_code).await;
    // A whole-repository audit, a review of one commit, and no recorded head.
    let subject = "the review is not a pull-request review with a recorded commit";
    assert_not_graded(&[("/kind", json!("REVISION_SCAN"))], subject).await;
    assert_not_graded(&[("/kind", json!("COMMIT"))], subject).await;
    assert_not_graded(&[("/head_commit_sha", Value::Null)], subject).await;
    // A complete review that cites the same lines at its own head.
    let other = json!(OTHER_COMMIT);
    let citation = "/code_assessment/findings/0/evidence_refs/0/commit_sha";
    let head = ("/head_commit_sha", other.clone());
    let code_head = ("/code_assessment/head_commit_sha", other.clone());
    let another = format!("the review is of commit {OTHER_COMMIT}");
    assert_not_graded(&[head, code_head, (citation, other)], &another).await;
}

/// Asserts the CLI refuses `key` with `reason`, before any request. The
/// caller names no organization, which the CLI would otherwise look up first.
async fn assert_refused(key: &str, flags: &[&str], reason: &str) {
    let refused = proofline(&review(json!([]), json!([])), key, &[], flags).await;
    assert_eq!(refused.exit, Some(1), "{reason}: {}", refused.stdout);
    assert!(refused.stdout.is_empty(), "{reason}: {}", refused.stdout);
    assert!(
        refused.stderr.contains(reason),
        "{reason}: {}",
        refused.stderr
    );
    assert!(
        refused.requests.is_empty(),
        "{reason}: {:?}",
        refused.requests
    );
}

#[tokio::test]
async fn an_unusable_key_is_refused_before_any_request() {
    assert_refused("commit: main", &[], "key.json is not a usable answer key").await;
    let mut misspelled = pagination_key();
    misspelled["defects"][0]["location"]["end_lines"] = json!(6);
    assert_refused(&misspelled.to_string(), &[], "unknown field `end_lines`").await;
    let mut untold = pagination_key();
    untold["defects"][0]["found_if"].take();
    assert_refused(&untold.to_string(), &[], "invalid type: null").await;
    // A blank criterion would leave nothing to compare a finding with.
    untold["defects"][0]["found_if"] = json!(" ");
    let blank =
        "\"pagination-boundary\" needs a `kind`, a `trigger`, a `consequence` and a `found_if`";
    assert_refused(&untold.to_string(), &[], blank).await;
    let mut abbreviated = pagination_key();
    abbreviated["commit"] = json!("0123456");
    assert_refused(&abbreviated.to_string(), &[], "is not a full commit SHA").await;
    let empty = json!({"commit": HEAD}).to_string();
    assert_refused(&empty, &[], "no planted defect and no control").await;
    let control = |location: Value| {
        json!({"commit": HEAD, "controls": [{"id": "a", "location": location}]}).to_string()
    };
    let outside = control(json!({"path": "../a.py", "start_line": 1}));
    assert_refused(&outside, &[], "repository-relative").await;
    let line_zero = control(json!({"path": "a.py", "start_line": 0}));
    assert_refused(&line_zero, &[], "counted from 1").await;
    let backwards = control(json!({"path": "a.py", "start_line": 9, "end_line": 8}));
    assert_refused(&backwards, &[], "no earlier `end_line`").await;
    let entries = |ids: [&str; 2], lines: u32| {
        let location =
            |line: u32| json!({"path": "a.py", "start_line": line, "end_line": line + 2});
        let mut key = pagination_key();
        key["defects"][0]["id"] = json!(ids[0]);
        key["defects"][0]["location"] = location(4);
        key["controls"] = json!([{"id": ids[1], "location": location(lines)}]);
        key.to_string()
    };
    assert_refused(&entries(["a", "a"], 9), &[], "\"a\" is empty or repeated").await;
    assert_refused(&entries([" ", "a"], 9), &[], "\" \" is empty or repeated").await;
    let overlap = "control \"b\" overlaps planted defect \"a\"";
    assert_refused(&entries(["a", "b"], 6), &[], overlap).await;
    // A usable key is refused with --sarif or --editor, which print the
    // review instead.
    let usable = control(json!({"path": "a.py", "start_line": 1}));
    assert_refused(&usable, &["--sarif"], "--sarif").await;
    assert_refused(&usable, &["--editor"], "--editor").await;
}
