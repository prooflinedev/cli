//! Checkpoint reporting is offline and independent of Proofline configuration.

use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::json;

fn record() -> serde_json::Value {
    json!({
        "schema": "proofline.checkpoint-evidence.v1",
        "cli_version": "test",
        "source_class": "github_api",
        "task": "migration",
        "milestone": "expand",
        "purpose": "Add the field.",
        "repository": {
            "host": "github.com",
            "requested_full_name": "acme/demo",
            "canonical_full_name": "acme/demo",
            "github_id": 7
        },
        "revision": {
            "head": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "base": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "kind": "commit",
            "convention": "first_parent"
        },
        "manifest": {
            "commit": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "path": ".proofline/checkpoints.json",
            "git_object": "cccccccccccccccccccccccccccccccccccccccc",
            "sha256": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
        },
        "workflow": null,
        "run": null,
        "dependencies": [],
        "evaluation": {
            "acceptance": {
                "status": "PASSED",
                "criteria": [{
                    "id": "tests",
                    "description": "Tests pass.",
                    "required": true,
                    "job_name": "acceptance / tests",
                    "status": "PASSED",
                    "reason": "the job completed successfully",
                    "job_id": 11,
                    "github_status": "completed",
                    "github_conclusion": "success",
                    "job_url": "https://github.com/acme/demo/actions/runs/10/job/11",
                    "started_at": "2026-11-30T00:00:00Z",
                    "completed_at": "2026-11-30T00:01:00Z"
                }]
            },
            "review": {
                "required": false,
                "status": "ABSENT",
                "source": "none",
                "reason": "the milestone does not require review evidence"
            },
            "dependency_status": "SATISFIED",
            "policy": "SATISFIED",
            "reasons": []
        },
        "verification_scope": "acceptance_checks_only",
        "limitations": ["offline"],
        "observed_at_unix": 1
    })
}

#[test]
fn report_is_offline_and_ignores_proofline_origin_token_and_updater() {
    let directory = tempfile::tempdir().unwrap();
    let checkpoint = directory.path().join("checkpoint.json");
    std::fs::write(&checkpoint, serde_json::to_vec_pretty(&record()).unwrap()).unwrap();
    let cache = directory.path().join("proofline");
    std::fs::create_dir_all(&cache).unwrap();
    let checked = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    std::fs::write(
        cache.join("update.json"),
        format!("{{\"checked\":{checked},\"latest\":\"9.0.0\"}}"),
    )
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_proofline"))
        .args(["--base-url", "invalid", "checkpoint", "report"])
        .arg(&checkpoint)
        .env_remove("PROOFLINE_NO_UPDATE_CHECK")
        .env("PROOFLINE_TOKEN", "PROOFLINE_SECRET_CANARY")
        .env("HOME", directory.path())
        .env("XDG_CACHE_HOME", directory.path())
        .env("LOCALAPPDATA", directory.path())
        .output()
        .unwrap();

    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let report = String::from_utf8(output.stdout).unwrap();
    assert!(report.contains("**Policy:** `SATISFIED`"), "{report}");
    assert!(!report.contains("PROOFLINE_SECRET_CANARY"));
    assert!(!report.contains("9.0.0"));
}

#[test]
fn report_refuses_unknown_evidence_fields() {
    let directory = tempfile::tempdir().unwrap();
    let checkpoint = directory.path().join("checkpoint.json");
    let mut value = record();
    value["unknown"] = json!(true);
    std::fs::write(&checkpoint, serde_json::to_vec(&value).unwrap()).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_proofline"))
        .args(["checkpoint", "report"])
        .arg(checkpoint)
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("invalid checkpoint evidence")
    );
}
