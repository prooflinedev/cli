//! `proofline consumers` in a real checkout against a fake MCP server.

use std::path::PathBuf;
use std::process::Output;
use std::sync::{Arc, Mutex};

use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::post;
use axum::{Json, Router};
use serde_json::{Value, json};
use tokio::process::Command;

const ORG: &str = "0190f3a0-0000-7000-8000-000000000001";
const TOKEN: &str = "pld_consumers_fixture";

const LIBRARY: &str = "export function parse(input: string) {\n  const a = 1;\n  const b = 2;\n  const c = 3;\n  return input.trim();\n}\n";

/// A fake Proofline MCP server. It records every tool call and answers each
/// with the result that `answer` returns for the call's repository.
struct Server {
    origin: String,
    calls: Arc<Mutex<Vec<Value>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Server {
    async fn start(answer: fn(&str) -> Value) -> Self {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let observed = Arc::clone(&calls);
        let app = Router::new().route(
            "/mcp",
            post(move |headers: HeaderMap, Json(body): Json<Value>| {
                let calls = Arc::clone(&observed);
                async move {
                    assert_eq!(headers[header::AUTHORIZATION], format!("Bearer {TOKEN}"));
                    match body["method"].as_str().unwrap() {
                        "initialize" => Json(json!({"jsonrpc": "2.0", "id": body["id"],
                            "result": {"protocolVersion": "2025-11-25"}}))
                        .into_response(),
                        "notifications/initialized" => StatusCode::ACCEPTED.into_response(),
                        "tools/call" => {
                            let params = body["params"].clone();
                            let repository = params["arguments"]["repository"]
                                .as_str()
                                .unwrap()
                                .to_owned();
                            calls.lock().unwrap().push(params);
                            Json(json!({"jsonrpc": "2.0", "id": body["id"],
                                "result": answer(&repository)}))
                            .into_response()
                        }
                        method => panic!("unexpected MCP method: {method}"),
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self {
            origin,
            calls,
            task,
        }
    }

    fn calls(&self) -> Vec<Value> {
        self.calls.lock().unwrap().clone()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn tool_result(data: &Value) -> Value {
    let body = json!({"ok": true, "data": data});
    json!({"isError": false, "structuredContent": body,
        "content": [{"type": "text", "text": body.to_string()}]})
}

fn answered(repository: &str) -> Value {
    tool_result(&json!({
        "status": "ANSWERED",
        "commit_sha": "a".repeat(40),
        "route": "CODE",
        "incomplete_reason": null,
        "answer": {
            "body_markdown": {"untrusted_text": format!("{repository} calls parse in src/import.ts.")},
            "citations": [{"path": {"untrusted_text": "src/import.ts"}, "start_line": 42, "end_line": 42, "blob_sha": "b"}],
            "concept_citations": [],
            "verification": "VERIFIED",
            "removed_claims": 0,
        },
    }))
}

fn running(_: &str) -> Value {
    tool_result(&json!({"status": "RUNNING", "commit_sha": "a".repeat(40)}))
}

/// A library checkout whose `origin` is `acme/core`, with one commit that
/// `origin/HEAD` points at.
struct Checkout {
    temporary: tempfile::TempDir,
}

impl Checkout {
    async fn new() -> Self {
        let checkout = Self {
            temporary: tempfile::tempdir().unwrap(),
        };
        tokio::fs::create_dir_all(checkout.root().join("src"))
            .await
            .unwrap();
        tokio::fs::write(checkout.config(), "").await.unwrap();
        checkout.git(&["init", "-q", "-b", "main"]).await;
        checkout
            .git(&["config", "user.name", "Consumers test"])
            .await;
        checkout
            .git(&["config", "user.email", "consumers@example.test"])
            .await;
        checkout
            .git(&[
                "remote",
                "add",
                "origin",
                "https://github.com/acme/core.git",
            ])
            .await;
        checkout.write("src/parse.ts", LIBRARY).await;
        checkout.git(&["add", "--all"]).await;
        checkout.git(&["commit", "-qm", "base"]).await;
        checkout
            .git(&["update-ref", "refs/remotes/origin/main", "HEAD"])
            .await;
        checkout
            .git(&[
                "symbolic-ref",
                "refs/remotes/origin/HEAD",
                "refs/remotes/origin/main",
            ])
            .await;
        checkout
    }

    fn root(&self) -> PathBuf {
        self.temporary.path().join("repo")
    }

    fn config(&self) -> PathBuf {
        self.temporary.path().join("gitconfig")
    }

    async fn write(&self, path: &str, text: &str) {
        tokio::fs::write(self.root().join(path), text)
            .await
            .unwrap();
    }

    /// Changes the body of `parse`, so Git names it in the `@@` header.
    async fn change_parse(&self) {
        self.write(
            "src/parse.ts",
            &LIBRARY.replace("input.trim()", "input.trim().toLowerCase()"),
        )
        .await;
    }

    fn git_environment(&self, command: &mut Command) {
        command
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", self.config());
    }

    async fn git(&self, args: &[&str]) {
        let mut command = Command::new("git");
        command.current_dir(self.root()).args(args);
        self.git_environment(&mut command);
        let output = command.output().await.unwrap();
        assert!(
            output.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    async fn consumers(&self, origin: &str, flags: &[&str]) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_proofline"));
        command
            .current_dir(self.root())
            .env("PROOFLINE_TOKEN", TOKEN)
            .env("PROOFLINE_NO_UPDATE_CHECK", "1")
            .args(["--base-url", origin, "--org", ORG, "consumers"])
            .args(flags);
        self.git_environment(&mut command);
        tokio::time::timeout(
            std::time::Duration::from_secs(15),
            command.kill_on_drop(true).output(),
        )
        .await
        .unwrap()
        .unwrap()
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn questions(calls: &[Value]) -> Vec<(String, String)> {
    calls
        .iter()
        .map(|call| {
            assert_eq!(call["name"], "ask_codebase");
            assert_eq!(call["arguments"]["organization_id"], ORG);
            (
                call["arguments"]["repository"].as_str().unwrap().to_owned(),
                call["arguments"]["question"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

#[tokio::test]
async fn each_configured_consumer_gets_one_question_about_the_changed_function() {
    let server = Server::start(answered).await;
    let checkout = Checkout::new().await;
    checkout
        .git(&["config", "--add", "proofline.consumer", "acme/app"])
        .await;
    checkout
        .git(&["config", "--add", "proofline.consumer", "acme/web"])
        .await;
    checkout.change_parse().await;

    let output = checkout.consumers(&server.origin, &[]).await;

    assert!(output.status.success(), "{}", stderr(&output));
    let question = |consumer: &str| {
        format!(
            "Which files and lines in {consumer} call or import these functions from acme/core: parse? List every place with its file and line."
        )
    };
    assert_eq!(
        questions(&server.calls()),
        [
            ("acme/app".to_owned(), question("acme/app")),
            ("acme/web".to_owned(), question("acme/web")),
        ]
    );
    assert!(
        stderr(&output)
            .contains("Asking 2 repositories where they use 1 function from acme/core: parse."),
        "{}",
        stderr(&output)
    );
    // Output that is not a terminal is the JSON document.
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(document["repository"], "acme/core");
    assert_eq!(document["functions"], json!(["parse"]));
    assert_eq!(document["functions_left_out"], 0);
    assert_eq!(document["consumers"][0]["repository"], "acme/app");
    assert_eq!(document["consumers"][0]["question"], question("acme/app"));
    assert_eq!(document["consumers"][1]["result"], answered("acme/web"));
}

#[tokio::test]
async fn repo_flags_replace_the_configured_consumers() {
    let server = Server::start(answered).await;
    let checkout = Checkout::new().await;
    checkout
        .git(&["config", "--add", "proofline.consumer", "acme/app"])
        .await;
    checkout.change_parse().await;

    let output = checkout
        .consumers(
            &server.origin,
            &["--repo", "acme/cli", "--repo", "acme/cli"],
        )
        .await;

    assert!(output.status.success(), "{}", stderr(&output));
    let asked: Vec<String> = questions(&server.calls())
        .into_iter()
        .map(|(repository, _)| repository)
        .collect();
    assert_eq!(asked, ["acme/cli"]);
}

#[tokio::test]
async fn a_running_answer_exits_two_and_says_to_run_the_command_again() {
    let server = Server::start(running).await;
    let checkout = Checkout::new().await;
    checkout.change_parse().await;

    let output = checkout
        .consumers(&server.origin, &["--repo", "acme/app"])
        .await;

    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("Run `proofline consumers` again"),
        "{}",
        stderr(&output)
    );
}

#[tokio::test]
async fn no_configured_consumer_stops_before_any_request_and_names_the_git_setting() {
    let server = Server::start(answered).await;
    let checkout = Checkout::new().await;
    checkout.change_parse().await;

    let output = checkout.consumers(&server.origin, &[]).await;

    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).contains("git config --add proofline.consumer OWNER/NAME"),
        "{}",
        stderr(&output)
    );
    assert!(server.calls().is_empty());
}

#[tokio::test]
async fn unchanged_checkout_and_unnamed_changes_ask_nothing() {
    let server = Server::start(answered).await;
    let checkout = Checkout::new().await;

    let output = checkout
        .consumers(&server.origin, &["--repo", "acme/app"])
        .await;
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stderr(&output).contains("Nothing to check"));

    // A new file with one constant changes no function.
    checkout
        .write("src/version.ts", "export const VERSION = 2;\n")
        .await;
    let output = checkout
        .consumers(
            &server.origin,
            &["--repo", "acme/app", "--include-untracked"],
        )
        .await;
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("asked no repository"),
        "{}",
        stderr(&output)
    );
    assert!(server.calls().is_empty());
}
