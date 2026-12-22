//! `proofline postgres-catalog` against a loopback stand-in for Proofline and
//! the GitHub Actions OIDC issuer: the snapshot psql prints is uploaded
//! unchanged under the GitHub Actions or GitLab CI job's identity, and the
//! database credential never leaves the job.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::{Path as Route, RawQuery};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use serde_json::{Value, json};
use uuid::Uuid;

const BINDING: &str = "0190f3a0-0000-7000-8000-0000000000b1";
const UPLOAD: &str = "0190f3a0-0000-7000-8000-0000000000c1";
const IDENTITY: &str = "signed-job-identity";
const DOCUMENT: &str = r#"{"tables": [], "sequences": [], "complete": true, "observed_at_ms": 1767225600000, "connection_limits": {"max_connections": 100, "reserved_connections": 3}}"#;

/// One upload the stand-in received.
#[derive(Debug, Clone)]
struct Received {
    /// The CI provider segment of the upload route.
    provider: String,
    authorization: String,
    content_type: String,
    query: Option<String>,
    body: Vec<u8>,
}

/// What the stand-in answers each upload with, in turn; the last repeats.
type Answers = Vec<(StatusCode, Value)>;

async fn proofline(answers: Answers) -> (String, Arc<Mutex<Vec<Received>>>) {
    let received = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&received);
    let app = Router::new()
        .route(
            "/github/token",
            get(|headers: HeaderMap, RawQuery(query): RawQuery| async move {
                assert_eq!(headers[header::AUTHORIZATION], "Bearer runner-secret");
                let audience = format!("http://{}/ci", headers[header::HOST].to_str().unwrap());
                assert!(
                    url::form_urlencoded::parse(query.unwrap().as_bytes())
                        .any(|(name, value)| name == "audience" && value == audience)
                );
                Json(json!({ "value": IDENTITY }))
            }),
        )
        .route(
            "/api/v1/ci/{provider}/postgres-catalog",
            post(
                move |Route(provider): Route<String>,
                      headers: HeaderMap,
                      RawQuery(query): RawQuery,
                      body: Bytes| {
                    let recorded = Arc::clone(&recorded);
                    let answers = answers.clone();
                    async move {
                        let mut recorded = recorded.lock().unwrap();
                        let text = |name| {
                            headers
                                .get(name)
                                .map(|value| value.to_str().unwrap().to_owned())
                                .unwrap_or_default()
                        };
                        recorded.push(Received {
                            provider,
                            authorization: text(header::AUTHORIZATION),
                            content_type: text(header::CONTENT_TYPE),
                            query,
                            body: body.to_vec(),
                        });
                        let (status, answer) =
                            answers[(recorded.len() - 1).min(answers.len() - 1)].clone();
                        (status, [(header::RETRY_AFTER, "0")], Json(answer)).into_response()
                    }
                },
            ),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (origin, received)
}

fn accepted(created: bool) -> Value {
    json!({
        "binding_id": BINDING,
        "upload_id": UPLOAD,
        "observed_at_ms": 1_767_225_600_000_i64,
        "created": created,
    })
}

/// The CI job a command runs in.
enum Job<'a> {
    /// Neither GitHub Actions nor GitLab CI.
    None,
    /// A GitHub Actions job whose OIDC issuer the stand-in plays.
    GitHubActions,
    /// A GitLab CI job with this `PROOFLINE_ID_TOKEN`, if any.
    GitLab(Option<&'a str>),
}

/// Runs the CLI with libpq's environment `pg` and, when `origin` is given,
/// inside a GitHub Actions job whose OIDC issuer the stand-in plays.
async fn cli(origin: Option<&str>, pg: &[(&str, &str)], args: &[&str]) -> Output {
    let job = if origin.is_some() {
        Job::GitHubActions
    } else {
        Job::None
    };
    run(origin.unwrap_or("http://127.0.0.1:1"), &job, pg, args).await
}

/// An unsigned GitLab ID token whose claims name `origin`'s CI audience.
fn gitlab_id_token(origin: &str) -> String {
    let encode = |part: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(part);
    format!(
        "{}.{}.signature",
        encode("{}"),
        encode(&json!({ "aud": format!("{origin}/ci") }).to_string())
    )
}

async fn run(origin: &str, job: &Job<'_>, pg: &[(&str, &str)], args: &[&str]) -> Output {
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"));
    command
        .args(["--base-url", origin])
        .args(args)
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .env_remove("PROOFLINE_TOKEN")
        .env_remove("ACTIONS_ID_TOKEN_REQUEST_URL")
        .env_remove("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
        .env_remove("GITLAB_CI")
        .env_remove("PROOFLINE_ID_TOKEN")
        .env_remove("DATABASE_URL")
        .kill_on_drop(true);
    for name in [
        "PGHOST",
        "PGPORT",
        "PGUSER",
        "PGPASSWORD",
        "PGDATABASE",
        "PGSSLMODE",
        "PGSERVICE",
        "PGCLIENTENCODING",
    ] {
        command.env_remove(name);
    }
    command.envs(pg.iter().copied());
    match job {
        Job::None => {}
        Job::GitHubActions => {
            command
                .env(
                    "ACTIONS_ID_TOKEN_REQUEST_URL",
                    format!("{origin}/github/token"),
                )
                .env("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "runner-secret");
        }
        Job::GitLab(token) => {
            command.env("GITLAB_CI", "true");
            if let Some(token) = token {
                command.env("PROOFLINE_ID_TOKEN", token);
            }
        }
    }
    tokio::time::timeout(std::time::Duration::from_secs(120), command.output())
        .await
        .unwrap()
        .unwrap()
}

/// A stand-in psql that records its arguments and input in `directory` and
/// then runs `body`.
fn fake_psql(directory: &Path, body: &str) -> PathBuf {
    let path = directory.join("psql");
    let dir = directory.display();
    std::fs::write(
        &path,
        format!("#!/bin/sh\nprintf '%s\\n' \"$@\" > '{dir}/args'\ncat > '{dir}/stdin'\n{body}\n"),
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[tokio::test]
async fn upload_sends_the_job_identity_and_the_exact_snapshot_and_prints_the_upload() {
    let directory = tempfile::tempdir().unwrap();
    let psql = fake_psql(directory.path(), &format!("printf '%s\\n' '{DOCUMENT}'"));
    let psql = psql.to_str().unwrap();
    let artifact = directory.path().join("snapshot.json");
    let (origin, received) = proofline(vec![
        (
            StatusCode::SERVICE_UNAVAILABLE,
            json!({ "title": "Unavailable", "status": 503 }),
        ),
        (StatusCode::ACCEPTED, accepted(true)),
        (StatusCode::OK, accepted(false)),
    ])
    .await;
    let args = [
        "postgres-catalog",
        "upload",
        "--binding",
        BINDING,
        "--psql",
        psql,
        "--snapshot-out",
        artifact.to_str().unwrap(),
    ];
    let output = cli(Some(&origin), &[], &args).await;
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert_eq!(text(&output.stdout), format!("{UPLOAD}\n"));
    assert_eq!(std::fs::read(&artifact).unwrap(), DOCUMENT.as_bytes());
    let arguments = std::fs::read_to_string(directory.path().join("args")).unwrap();
    assert_eq!(
        arguments.lines().collect::<Vec<_>>(),
        [
            "-X",
            "-q",
            "-A",
            "-t",
            "-w",
            "-v",
            "ON_ERROR_STOP=1",
            "-f",
            "-"
        ]
    );
    let input = std::fs::read_to_string(directory.path().join("stdin")).unwrap();
    assert!(input.contains("BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY;"));
    assert!(input.ends_with("COMMIT;\n"));

    // A retry of the same job attempt returns the same upload.
    let mut json_args = args.to_vec();
    json_args.push("--json");
    let output = cli(Some(&origin), &[], &json_args).await;
    assert!(output.status.success(), "{}", text(&output.stderr));
    let printed: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(printed, accepted(false));

    let received = received.lock().unwrap().clone();
    // The 503 was retried once with the same body.
    assert_eq!(received.len(), 3);
    for upload in &received {
        assert_eq!(upload.provider, "github-actions");
        assert_eq!(upload.authorization, format!("Bearer {IDENTITY}"));
        assert_eq!(upload.content_type, "application/json");
        assert_eq!(
            upload.query.as_deref(),
            Some(&*format!("binding_id={BINDING}"))
        );
        assert_eq!(upload.body, DOCUMENT.as_bytes());
    }
}

#[tokio::test]
async fn a_gitlab_job_uploads_with_its_id_token_to_the_gitlab_route() {
    let directory = tempfile::tempdir().unwrap();
    let psql = fake_psql(directory.path(), &format!("printf '%s\\n' '{DOCUMENT}'"));
    let psql = psql.to_str().unwrap();
    let (origin, received) = proofline(vec![
        (
            StatusCode::TOO_MANY_REQUESTS,
            json!({ "title": "Too Many Requests", "status": 429 }),
        ),
        (StatusCode::ACCEPTED, accepted(true)),
        (StatusCode::OK, accepted(false)),
    ])
    .await;
    let token = gitlab_id_token(&origin);
    let args = [
        "postgres-catalog",
        "upload",
        "--binding",
        BINDING,
        "--psql",
        psql,
    ];
    let job = Job::GitLab(Some(&token));
    let output = run(&origin, &job, &[], &args).await;
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert_eq!(text(&output.stdout), format!("{UPLOAD}\n"));
    // A retry of the same job returns the same upload.
    let output = run(&origin, &job, &[], &args).await;
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert_eq!(text(&output.stdout), format!("{UPLOAD}\n"));
    assert!(text(&output.stderr).contains("already had"));

    let received = received.lock().unwrap().clone();
    // The 429 was retried once with the same body and token.
    assert_eq!(received.len(), 3);
    for upload in &received {
        assert_eq!(upload.provider, "gitlab");
        assert_eq!(upload.authorization, format!("Bearer {token}"));
        assert_eq!(upload.content_type, "application/json");
        assert_eq!(
            upload.query.as_deref(),
            Some(&*format!("binding_id={BINDING}"))
        );
        assert_eq!(upload.body, DOCUMENT.as_bytes());
    }
}

#[tokio::test]
async fn a_gitlab_job_without_its_id_token_is_told_the_entry_and_reads_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let psql = fake_psql(directory.path(), &format!("printf '%s\\n' '{DOCUMENT}'"));
    let psql = psql.to_str().unwrap();
    let (origin, received) = proofline(vec![(StatusCode::ACCEPTED, accepted(true))]).await;
    let args = [
        "postgres-catalog",
        "upload",
        "--binding",
        BINDING,
        "--psql",
        psql,
    ];
    let foreign = gitlab_id_token("https://app.proofline.sh");
    for token in [None, Some(foreign.as_str())] {
        let output = run(&origin, &Job::GitLab(token), &[], &args).await;
        let stderr = text(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{stderr}");
        assert!(
            stderr.contains(&format!(
                "id_tokens: {{ PROOFLINE_ID_TOKEN: {{ aud: {origin}/ci }} }}"
            )),
            "{stderr}"
        );
        assert!(!stderr.contains(&foreign), "{stderr}");
    }
    assert!(!directory.path().join("args").exists());
    assert!(received.lock().unwrap().is_empty());
}

#[tokio::test]
async fn upload_refuses_outside_github_actions_and_does_not_retry_a_conflict() {
    let directory = tempfile::tempdir().unwrap();
    let psql = fake_psql(directory.path(), &format!("printf '%s\\n' '{DOCUMENT}'"));
    let psql = psql.to_str().unwrap();
    let args = [
        "postgres-catalog",
        "upload",
        "--binding",
        BINDING,
        "--psql",
        psql,
    ];
    let output = cli(None, &[], &args).await;
    assert_eq!(output.status.code(), Some(1));
    let stderr = text(&output.stderr);
    assert!(stderr.contains("permissions: id-token: write"), "{stderr}");
    assert!(
        stderr.contains("id_tokens: { PROOFLINE_ID_TOKEN"),
        "{stderr}"
    );
    // The database is not read without an identity to upload with.
    assert!(!directory.path().join("args").exists());

    let (origin, received) = proofline(vec![(
        StatusCode::CONFLICT,
        json!({ "title": "Conflict", "status": 409,
                "detail": "this run attempt already uploaded a different snapshot" }),
    )])
    .await;
    let output = cli(Some(&origin), &[], &args).await;
    assert_eq!(output.status.code(), Some(1));
    assert!(
        text(&output.stderr).contains("HTTP 409"),
        "{}",
        text(&output.stderr)
    );
    assert_eq!(received.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn capture_redacts_the_password_and_refuses_anything_but_one_snapshot_object() {
    let directory = tempfile::tempdir().unwrap();
    let password = "pw-in-the-ci-environment";
    let failing = fake_psql(
        directory.path(),
        "printf 'psql: error: FATAL: password %s rejected (%s)\\n' \"$PGPASSWORD\" \"$PGPASSWORD\" >&2\nexit 2",
    );
    let output = cli(
        None,
        &[("PGPASSWORD", password)],
        &[
            "postgres-catalog",
            "capture",
            "--psql",
            failing.to_str().unwrap(),
        ],
    )
    .await;
    let stderr = text(&output.stderr);
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr.contains("exit status: 2"), "{stderr}");
    assert!(
        stderr.contains("FATAL: password [redacted] rejected ([redacted])"),
        "{stderr}"
    );
    assert!(!stderr.contains(password) && !text(&output.stdout).contains(password));

    for (name, body) in [
        ("array", "echo '[]'".to_owned()),
        (
            "extra member",
            format!(
                "printf '%s\\n' '{}'",
                DOCUMENT.replacen('{', r#"{"definition": "x", "#, 1)
            ),
        ),
        (
            "two lines",
            format!("printf '%s\\n%s\\n' '{DOCUMENT}' '{DOCUMENT}'"),
        ),
        (
            "oversize",
            "head -c 4000100 /dev/zero | tr '\\0' ' '; echo '{}'".to_owned(),
        ),
    ] {
        let refused = tempfile::tempdir().unwrap();
        let psql = fake_psql(refused.path(), &body);
        let output = cli(
            None,
            &[],
            &[
                "postgres-catalog",
                "capture",
                "--psql",
                psql.to_str().unwrap(),
            ],
        )
        .await;
        assert_eq!(output.status.code(), Some(1), "{name}");
        assert!(output.stdout.is_empty(), "{name}");
    }
}

#[tokio::test]
async fn capped_psql_stderr_omits_password_fragments() {
    let directory = tempfile::tempdir().unwrap();
    let prefix = "catalog-secret-start";
    let suffix = "catalog-secret-end";
    let password = format!("{prefix}{suffix}");
    // Both the 16 KiB cap and a cut one password earlier land between the sentinels.
    let padding = 16 * 1024 - password.len() - prefix.len();
    let failing = fake_psql(
        directory.path(),
        &format!("printf '%{padding}s%s%s' '' \"$PGPASSWORD\" \"$PGPASSWORD\" >&2\nexit 2"),
    );
    let output = cli(
        None,
        &[("PGPASSWORD", &password)],
        &[
            "postgres-catalog",
            "capture",
            "--psql",
            failing.to_str().unwrap(),
        ],
    )
    .await;
    let stderr = text(&output.stderr);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(stderr.contains("exit status: 2"));
    assert!(!stderr.contains(prefix) && !stderr.contains(suffix));
    assert!(stderr.contains("psql stderr omitted"));
}

#[tokio::test]
async fn a_stalled_psql_is_stopped_at_the_deadline_and_nothing_is_written_or_uploaded() {
    let directory = tempfile::tempdir().unwrap();
    // Like psql waiting on an unreachable server: it neither prints nor exits.
    let stalled = fake_psql(directory.path(), "exec sleep 60");
    let stalled = stalled.to_str().unwrap();
    let (origin, received) = proofline(vec![(StatusCode::ACCEPTED, accepted(true))]).await;
    let snapshot = directory.path().join("snapshot.json");
    let snapshot = snapshot.to_str().unwrap();
    let capture = [
        "postgres-catalog",
        "capture",
        "--psql",
        stalled,
        "--timeout",
        "1",
        "--output",
        snapshot,
    ];
    let upload = [
        "postgres-catalog",
        "upload",
        "--binding",
        BINDING,
        "--psql",
        stalled,
        "--timeout",
        "1",
        "--snapshot-out",
        snapshot,
    ];
    for (name, origin, args) in [
        ("capture", None, &capture[..]),
        ("upload", Some(&*origin), &upload[..]),
    ] {
        let started = std::time::Instant::now();
        let output = cli(origin, &[], args).await;
        let stderr = text(&output.stderr);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(30),
            "{name}"
        );
        assert_eq!(output.status.code(), Some(1), "{name}: {stderr}");
        assert!(
            stderr.contains("within 1 seconds and was stopped"),
            "{name}: {stderr}"
        );
        assert!(output.stdout.is_empty(), "{name}");
        assert!(!Path::new(snapshot).exists(), "{name}");
    }
    assert!(received.lock().unwrap().is_empty());

    // The same deadline lets a psql that answers in time through.
    let answering = tempfile::tempdir().unwrap();
    let psql = fake_psql(answering.path(), &format!("printf '%s\\n' '{DOCUMENT}'"));
    let output = cli(
        None,
        &[],
        &[
            "postgres-catalog",
            "capture",
            "--psql",
            psql.to_str().unwrap(),
            "--timeout",
            "1",
        ],
    )
    .await;
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert_eq!(text(&output.stdout), format!("{DOCUMENT}\n"));

    // The deadline is finite and bounded.
    for timeout in ["0", "601"] {
        let output = cli(
            None,
            &[],
            &[
                "postgres-catalog",
                "capture",
                "--psql",
                stalled,
                "--timeout",
                timeout,
            ],
        )
        .await;
        assert_eq!(output.status.code(), Some(1), "{timeout}");
        assert!(
            text(&output.stderr).contains("is not in 1..=600"),
            "{timeout}"
        );
    }
}

#[tokio::test]
async fn a_process_psql_leaves_holding_its_error_output_does_not_outlast_the_deadline() {
    // A wrapper that starts something in the background, such as an SSH
    // tunnel, which keeps psql's standard error open after psql exits.
    let answering = tempfile::tempdir().unwrap();
    let answers = fake_psql(
        answering.path(),
        &format!("sleep 30 </dev/null >/dev/null &\nprintf '%s\\n' '{DOCUMENT}'"),
    );
    let answers = answers.to_str().unwrap();
    let (origin, received) = proofline(vec![(StatusCode::ACCEPTED, accepted(true))]).await;
    let capture = [
        "postgres-catalog",
        "capture",
        "--psql",
        answers,
        "--timeout",
        "2",
    ];
    let upload = [
        "postgres-catalog",
        "upload",
        "--binding",
        BINDING,
        "--psql",
        answers,
        "--timeout",
        "2",
    ];
    for (name, origin, args) in [
        ("capture", None, &capture[..]),
        ("upload", Some(&*origin), &upload[..]),
    ] {
        let started = std::time::Instant::now();
        let output = cli(origin, &[], args).await;
        assert!(
            started.elapsed() < std::time::Duration::from_secs(15),
            "{name} waited {:?}",
            started.elapsed()
        );
        assert!(output.status.success(), "{name}: {}", text(&output.stderr));
    }
    let output = cli(None, &[], &capture).await;
    assert_eq!(text(&output.stdout), format!("{DOCUMENT}\n"));
    assert_eq!(received.lock().unwrap().len(), 1);

    // A psql that fails reports its exit status and the error output read by
    // the deadline, without a password the cut left unrecognisable.
    let failing = tempfile::tempdir().unwrap();
    let password = "s3cret-catalog-password";
    let failing = fake_psql(
        failing.path(),
        "printf 'FATAL: could not connect\\n' >&2\n\
         (printf 'retrying as %.6s' \"$PGPASSWORD\" >&2; exec sleep 30) </dev/null >/dev/null &\n\
         exit 2",
    );
    let started = std::time::Instant::now();
    let output = cli(
        None,
        &[("PGPASSWORD", password)],
        &[
            "postgres-catalog",
            "capture",
            "--psql",
            failing.to_str().unwrap(),
            "--timeout",
            "2",
        ],
    )
    .await;
    let stderr = text(&output.stderr);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(15),
        "waited {:?}",
        started.elapsed()
    );
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("exit status: 2"), "{stderr}");
    assert!(stderr.contains("FATAL: could not connect"), "{stderr}");
    assert!(stderr.contains("retrying as"), "{stderr}");
    assert!(stderr.contains("error output is cut off"), "{stderr}");
    assert!(!stderr.contains("s3cret"), "{stderr}");
    assert!(output.stdout.is_empty());
}

/// A database on the PostgreSQL server at `DATABASE_URL`, with the fixture's
/// reader role, dropped with the role when the test ends.
struct Fixture {
    psql: String,
    admin: Vec<(String, String)>,
    database: String,
    reader: String,
    password: String,
}

impl Fixture {
    fn admin_psql(&self, database: &str, args: &[&str]) -> Output {
        std::process::Command::new(&self.psql)
            .args(["-X", "-q", "-v", "ON_ERROR_STOP=1"])
            .args(args)
            .envs(self.admin.iter().map(|(name, value)| (name, value)))
            .env("PGDATABASE", database)
            .output()
            .unwrap()
    }

    /// libpq's environment for the reader role, with a client encoding other
    /// than UTF-8 as a CI job's locale can choose.
    fn reader_env(&self) -> Vec<(&str, &str)> {
        let mut env: Vec<(&str, &str)> = self
            .admin
            .iter()
            .filter(|(name, _)| matches!(name.as_str(), "PGHOST" | "PGPORT" | "PGSSLMODE"))
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        env.extend([
            ("PGUSER", self.reader.as_str()),
            ("PGPASSWORD", self.password.as_str()),
            ("PGDATABASE", self.database.as_str()),
            ("PGCLIENTENCODING", "LATIN1"),
        ]);
        env
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let admin_database = self
            .admin
            .iter()
            .find(|(name, _)| name == "PGDATABASE")
            .map(|(_, value)| value.clone())
            .unwrap_or_default();
        self.admin_psql(
            &admin_database,
            &[
                "-c",
                &format!("DROP DATABASE IF EXISTS \"{}\" WITH (FORCE)", self.database),
                "-c",
                &format!("DROP ROLE IF EXISTS \"{}\"", self.reader),
            ],
        );
    }
}

/// The synthetic database, or `None` when no server was provided. A merge
/// group runs the ignored CLI tests for the hook test's `pre-commit` and
/// starts no PostgreSQL; main CI's checks phase provides one.
fn fixture() -> Option<Fixture> {
    let Ok(url) = std::env::var("DATABASE_URL") else {
        eprintln!("skipped: DATABASE_URL names no PostgreSQL server");
        return None;
    };
    let url = url::Url::parse(&url).unwrap();
    let mut admin = vec![
        ("PGHOST".to_owned(), url.host_str().unwrap().to_owned()),
        ("PGPORT".to_owned(), url.port().unwrap_or(5432).to_string()),
        ("PGUSER".to_owned(), url.username().to_owned()),
        (
            "PGDATABASE".to_owned(),
            url.path().trim_start_matches('/').to_owned(),
        ),
    ];
    if let Some(password) = url.password() {
        admin.push(("PGPASSWORD".to_owned(), password.to_owned()));
    }
    if let Some((_, mode)) = url.query_pairs().find(|(name, _)| name == "sslmode") {
        admin.push(("PGSSLMODE".to_owned(), mode.into_owned()));
    }
    let psql = std::env::var("PROOFLINE_PRIVATE_TEST_PSQL")
        .ok()
        .filter(|path| !path.is_empty())
        .unwrap_or_else(|| "psql".to_owned());
    let suffix = Uuid::now_v7().simple().to_string();
    let fixture = Fixture {
        psql,
        admin,
        database: format!("CLI's catalog {suffix}"),
        reader: format!("cli_catalog_reader_{suffix}"),
        password: format!("pw-{suffix}"),
    };
    let admin_database = fixture.admin[3].1.clone();
    let created = fixture.admin_psql(
        &admin_database,
        &["-c", &format!("CREATE DATABASE \"{}\"", fixture.database)],
    );
    assert!(created.status.success(), "{}", text(&created.stderr));
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/postgres-catalog.sql");
    let loaded = fixture.admin_psql(
        &fixture.database,
        &[
            "-v",
            &format!("reader={}", fixture.reader),
            "-v",
            &format!("password={}", fixture.password),
            "-f",
            script.to_str().unwrap(),
        ],
    );
    assert!(loaded.status.success(), "{}", text(&loaded.stderr));
    Some(fixture)
}

#[tokio::test]
#[ignore = "needs PostgreSQL: set DATABASE_URL to a role that can create roles and databases, \
            and put psql on PATH or name it in PROOFLINE_PRIVATE_TEST_PSQL"]
async fn capture_reads_only_the_catalog_of_a_database_whose_rows_it_cannot_read() {
    let Some(fixture) = fixture() else {
        return;
    };
    let reader = fixture.reader_env();

    // The reader really cannot read the sentinel row.
    let denied = std::process::Command::new(&fixture.psql)
        .args(["-X", "-q", "-w", "-v", "ON_ERROR_STOP=1"])
        .args(["-c", "SELECT payload FROM synthetic_catalog.orders"])
        .envs(reader.iter().copied())
        .output()
        .unwrap();
    assert!(!denied.status.success());
    assert!(
        text(&denied.stderr).contains("permission denied for table orders"),
        "{}",
        text(&denied.stderr)
    );

    // The reader's own sessions send the accented name in LATIN1, which is not
    // UTF-8; the CLI below runs in that same environment.
    let listed = std::process::Command::new(&fixture.psql)
        .args(["-X", "-q", "-A", "-t", "-w", "-v", "ON_ERROR_STOP=1"])
        .args([
            "-c",
            "SELECT current_setting('client_encoding'), relname FROM pg_class \
             WHERE relname LIKE 'command_'",
        ])
        .envs(reader.iter().copied())
        .output()
        .unwrap();
    assert!(listed.status.success(), "{}", text(&listed.stderr));
    assert_eq!(listed.stdout, b"LATIN1|command\xe9\n");

    let directory = tempfile::tempdir().unwrap();
    let artifact = directory.path().join("snapshot.json");
    let (origin, received) = proofline(vec![(StatusCode::ACCEPTED, accepted(true))]).await;
    let captured = cli(
        None,
        &reader,
        &["postgres-catalog", "capture", "--psql", &fixture.psql],
    )
    .await;
    assert!(captured.status.success(), "{}", text(&captured.stderr));
    for subcommand in ["capture", "upload"] {
        let path = artifact.to_str().unwrap();
        let mut args = vec![
            "postgres-catalog",
            subcommand,
            "--psql",
            &fixture.psql,
            "--expect-database",
            "another catalog",
        ];
        if subcommand == "capture" {
            args.extend(["--output", path]);
        } else {
            args.extend(["--binding", BINDING, "--snapshot-out", path]);
        }
        let refused = cli(Some(&origin), &reader, &args).await;
        assert!(!refused.status.success());
        assert!(
            text(&refused.stderr).contains("database name does not match"),
            "{}",
            text(&refused.stderr)
        );
        assert!(refused.stdout.is_empty());
        assert!(!artifact.exists());
        assert!(received.lock().unwrap().is_empty());
    }
    let uploaded = cli(
        Some(&origin),
        &reader,
        &[
            "postgres-catalog",
            "upload",
            "--binding",
            BINDING,
            "--psql",
            &fixture.psql,
            "--expect-database",
            &fixture.database,
            "--snapshot-out",
            artifact.to_str().unwrap(),
        ],
    )
    .await;
    assert!(uploaded.status.success(), "{}", text(&uploaded.stderr));
    assert_eq!(text(&uploaded.stdout), format!("{UPLOAD}\n"));
    let body = received.lock().unwrap()[0].body.clone();
    assert_eq!(std::fs::read(&artifact).unwrap(), body);

    let outputs = [
        ("capture stdout", captured.stdout.clone()),
        ("capture stderr", captured.stderr),
        ("upload stdout", uploaded.stdout),
        ("upload stderr", uploaded.stderr),
        ("uploaded body", body.clone()),
    ];
    for (name, output) in &outputs {
        let output = text(output);
        for secret in [
            "sentinel-user-row-outside-catalog",
            "sentinel-index-expression",
            "sentinel-index-predicate",
            "sentinel-check-expression",
            fixture.password.as_str(),
        ] {
            assert!(!output.contains(secret), "{name} contains {secret}");
        }
    }

    let snapshot: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(snapshot["complete"], true);
    let table = |name: &str| {
        snapshot["tables"]
            .as_array()
            .unwrap()
            .iter()
            .find(|table| {
                table["schema_name"] == "synthetic_catalog" && table["table_name"] == name
            })
            .unwrap_or_else(|| panic!("{name} missing from {snapshot}"))
            .clone()
    };
    let orders = table("orders");
    // Row and byte counts are estimates, so only their presence is held.
    assert!(
        orders["estimated_rows"]
            .as_i64()
            .is_some_and(|rows| rows >= 1)
    );
    assert!(
        orders["estimated_bytes"]
            .as_i64()
            .is_some_and(|bytes| bytes > 0)
    );
    assert!(orders["indexes"].as_array().unwrap().iter().any(|index| {
        index["name"] == "expression_orders"
            && index["partial"] == true
            && index["columns"] == json!([null])
    }));
    assert!(
        orders["constraints"]
            .as_array()
            .unwrap()
            .iter()
            .any(|constraint| {
                constraint["name"] == "payload_check"
                    && constraint["kind"] == "c"
                    && constraint["columns"] == json!(["payload"])
            })
    );
    assert_eq!(table("timeline")["partitioned"], true);
    table("commandé");
}
