//! Captures a metadata-only snapshot of a PostgreSQL database's catalog in
//! customer CI and uploads it under the job's GitHub Actions identity.
//!
//! `psql` runs the fixed, read-only projection and connects through libpq's
//! own environment (`PGHOST`, `PGUSER`, `PGPASSWORD`, `PGSERVICE` and the
//! rest), so the database credential stays in the job. This command takes no
//! connection string, never passes a credential as an argument, and reads
//! `PGPASSWORD` only to redact it from psql's error output.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context as _, bail};
use clap::{Args, Subcommand};
use reqwest::StatusCode;
use reqwest::header;
use secrecy::ExposeSecret as _;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt as _};
use uuid::Uuid;

use crate::api::{ApiError, Http};
use crate::github_actions::Issuer;
use crate::text::terminal_safe;

/// The fixed catalog projection the server evaluates. The server checks that
/// this copy matches its own byte for byte.
const CAPTURE_SQL: &str = include_str!("postgres_catalog/capture.sql");
/// The largest snapshot Proofline accepts.
const MAX_SNAPSHOT_BYTES: usize = 4_000_000;
/// The most of psql's standard error kept for a failure message.
const MAX_STDERR_BYTES: usize = 16 * 1024;
const UPLOAD_ATTEMPTS: u32 = 4;
const MAX_RETRY_AFTER: u64 = 60;
/// How long psql may take by default to connect and run the projection: the
/// 120-second statement timeout plus a minute to connect.
const DEFAULT_TIMEOUT_SECONDS: u64 = 180;
/// The longest deadline `--timeout` accepts.
const MAX_TIMEOUT_SECONDS: u64 = 600;
/// The top-level members of the projection, and no others.
const SNAPSHOT_KEYS: [&str; 4] = ["complete", "observed_at_ms", "connection_limits", "tables"];

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Print the catalog snapshot that `upload` sends, without sending it.
    Capture(CaptureArgs),
    /// Capture the catalog snapshot and upload it for a registered database.
    ///
    /// Runs only in a GitHub Actions job that grants `permissions: id-token:
    /// write`: the job's OIDC identity authenticates the upload, so the
    /// workflow stores no Proofline secret. Prints the upload ID that pins
    /// this snapshot. Retrying the same job attempt returns the same ID.
    Upload(UploadArgs),
}

#[derive(Debug, Args)]
pub(crate) struct CaptureArgs {
    /// Write the snapshot to FILE instead of standard output.
    #[arg(long, value_name = "FILE")]
    output: Option<PathBuf>,
    #[command(flatten)]
    psql: PsqlArgs,
}

#[derive(Debug, Args)]
pub(crate) struct UploadArgs {
    /// The database binding ID that Proofline registered for this database.
    #[arg(long = "binding", value_name = "UUID")]
    binding: Uuid,
    /// Also write the uploaded snapshot to FILE, such as a CI artifact.
    #[arg(long, value_name = "FILE")]
    snapshot_out: Option<PathBuf>,
    /// Print Proofline's JSON response instead of the upload ID.
    #[arg(long)]
    json: bool,
    #[command(flatten)]
    psql: PsqlArgs,
}

#[derive(Debug, Args)]
struct PsqlArgs {
    /// Require the connected database name to match NAME before capturing.
    #[arg(long, value_name = "NAME")]
    expect_database: Option<String>,
    /// The psql program. It connects with the standard libpq environment
    /// variables, such as `PGHOST`, `PGUSER`, `PGPASSWORD` and `PGSERVICE`.
    #[arg(long, value_name = "PATH", default_value = "psql")]
    psql: PathBuf,
    /// Stop psql if connecting and capturing take longer than SECONDS, at
    /// most 600. The default leaves a minute to connect before the query's
    /// two-minute statement timeout.
    #[arg(
        long,
        value_name = "SECONDS",
        default_value_t = DEFAULT_TIMEOUT_SECONDS,
        value_parser = clap::value_parser!(u64).range(1..=MAX_TIMEOUT_SECONDS),
    )]
    timeout: u64,
}

/// Proofline's receipt for an accepted snapshot. `upload_id` pins it.
#[derive(Debug, Serialize, Deserialize)]
struct Accepted {
    binding_id: Uuid,
    upload_id: Uuid,
    observed_at_ms: i64,
    created: bool,
}

/// The psql input: the projection in one read-only, repeatable-read
/// transaction, with system objects resolved from `pg_catalog` first. The
/// session sends UTF-8 whatever client encoding libpq's environment or service
/// chose, so identifiers in another encoding reach the snapshot intact.
///
/// `search_path` and `statement_timeout` are `SET LOCAL` inside the
/// transaction. Behind a transaction-mode pooler a session-level `SET` lands
/// on whichever server connection serves it: it would outlive this capture
/// for that connection's other clients, and the projection could run on a
/// connection that never received it. `client_encoding` stays session-level
/// and first, because psql must decode every later result, including an
/// error from `BEGIN`, as UTF-8; it is a startup parameter that poolers track
/// for each client rather than leave on the server connection.
fn script(check_database: bool) -> String {
    // psql quotes its variable as a SQL literal. Cast the database name to
    // text to compare the entire input, including names longer than NAMEDATALEN.
    let guard = if check_database {
        r#"SELECT current_database()::text COLLATE "C" <> :'expected_database' AS wrong_database \gset
\if :wrong_database
\echo database_name_mismatch
\quit
\endif
"#
    } else {
        ""
    };
    format!(
        "SET client_encoding = 'UTF8';\n\
         BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY;\n\
         SET LOCAL search_path = pg_catalog;\n\
         SET LOCAL statement_timeout = '120s';\n\
         {guard}{CAPTURE_SQL}\
         COMMIT;\n"
    )
}

pub(crate) async fn capture_command(args: &CaptureArgs) -> anyhow::Result<()> {
    let snapshot = capture(&args.psql).await?;
    if let Some(path) = &args.output {
        return write_snapshot(path, &snapshot).await;
    }
    let mut stdout = tokio::io::stdout();
    stdout.write_all(&snapshot).await?;
    stdout.write_all(b"\n").await?;
    stdout.flush().await?;
    Ok(())
}

pub(crate) async fn upload_command(http: Http, args: &UploadArgs) -> anyhow::Result<()> {
    let Some(issuer) = Issuer::from_environment() else {
        bail!(
            "postgres-catalog upload authenticates with the GitHub Actions job's OIDC identity, \
             and ACTIONS_ID_TOKEN_REQUEST_URL and ACTIONS_ID_TOKEN_REQUEST_TOKEN are not set. \
             Run it in a GitHub Actions job that grants `permissions: id-token: write`"
        );
    };
    let snapshot = capture(&args.psql).await?;
    if let Some(path) = &args.snapshot_out {
        write_snapshot(path, &snapshot).await?;
    }
    let accepted = upload(&http, &issuer, args.binding, snapshot).await?;
    let mut stdout = std::io::stdout().lock();
    if args.json {
        serde_json::to_writer(&mut stdout, &accepted)?;
        writeln!(stdout)?;
    } else {
        writeln!(stdout, "{}", accepted.upload_id)?;
        let outcome = if accepted.created {
            "Proofline accepted"
        } else {
            "Proofline already had"
        };
        eprintln!(
            "{outcome} the catalog snapshot for binding {} as upload {}",
            accepted.binding_id, accepted.upload_id
        );
    }
    Ok(())
}

async fn write_snapshot(path: &Path, snapshot: &[u8]) -> anyhow::Result<()> {
    tokio::fs::write(path, snapshot)
        .await
        .with_context(|| format!("could not write the snapshot to {}", path.display()))
}

/// Runs the projection through `psql` and returns the snapshot document's
/// bytes as psql printed them, without the line ending. psql that has not
/// finished by the deadline, such as one still waiting to connect, is stopped.
async fn capture(args: &PsqlArgs) -> anyhow::Result<Vec<u8>> {
    let psql = &args.psql;
    let mut command = tokio::process::Command::new(psql);
    if let Some(expected) = &args.expect_database {
        command
            .arg("-v")
            .arg(format!("expected_database={expected}"));
    }
    let mut child = command
        // No psqlrc, no prompts or tags, unaligned tuples only, never ask for
        // a password, stop at the first error, and read the script from stdin.
        .args([
            "-X",
            "-q",
            "-A",
            "-t",
            "-w",
            "-v",
            "ON_ERROR_STOP=1",
            "-f",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| {
            format!(
                "could not run {}: install the PostgreSQL client or name psql with --psql",
                psql.display()
            )
        })?;
    let (Some(stdin), Some(stdout), Some(stderr)) =
        (child.stdin.take(), child.stdout.take(), child.stderr.take())
    else {
        bail!("psql started without its standard streams");
    };
    let password = std::env::var("PGPASSWORD").unwrap_or_default();
    // Read enough lookahead past `MAX_STDERR_BYTES` to match any password or
    // multi-byte UTF-8 sequence that starts before the cap.
    let stderr = tokio::spawn(read_capped(
        stderr,
        MAX_STDERR_BYTES.saturating_add(password.len().max(3)),
    ));
    let deadline = Duration::from_secs(args.timeout);
    let script = script(args.expect_database.is_some());
    let Ok(captured) =
        tokio::time::timeout(deadline, run(&mut child, stdin, stdout, &script)).await
    else {
        stderr.abort();
        child.kill().await.context("could not stop psql")?;
        bail!(
            "psql did not finish the catalog capture within {} seconds and was stopped; \
             check that the database is reachable, or allow longer with --timeout",
            args.timeout
        );
    };
    let (status, output) = captured?;
    let stderr = stderr.await.context("could not read psql's error output")?;
    if !status.success() {
        bail!(
            "psql could not capture the catalog ({status}):\n{}",
            redact_capped(&stderr, &password, MAX_STDERR_BYTES).trim_end()
        );
    }
    if args.expect_database.is_some() && output == b"database_name_mismatch\n" {
        bail!("the connected database name does not match --expect-database");
    }
    validate(output)
}

/// Feeds psql the script, reads its output and waits for it to exit.
async fn run(
    child: &mut tokio::process::Child,
    mut stdin: tokio::process::ChildStdin,
    stdout: tokio::process::ChildStdout,
    script: &str,
) -> anyhow::Result<(std::process::ExitStatus, Vec<u8>)> {
    let write = async move {
        // psql that exits early, such as on a refused connection, closes its
        // input; its exit status and error output report why.
        let _ = stdin.write_all(script.as_bytes()).await;
    };
    // One document line and its line ending.
    let limit = MAX_SNAPSHOT_BYTES + 1;
    let read = async move {
        let mut bytes = Vec::new();
        stdout
            .take(u64::try_from(limit)? + 1)
            .read_to_end(&mut bytes)
            .await
            .context("could not read psql's output")?;
        anyhow::Ok(bytes)
    };
    let ((), output) = tokio::join!(write, read);
    let output = output?;
    if output.len() > limit {
        child.kill().await.context("could not stop psql")?;
        bail!(
            "the catalog snapshot is larger than {MAX_SNAPSHOT_BYTES} bytes, which Proofline does not accept"
        );
    }
    let status = child.wait().await.context("could not wait for psql")?;
    Ok((status, output))
}

/// Reads all of `stream` and keeps its first `cap` bytes, so a writer is
/// never blocked by a full pipe.
async fn read_capped(mut stream: impl AsyncRead + Unpin, cap: usize) -> Vec<u8> {
    let mut kept = Vec::new();
    let mut buffer = [0_u8; 8192];
    while let Ok(read @ 1..) = stream.read(&mut buffer).await {
        let room = cap.saturating_sub(kept.len()).min(read);
        kept.extend_from_slice(buffer.get(..room).unwrap_or_default());
    }
    kept
}

/// `psql`'s error output, safe for a terminal, capped at `cap` bytes after
/// replacing every non-empty `password` occurrence that starts before `cap`.
fn redact_capped(stderr: &[u8], password: &str, cap: usize) -> String {
    let text = String::from_utf8_lossy(stderr);
    let limit = text.floor_char_boundary(cap);
    if password.is_empty() {
        return terminal_safe(text.get(..limit).unwrap_or_default());
    }
    let mut redacted = String::with_capacity(limit);
    let mut cursor = 0;
    while cursor < limit {
        match text.get(cursor..).and_then(|rest| rest.find(password)) {
            Some(offset) if cursor + offset < limit => {
                let start = cursor + offset;
                redacted.push_str(text.get(cursor..start).unwrap_or_default());
                redacted.push_str("[redacted]");
                cursor = start + password.len();
            }
            _ => {
                redacted.push_str(text.get(cursor..limit).unwrap_or_default());
                break;
            }
        }
    }
    terminal_safe(&redacted)
}

/// The snapshot document from psql's output: one JSON object line with
/// exactly the projection's top-level members.
fn validate(mut output: Vec<u8>) -> anyhow::Result<Vec<u8>> {
    if output.last() == Some(&b'\n') {
        output.pop();
    }
    if output.len() > MAX_SNAPSHOT_BYTES {
        bail!(
            "the catalog snapshot is larger than {MAX_SNAPSHOT_BYTES} bytes, which Proofline does not accept"
        );
    }
    let refused = "psql did not print one catalog snapshot object; the projection may not have run";
    if output.contains(&b'\n') {
        bail!(refused);
    }
    let document: serde_json::Map<String, serde_json::Value> =
        serde_json::from_slice(&output).context(refused)?;
    let mut keys: Vec<&str> = document.keys().map(String::as_str).collect();
    keys.sort_unstable();
    let mut expected = SNAPSHOT_KEYS;
    expected.sort_unstable();
    if keys != expected {
        bail!(refused);
    }
    Ok(output)
}

/// Sends the snapshot, retrying a transport failure, HTTP 429 or a 5xx with
/// the same body. Proofline keeps one upload per job attempt, so a retry
/// returns the first upload's ID.
async fn upload(
    http: &Http,
    issuer: &Issuer,
    binding: Uuid,
    snapshot: Vec<u8>,
) -> anyhow::Result<Accepted> {
    let identity = issuer.token(http).await?;
    let mut url = http
        .origin()
        .join(["api", "v1", "ci", "github-actions", "postgres-catalog"]);
    url.query_pairs_mut()
        .append_pair("binding_id", &binding.to_string());
    let mut delay = 1;
    for attempt in 1..=UPLOAD_ATTEMPTS {
        let request = http
            .post(url.clone())
            .bearer_auth(identity.expose_secret())
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json")
            .body(snapshot.clone());
        let (error, retry_after) = match http.send(request).await {
            Ok((reply, _)) if matches!(reply.status, StatusCode::OK | StatusCode::ACCEPTED) => {
                let accepted: Accepted = serde_json::from_slice(&reply.body)
                    .map_err(|_| http.protocol("the catalog upload response is malformed"))?;
                if accepted.binding_id != binding {
                    return Err(http
                        .protocol(format!(
                            "the catalog upload response names binding {}, not {binding}",
                            accepted.binding_id
                        ))
                        .into());
                }
                return Ok(accepted);
            }
            Ok((reply, retry_after)) => {
                let error = http.problem(&reply);
                let retry_after = (reply.status == StatusCode::TOO_MANY_REQUESTS
                    || error.transient())
                .then_some(retry_after);
                (error, retry_after)
            }
            Err(error) if error.transient() => (error, Some(None)),
            Err(error) => (error, None),
        };
        let wait = retry_after.map(|after| after.unwrap_or(delay));
        match wait {
            Some(wait) if attempt < UPLOAD_ATTEMPTS && wait <= MAX_RETRY_AFTER => {
                tokio::time::sleep(Duration::from_secs(wait)).await;
                delay = (delay * 2).min(MAX_RETRY_AFTER);
            }
            _ => return Err(error.into()),
        }
    }
    Err(ApiError::Protocol {
        origin: http.origin().to_string(),
        reason: "the retry budget ended without a response".into(),
    }
    .into())
}

#[cfg(test)]
mod tests {
    use super::{MAX_SNAPSHOT_BYTES, MAX_STDERR_BYTES, redact_capped, script, validate};

    #[test]
    fn script_runs_the_projection_in_one_read_only_transaction() {
        const PREAMBLE: &str = "SET client_encoding = 'UTF8';\n\
             BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY;\n\
             SET LOCAL search_path = pg_catalog;\nSET LOCAL statement_timeout = '120s';\n";
        for check_database in [false, true] {
            let script = script(check_database);
            let body = script.strip_prefix(PREAMBLE).expect("the fixed preamble");
            // The database-name guard runs inside the transaction, before the projection.
            assert_eq!(
                body.starts_with("SELECT current_database()"),
                check_database
            );
            assert!(body.ends_with(";\nCOMMIT;\n"));
            // Neither setting is ever sent at session level.
            for line in script.lines() {
                let line = line.trim_start().to_ascii_lowercase();
                assert!(
                    !line.starts_with("set search_path")
                        && !line.starts_with("set statement_timeout"),
                    "{line}"
                );
            }
        }
    }

    #[test]
    fn redaction_replaces_every_occurrence_of_the_password() {
        let stderr = b"FATAL: password \"hunter2\" for hunter2\x1b[2J";
        assert_eq!(
            redact_capped(stderr, "hunter2", MAX_STDERR_BYTES),
            "FATAL: password \"[redacted]\" for [redacted]\u{FFFD}[2J"
        );
        assert_eq!(
            redact_capped(b"no password", "", MAX_STDERR_BYTES),
            "no password"
        );
    }

    #[test]
    fn redaction_never_leaks_a_password_split_across_the_truncation_window() {
        let password = "SuperSecretDbPassword!";
        let cap = 32;
        // Sweep every start offset from 0 through cap + 4, including offsets
        // inside [cap - 2 * len + 1 .. cap - len] where truncating before
        // redacting previously sliced the password in half.
        for start in 0..=(cap + 4) {
            let mut stream = vec![b'x'; start];
            stream.extend_from_slice(password.as_bytes());
            stream.extend_from_slice(&[b'y'; 40]);
            let read_limit = cap + password.len().max(3);
            let kept = stream
                .get(..read_limit.min(stream.len()))
                .unwrap_or(&stream);
            let output = redact_capped(kept, password, cap);
            assert!(
                !output.contains("Super")
                    && !output.contains("Secret")
                    && !output.contains("Password"),
                "leaked at start={start}: {output:?}"
            );
            if start < cap {
                assert!(
                    output.contains("[redacted]"),
                    "missing redaction at start={start}: {output:?}"
                );
            } else {
                assert_eq!(output, "x".repeat(cap));
            }
        }
        // Adjacent overlapping matches crossing the cap also leave no fragment.
        assert_eq!(
            redact_capped(b"xabaaba_", "aba", 5),
            "x[redacted][redacted]"
        );
        // A password longer than the cap still preserves non-secret diagnostics.
        assert_eq!(
            redact_capped(b"FATAL: connection refused\n", &"p".repeat(64), 25),
            "FATAL: connection refused"
        );
    }

    #[test]
    fn only_one_projection_object_is_accepted() {
        let document =
            br#"{"tables": [], "complete": true, "observed_at_ms": 1, "connection_limits": null}"#;
        let mut line = document.to_vec();
        line.push(b'\n');
        assert_eq!(validate(line).unwrap(), document);
        for refused in [
            &b"[]\n"[..],
            b"",
            br#"{"tables": [], "complete": true, "observed_at_ms": 1}"#,
            br#"{"tables": [], "complete": true, "observed_at_ms": 1, "connection_limits": null, "definition": "x"}"#,
            br#"{"tables": [], "complete": true, "observed_at_ms": 1, "connection_limits": null}
{}"#,
        ] {
            assert!(validate(refused.to_vec()).is_err(), "{refused:?}");
        }
        let mut large =
            br#"{"tables": [], "complete": true, "observed_at_ms": 1, "connection_limits": ""#
                .to_vec();
        large.resize(MAX_SNAPSHOT_BYTES, b'x');
        large.extend_from_slice(b"\"}");
        assert!(
            validate(large)
                .unwrap_err()
                .to_string()
                .contains("larger than")
        );
    }
}
