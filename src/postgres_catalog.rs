//! Captures a metadata-only snapshot of a PostgreSQL database's catalog in
//! customer CI and uploads it under the job's GitHub Actions or GitLab CI
//! identity.
//!
//! `psql` runs the fixed, read-only projection and connects through libpq's
//! own environment (`PGHOST`, `PGUSER`, `PGPASSWORD`, `PGSERVICE` and the
//! rest), so the database credential stays in the job. This command takes no
//! connection string, never passes a credential as an argument, and reads
//! `PGPASSWORD` only to redact it from psql's error output.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anyhow::{Context as _, bail};
use clap::{Args, Subcommand};
use reqwest::StatusCode;
use reqwest::header;
use secrecy::{ExposeSecret as _, SecretString};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt as _};
use tokio::time::Instant;
use uuid::Uuid;

use crate::api::{ApiError, Http};
use crate::gitlab_ci::{self, Refusal};
use crate::origin::Origin;
use crate::{github_actions, text};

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
const SNAPSHOT_KEYS: [&str; 5] = [
    "complete",
    "observed_at_ms",
    "connection_limits",
    "tables",
    "sequences",
];

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Print the catalog snapshot that `upload` sends, without sending it.
    Capture(CaptureArgs),
    /// Capture the catalog snapshot and upload it for a registered database.
    ///
    /// Runs only in a GitHub Actions job that grants `permissions: id-token:
    /// write`, or a GitLab CI job whose `PROOFLINE_ID_TOKEN` ID token names
    /// this origin's `/ci` audience: the job's identity authenticates the
    /// upload, so the pipeline stores no Proofline secret. Prints the upload
    /// ID that pins this snapshot. Retrying the same job returns the same ID.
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

/// The CI job identity that authenticates an upload.
#[derive(Debug)]
enum Identity {
    GitHubActions(github_actions::Issuer),
    GitLab(gitlab_ci::Issuer),
}

impl Identity {
    /// The job's identity: GitHub Actions' OIDC issuer when the job grants
    /// one, else GitLab CI's ID token when GitLab runs the job. Anything else
    /// is refused with what the job must declare.
    fn choose(
        origin: &Origin,
        github: Option<github_actions::Issuer>,
        gitlab: Option<Result<gitlab_ci::Issuer, Refusal>>,
    ) -> anyhow::Result<Self> {
        let entry = gitlab_ci::id_tokens_entry(origin);
        match (github, gitlab) {
            (Some(issuer), _) => Ok(Self::GitHubActions(issuer)),
            (None, Some(Ok(issuer))) => Ok(Self::GitLab(issuer)),
            (None, Some(Err(Refusal::Missing))) => bail!(
                "postgres-catalog upload authenticates with the GitLab CI job's ID token, \
                 and this job has no {}. Add {entry} to the job",
                gitlab_ci::ID_TOKEN
            ),
            (None, Some(Err(Refusal::OtherAudience))) => bail!(
                "postgres-catalog upload authenticates with the GitLab CI job's ID token, \
                 and {} is not signed for {}. Declare it as {entry}",
                gitlab_ci::ID_TOKEN,
                origin.join(["ci"])
            ),
            (None, None) => bail!(
                "postgres-catalog upload authenticates with the CI job's identity and found none. \
                 In GitHub Actions, grant the job `permissions: id-token: write`. \
                 In GitLab CI, add {entry} to the job"
            ),
        }
    }

    /// The bearer for the upload and the CI route that accepts it.
    async fn credential(&self, http: &Http) -> anyhow::Result<(SecretString, &'static str)> {
        match self {
            Self::GitHubActions(issuer) => Ok((issuer.token(http).await?, "github-actions")),
            Self::GitLab(issuer) => Ok((issuer.id_token().clone(), "gitlab")),
        }
    }
}

/// The upload route of `provider` for `binding`.
fn upload_url(origin: &Origin, provider: &str, binding: Uuid) -> url::Url {
    let mut url = origin.join(["api", "v1", "ci", provider, "postgres-catalog"]);
    url.query_pairs_mut()
        .append_pair("binding_id", &binding.to_string());
    url
}

pub(crate) async fn upload_command(http: Http, args: &UploadArgs) -> anyhow::Result<()> {
    let origin = http.origin();
    let identity = Identity::choose(
        origin,
        github_actions::Issuer::from_environment(),
        gitlab_ci::Issuer::from_variables(origin, gitlab_ci::variable),
    )?;
    let snapshot = capture(&args.psql).await?;
    if let Some(path) = &args.snapshot_out {
        write_snapshot(path, &snapshot).await?;
    }
    let accepted = upload(&http, &identity, args.binding, snapshot).await?;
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
/// The same deadline bounds the wait for psql's error output, which a process
/// psql leaves running can hold open after psql exits.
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
    let kept = Arc::new(Mutex::new(Vec::new()));
    let mut reader = tokio::spawn(read_capped(stderr, MAX_STDERR_BYTES, Arc::clone(&kept)));
    let deadline = Instant::now() + Duration::from_secs(args.timeout);
    let script = script(args.expect_database.is_some());
    let Ok(captured) =
        tokio::time::timeout_at(deadline, run(&mut child, stdin, stdout, &script)).await
    else {
        reader.abort();
        child.kill().await.context("could not stop psql")?;
        bail!(
            "psql did not finish the catalog capture within {} seconds and was stopped; \
             check that the database is reachable, or allow longer with --timeout",
            args.timeout
        );
    };
    let (status, output) = captured?;
    if status.success() {
        // The snapshot is complete and psql's error output is not needed. A
        // process psql left running, such as an SSH tunnel a wrapper started,
        // can hold that output open for as long as it lives, so the reader is
        // left to drain it in the background rather than awaited.
        drop(reader);
    } else {
        // The error output ends when every process holding it closes it, which
        // a process psql left running may never do: wait only until the
        // deadline, and report what was read by then.
        let complete = if let Ok(joined) = tokio::time::timeout_at(deadline, &mut reader).await {
            joined.context("could not read psql's error output")?;
            true
        } else {
            reader.abort();
            false
        };
        let stderr = std::mem::take(&mut *kept.lock().unwrap_or_else(PoisonError::into_inner));
        if stderr.len() >= MAX_STDERR_BYTES {
            bail!(
                "psql could not capture the catalog ({status}): \
                 psql stderr omitted because it reached the {MAX_STDERR_BYTES}-byte limit"
            );
        }
        let password = std::env::var("PGPASSWORD").unwrap_or_default();
        if complete {
            bail!(
                "psql could not capture the catalog ({status}):\n{}",
                redact(&stderr, &password).trim_end()
            );
        }
        bail!(
            "psql could not capture the catalog ({status}):\n{}\n\
             psql's error output is cut off: a process psql started still held it open \
             at the {}-second deadline",
            redact_cut_off(&stderr, &password).trim_end(),
            args.timeout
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

/// Reads all of `stream` and keeps its first `cap` bytes in `kept`, so a
/// writer is never blocked by a full pipe. `kept` holds what was read so far
/// even if the read is abandoned before the stream ends.
async fn read_capped(mut stream: impl AsyncRead + Unpin, cap: usize, kept: Arc<Mutex<Vec<u8>>>) {
    let mut buffer = [0_u8; 8192];
    while let Ok(read @ 1..) = stream.read(&mut buffer).await {
        let mut kept = kept.lock().unwrap_or_else(PoisonError::into_inner);
        let room = cap.saturating_sub(kept.len()).min(read);
        kept.extend_from_slice(buffer.get(..room).unwrap_or_default());
    }
}

/// psql's error output, safe for a terminal, with every occurrence of a
/// non-empty `password` replaced.
fn redact(stderr: &[u8], password: &str) -> String {
    let text = String::from_utf8_lossy(stderr);
    let text = if password.is_empty() {
        text.into_owned()
    } else {
        text.replace(password, "[redacted]")
    };
    text::terminal_safe(&text)
}

/// [`redact`] for error output cut off mid-write. Every byte of a whole copy
/// of `password` is hidden, also when copies overlap, and so is the start of
/// a copy that the cut ends. Each run of hidden bytes that holds a whole copy
/// becomes one `[redacted]`. A run that is only the cut start is removed. The
/// match is on bytes, so a cut inside a multibyte character is also found.
fn redact_cut_off(stderr: &[u8], password: &str) -> String {
    let password = password.as_bytes();
    if password.is_empty() {
        return redact(stderr, "");
    }
    let mut whole = vec![false; stderr.len()];
    for (start, window) in stderr.windows(password.len()).enumerate() {
        if window == password {
            for byte in whole.iter_mut().skip(start).take(password.len()) {
                *byte = true;
            }
        }
    }
    // The longest start of `password` that ends the output.
    let cut = (1..password.len())
        .rev()
        .find(|&end| {
            password
                .get(..end)
                .is_some_and(|start| stderr.ends_with(start))
        })
        .unwrap_or(0);
    let cut_from = stderr.len().saturating_sub(cut);
    let mut redacted = Vec::with_capacity(stderr.len());
    // `Some` inside a run of hidden bytes: whether the run holds a whole copy.
    let mut hidden: Option<bool> = None;
    for (index, (&byte, &in_whole)) in stderr.iter().zip(&whole).enumerate() {
        if in_whole || index >= cut_from {
            hidden = Some(hidden.unwrap_or(false) || in_whole);
            continue;
        }
        if hidden == Some(true) {
            redacted.extend_from_slice(b"[redacted]");
        }
        hidden = None;
        redacted.push(byte);
    }
    if hidden == Some(true) {
        redacted.extend_from_slice(b"[redacted]");
    }
    text::terminal_safe(&String::from_utf8_lossy(&redacted))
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
    identity: &Identity,
    binding: Uuid,
    snapshot: Vec<u8>,
) -> anyhow::Result<Accepted> {
    let (bearer, provider) = identity.credential(http).await?;
    let url = upload_url(http.origin(), provider, binding);
    let mut delay = 1;
    for attempt in 1..=UPLOAD_ATTEMPTS {
        let request = http
            .post(url.clone())
            .bearer_auth(bearer.expose_secret())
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
    use base64::Engine as _;
    use secrecy::{ExposeSecret as _, SecretString};
    use uuid::Uuid;

    use super::{
        Identity, MAX_SNAPSHOT_BYTES, redact, redact_cut_off, script, upload_url, validate,
    };
    use crate::github_actions;
    use crate::gitlab_ci::{self, Refusal};
    use crate::origin::Origin;

    /// An unsigned ID token whose claims name `audience`.
    fn id_token(audience: &str) -> String {
        let encode = |part: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(part);
        format!(
            "{}.{}.signature",
            encode("{}"),
            encode(&format!(r#"{{"aud":"{audience}"}}"#))
        )
    }

    fn gitlab_job(
        origin: &Origin,
        token: Option<String>,
    ) -> Option<Result<gitlab_ci::Issuer, Refusal>> {
        gitlab_ci::Issuer::from_variables(origin, |name| match name {
            "GITLAB_CI" => Some("true".to_owned()),
            gitlab_ci::ID_TOKEN => token.clone(),
            _ => None,
        })
    }

    fn github_job() -> github_actions::Issuer {
        github_actions::Issuer::new(
            url::Url::parse("https://token.actions.example/request").unwrap(),
            SecretString::from("request-token"),
        )
    }

    #[test]
    fn github_actions_uploads_to_its_route() {
        let origin = Origin::parse("https://app.proofline.sh").unwrap();
        let identity = Identity::choose(&origin, Some(github_job()), None).unwrap();
        assert!(matches!(identity, Identity::GitHubActions(_)));
        let binding = Uuid::nil();
        assert_eq!(
            upload_url(&origin, "github-actions", binding).as_str(),
            format!(
                "https://app.proofline.sh/api/v1/ci/github-actions/postgres-catalog?binding_id={binding}"
            )
        );
    }

    #[test]
    fn a_gitlab_job_uploads_with_its_id_token_to_a_self_managed_origin() {
        let origin = Origin::parse("https://proofline.acme.example").unwrap();
        let token = id_token("https://proofline.acme.example/ci");
        let identity =
            Identity::choose(&origin, None, gitlab_job(&origin, Some(token.clone()))).unwrap();
        let Identity::GitLab(issuer) = identity else {
            panic!("expected the GitLab issuer, got {identity:?}");
        };
        assert_eq!(issuer.id_token().expose_secret(), token);
        let binding = Uuid::from_u128(7);
        assert_eq!(
            upload_url(&origin, "gitlab", binding).as_str(),
            format!(
                "https://proofline.acme.example/api/v1/ci/gitlab/postgres-catalog?binding_id={binding}"
            )
        );
    }

    #[test]
    fn a_job_without_its_token_is_refused_with_what_each_provider_needs() {
        let origin = Origin::parse("https://proofline.acme.example").unwrap();
        let entry = "id_tokens: { PROOFLINE_ID_TOKEN: { aud: https://proofline.acme.example/ci } }";
        let refusal = |gitlab| {
            Identity::choose(&origin, None, gitlab)
                .unwrap_err()
                .to_string()
        };
        let outside = refusal(None);
        assert!(
            outside.contains("permissions: id-token: write"),
            "{outside}"
        );
        assert!(outside.contains(entry), "{outside}");
        let missing = refusal(gitlab_job(&origin, None));
        assert!(missing.contains("has no PROOFLINE_ID_TOKEN"), "{missing}");
        assert!(missing.contains(entry), "{missing}");
        let foreign_token = id_token("https://app.proofline.sh/ci");
        let other = refusal(gitlab_job(&origin, Some(foreign_token.clone())));
        assert!(
            other.contains("is not signed for https://proofline.acme.example/ci"),
            "{other}"
        );
        assert!(!other.contains(&foreign_token), "{other}");
        // GitHub Actions' issuer still wins when both are present.
        assert!(matches!(
            Identity::choose(&origin, Some(github_job()), gitlab_job(&origin, None)),
            Ok(Identity::GitHubActions(_))
        ));
    }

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
            redact(stderr, "hunter2"),
            "FATAL: password \"[redacted]\" for [redacted]\u{FFFD}[2J"
        );
        assert_eq!(redact(b"no password", ""), "no password");
    }

    #[test]
    fn cut_off_output_hides_every_whole_or_cut_copy_of_the_password() {
        // A write cut partway through the password: its start is removed.
        assert_eq!(
            redact_cut_off(b"FATAL: retrying with hunt", "hunter2"),
            "FATAL: retrying with "
        );
        assert_eq!(redact_cut_off(b"FATAL: h", "hunter2"), "FATAL: ");
        // Whole passwords are redacted, and other output is kept.
        assert_eq!(
            redact_cut_off(b"FATAL: hunter2", "hunter2"),
            "FATAL: [redacted]"
        );
        assert_eq!(
            redact_cut_off(b"hunter2 then hunte", "hunter2"),
            "[redacted] then "
        );
        assert_eq!(
            redact_cut_off(b"FATAL: hunter\n", "hunter2"),
            "FATAL: hunter\n"
        );
        assert_eq!(redact_cut_off(b"FATAL: x", ""), "FATAL: x");
        // Copies that overlap: after the first whole match, the start of a
        // second copy is left, and must not stay behind.
        assert_eq!(
            redact_cut_off(b"FATAL: abcabcabc", "abcabc"),
            "FATAL: [redacted]"
        );
        assert_eq!(
            redact_cut_off(b"FATAL: abcabcabcabc", "abcabc"),
            "FATAL: [redacted]"
        );
        // A cut copy that overlaps the last whole copy.
        assert_eq!(
            redact_cut_off(b"FATAL: abcabc", "abca"),
            "FATAL: [redacted]"
        );
        // Overlapping whole copies inside the output, and separate copies.
        assert_eq!(redact_cut_off(b"x ababa y", "aba"), "x [redacted] y");
        assert_eq!(
            redact_cut_off(b"hunter2 and hunter2 end", "hunter2"),
            "[redacted] and [redacted] end"
        );
        // A cut inside a multibyte character of the password.
        assert_eq!(redact_cut_off(b"FATAL: p\xC3", "p\u{e4}ss"), "FATAL: ");
        // The same terminal escaping as `redact`.
        assert_eq!(
            redact_cut_off(b"FATAL\x1b[2J hunter2", "hunter2"),
            redact(b"FATAL\x1b[2J hunter2", "hunter2")
        );
    }

    #[test]
    fn only_one_projection_object_is_accepted() {
        let document =
            br#"{"tables": [], "sequences": [], "complete": true, "observed_at_ms": 1, "connection_limits": null}"#;
        let mut line = document.to_vec();
        line.push(b'\n');
        assert_eq!(validate(line).unwrap(), document);
        for refused in [
            &b"[]\n"[..],
            b"",
            br#"{"tables": [], "complete": true, "observed_at_ms": 1, "connection_limits": null}"#,
            br#"{"tables": [], "sequences": [], "complete": true, "observed_at_ms": 1}"#,
            br#"{"tables": [], "sequences": [], "complete": true, "observed_at_ms": 1, "connection_limits": null, "definition": "x"}"#,
            br#"{"tables": [], "sequences": [], "complete": true, "observed_at_ms": 1, "connection_limits": null}
{}"#,
        ] {
            assert!(validate(refused.to_vec()).is_err(), "{refused:?}");
        }
        let mut large =
            br#"{"tables": [], "sequences": [], "complete": true, "observed_at_ms": 1, "connection_limits": ""#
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
