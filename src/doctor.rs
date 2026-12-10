//! `proofline doctor`: checks the checkout's `.proofline.yaml` through the
//! repository's API v2 configuration validation route before it is pushed, and
//! with `--status` lists the organization's setup gaps from the API v2 status
//! read.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt as _;
use uuid::Uuid;

use crate::{
    RepositoryArgs, Verdict,
    api::{ApiError, FileValidation, Http},
    connected_repository, credentials,
    origin::Origin,
    style::{Sgr, Style},
    text::terminal_safe,
};

/// The file names the server reads, in its order.
const FILES: [&str; 2] = [".proofline.yaml", ".proofline.yml"];

/// Maximum bytes accepted for a repository configuration blob.
const MAX_FILE_BYTES: usize = 64 * 1024;
const NOT_REGULAR: &str = "configuration entry must be a regular file";
const TOO_LARGE: &str = "configuration exceeds the 64 KiB file limit";

/// The sign-in that adds `org:read` to the CLI's default scopes.
const LOGIN: &str = "proofline login --add-scope org:read";

// Each field is an independent command-line switch; together they are the
// command's surface, so the flag count is expected rather than accidental.
#[expect(clippy::struct_excessive_bools)]
#[derive(Debug, clap::Args)]
pub(crate) struct DoctorArgs {
    #[command(flatten)]
    pub repository: RepositoryArgs,
    /// Print the diagnostics as one JSON object.
    #[arg(long)]
    pub json: bool,
    /// List the organization's setup gaps instead of checking the checkout.
    #[arg(long, conflicts_with = "repo")]
    pub status: bool,
    /// Audit the credential the CLI would use: its source, scopes and file permissions.
    #[arg(long, conflicts_with_all = ["repo", "status"])]
    pub credentials: bool,
    /// With `--credentials`, exit 1 when the audit has any warning.
    #[arg(long, requires = "credentials")]
    pub strict: bool,
}

/// One error or notice as the validate route returns it.
#[derive(Debug, Deserialize)]
struct Located {
    key: String,
    reason: String,
    line: Option<u64>,
}

/// The route's answer: a valid file's status and notices, or the
/// `invalid_configuration` problem, which lists errors and whose `status` is
/// its HTTP status, not a file status.
#[derive(Debug, Deserialize)]
struct Validation {
    status: Option<serde_json::Value>,
    #[serde(default)]
    errors: Vec<Located>,
    #[serde(default)]
    notices: Vec<Located>,
}

/// One diagnostic in the stable `--json` list.
#[derive(Debug, Serialize, PartialEq, Eq)]
struct Diagnostic {
    file: String,
    line: Option<u64>,
    key: String,
    message: String,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
struct Report {
    /// The checked file, or null when the checkout has none.
    file: Option<String>,
    /// `VALID`, `INVALID` or `ABSENT`, as the server names them.
    status: String,
    errors: Vec<Diagnostic>,
    notices: Vec<Diagnostic>,
}

/// The configuration file at the checkout's root. Both names at once is
/// the server's own refusal, so it is reported rather than choosing one.
enum Found {
    None,
    One(&'static str, String),
    Invalid(&'static str, &'static str),
}

fn checkout_root(start: &Path) -> anyhow::Result<PathBuf> {
    start
        .ancestors()
        .find(|directory| directory.join(".git").exists())
        .map(Path::to_path_buf)
        .context("doctor runs in a Git checkout; no .git was found here or above")
}

fn regular(metadata: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return false;
        }
    }
    metadata.is_file()
}

async fn find(root: &Path) -> anyhow::Result<Found> {
    let mut entry = None;
    for name in FILES {
        match tokio::fs::symlink_metadata(root.join(name)).await {
            Ok(metadata) => {
                if entry.is_some() {
                    return Ok(Found::Invalid(
                        FILES[0],
                        "both .proofline.yaml and .proofline.yml exist; keep one configuration file",
                    ));
                }
                entry = Some((name, metadata));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).with_context(|| format!("could not inspect {name}")),
        }
    }
    let Some((name, metadata)) = entry else {
        return Ok(Found::None);
    };
    if !regular(&metadata) {
        return Ok(Found::Invalid(name, NOT_REGULAR));
    }

    // The entry can change between discovery and open. Check the opened file
    // before reading and bound the read even if the file grows.
    let mut options = tokio::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use rustix::fs::OFlags;
        options.custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32);
    }
    #[cfg(windows)]
    options.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
    let file = options
        .open(root.join(name))
        .await
        .with_context(|| format!("could not open {name}"))?;
    let metadata = file
        .metadata()
        .await
        .with_context(|| format!("could not inspect {name}"))?;
    if !regular(&metadata) {
        return Ok(Found::Invalid(name, NOT_REGULAR));
    }
    if metadata.len() > MAX_FILE_BYTES as u64 {
        return Ok(Found::Invalid(name, TOO_LARGE));
    }
    let mut bytes = Vec::new();
    file.take(MAX_FILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .await
        .with_context(|| format!("could not read {name}"))?;
    if bytes.len() > MAX_FILE_BYTES {
        return Ok(Found::Invalid(name, TOO_LARGE));
    }
    Ok(String::from_utf8(bytes).map_or(
        Found::Invalid(name, "configuration must be UTF-8 text"),
        |yaml| Found::One(name, yaml),
    ))
}

fn diagnostics(file: &str, located: Vec<Located>) -> Vec<Diagnostic> {
    located
        .into_iter()
        .map(|item| Diagnostic {
            file: file.to_owned(),
            line: item.line,
            key: item.key,
            message: item.reason,
        })
        .collect()
}

/// The report for the server's answer. A 422 refusal is `INVALID` even
/// without a located error; a 200 counts only when it says `VALID`, so an
/// answer this CLI cannot read never passes as a checked file.
fn report(file: &str, validation: FileValidation) -> anyhow::Result<Report> {
    let (refused, raw) = match validation {
        FileValidation::Refused(raw) => (true, raw),
        FileValidation::Answered(raw) => (false, raw),
    };
    let validation = serde_json::from_value::<Validation>(raw)
        .context("Proofline sent a validation this CLI cannot read")?;
    let status = if refused {
        "INVALID"
    } else if validation
        .status
        .as_ref()
        .and_then(serde_json::Value::as_str)
        == Some("VALID")
        && validation.errors.is_empty()
    {
        "VALID"
    } else {
        anyhow::bail!(
            "Proofline answered the validation of {file} without a VALID status; the file was not checked"
        )
    };
    Ok(Report {
        file: Some(file.to_owned()),
        status: status.to_owned(),
        errors: diagnostics(file, validation.errors),
        notices: diagnostics(file, validation.notices),
    })
}

/// `FILE:LINE: KEY: MESSAGE`, dropping the line or key the server did not name.
fn line(diagnostic: &Diagnostic, notice: bool, style: Style) -> String {
    let location = diagnostic.line.map_or_else(
        || format!("{}:", diagnostic.file),
        |line| format!("{}:{line}:", diagnostic.file),
    );
    let mut text = if notice {
        format!(
            "{} {} ",
            terminal_safe(&location),
            style.paint(Sgr::Yellow, "notice:")
        )
    } else {
        format!("{} ", style.paint(Sgr::BoldRed, &terminal_safe(&location)))
    };
    if !diagnostic.key.is_empty() {
        text.push_str(&terminal_safe(&diagnostic.key));
        text.push_str(": ");
    }
    text.push_str(&terminal_safe(&diagnostic.message));
    text
}

fn print(report: &Report, json: bool, style: Style) -> anyhow::Result<Verdict> {
    let invalid = report.status == "INVALID" || !report.errors.is_empty();
    let mut stdout = std::io::stdout().lock();
    if json {
        writeln!(stdout, "{}", serde_json::to_string(report)?)?;
    } else if let Some(file) = &report.file {
        for error in &report.errors {
            writeln!(stdout, "{}", line(error, false, style))?;
        }
        for notice in &report.notices {
            writeln!(stdout, "{}", line(notice, true, style))?;
        }
        if report.errors.is_empty() {
            if invalid {
                writeln!(
                    stdout,
                    "{} {file} without naming an invalid key.",
                    style.paint(Sgr::BoldRed, "Proofline refused")
                )?;
            } else {
                writeln!(stdout, "{file} has no invalid keys.")?;
            }
        }
    } else {
        writeln!(
            stdout,
            "No .proofline.yaml or .proofline.yml in this checkout, so the CLI checked nothing and sent nothing. A pull request's review reads the file at its merge base, which can still have one."
        )?;
    }
    Ok(if invalid {
        Verdict::Blocked
    } else {
        Verdict::Done
    })
}

pub(crate) async fn run(
    http: Http,
    token: Option<SecretString>,
    org: Option<Uuid>,
    args: &DoctorArgs,
    style: Style,
) -> anyhow::Result<Verdict> {
    if args.credentials {
        return credentials_report(http.origin(), token, org, args.json, args.strict).await;
    }
    if args.status {
        return status(http.origin().clone(), token, org, args.json).await;
    }
    let root = checkout_root(&std::env::current_dir()?)?;
    let (file, yaml) = match find(&root).await? {
        Found::None => {
            let absent = Report {
                file: None,
                status: "ABSENT".to_owned(),
                errors: Vec::new(),
                notices: Vec::new(),
            };
            return print(&absent, args.json, style);
        }
        Found::Invalid(name, message) => {
            let invalid = Report {
                file: Some(name.to_owned()),
                status: "INVALID".to_owned(),
                errors: vec![Diagnostic {
                    file: name.to_owned(),
                    line: None,
                    key: String::new(),
                    message: message.to_owned(),
                }],
                notices: Vec::new(),
            };
            return print(&invalid, args.json, style);
        }
        Found::One(file, yaml) => (file, yaml),
    };
    let api = crate::connect(http, token, org).await?;
    // A repository ID needs no lookup, so the validation is the only request.
    let id = args
        .repository
        .repo
        .as_deref()
        .and_then(|repo| Uuid::parse_str(repo).ok());
    let (name, repository) = match id {
        Some(id) => (id.to_string(), id),
        None => connected_repository(&api, &args.repository).await?,
    };
    let segments = crate::config::bound_route(
        "doctor",
        "repository",
        "POST",
        &[
            ("org_id", &api.organization_id().to_string()),
            ("repo_id", &repository.to_string()),
        ],
    )?;
    let validation = match api.validate_repository_file(&segments, &yaml).await {
        Ok(validation) => validation,
        Err(ApiError::Problem {
            status: status @ (401 | 403),
            detail,
            code,
            ..
        }) if code.as_deref() != Some("private_beta_required") => {
            return Err(crate::hint_only(
                format!(
                    "Proofline refused to validate {name}'s configuration (HTTP {status}): {detail}. `proofline doctor` needs the org:read scope and GitHub write access to the repository"
                ),
                format!("to add the scope, run `{LOGIN}`"),
            ));
        }
        Err(error) => return Err(error.into()),
    };
    print(&report(file, validation)?, args.json, style)
}

/// Print the setup gaps `GET /v2/orgs/{org_id}/status` returns, or with
/// `json` the response as the server sent it. The read is the one API v2
/// request its generated binding names, sent once, so a refusal or an outage
/// is reported as it came back.
async fn status(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    json: bool,
) -> anyhow::Result<Verdict> {
    // A stored sign-in selects its own organization, so its commands need no --org.
    let stored = token.is_none();
    // Each printed command names the selected service, so it reaches the same
    // one when copied into the same shell.
    let service = crate::setup::command_prefix(Some(&origin), None);
    let selected = origin.clone();
    let (org, answer) = crate::config::organization_request(
        origin,
        token,
        org,
        "doctor --status",
        "organization",
        &[],
        &[],
        None,
        None,
    )
    .await?;
    let status = match answer {
        Ok(status) => status,
        Err(ApiError::Problem {
            status: status @ (401 | 403),
            detail,
            code,
            ..
        }) if code.as_deref() != Some("private_beta_required") => anyhow::bail!(
            "Proofline refused the setup status (HTTP {status}): {detail}. `proofline doctor --status` needs the org:read scope on a sign-in that reaches every repository. With your setup sign-in, run `{service}setup status --org {org}`, or add `--json` for the recorded blocker details."
        ),
        Err(error) => return Err(error.into()),
    };
    if json {
        return crate::tools::json(&status);
    }
    let gaps = status
        .get("gaps")
        .context("Proofline sent a setup status without a gap list")?;
    let mut stdout = std::io::stdout().lock();
    if gaps.as_array().is_some_and(Vec::is_empty) {
        writeln!(
            stdout,
            "No setup gaps were reported. This view does not show waits such as the GitHub repository import. Run `{service}setup status --org {org}` for details."
        )?;
    } else {
        let layout = crate::setup::Layout::for_stdout();
        let prefix = crate::setup::command_prefix(Some(&selected), (!stored).then_some(org));
        for line in crate::setup::gap_list_lines(gaps, &prefix, layout)? {
            writeln!(stdout, "{line}")?;
        }
        if let Some(url) = status["github_repository_access_url"].as_str() {
            if layout == crate::setup::Layout::Blocks {
                writeln!(stdout)?;
            }
            writeln!(
                stdout,
                "Manage GitHub access at {}",
                crate::text::one_line(url)
            )?;
        }
        // These gap sentences send the reader to the recorded setup blockers,
        // which only the setup status carries.
        let blocker_details = gaps.as_array().is_some_and(|gaps| {
            gaps.iter().any(|gap| {
                matches!(
                    gap["code"].as_str(),
                    Some(
                        "REVIEW_MODEL_UNAVAILABLE"
                            | "CLOUD_ACCESS_FAILING"
                            | "ENVIRONMENT_NOT_CONNECTED"
                    )
                )
            })
        });
        if blocker_details {
            if layout == crate::setup::Layout::Blocks {
                writeln!(stdout)?;
            }
            writeln!(
                stdout,
                "The setup blockers hold the model and cloud details these gaps name. With your setup sign-in, run `{service}setup status --org {org} --json` to read them."
            )?;
        }
    }
    Ok(Verdict::Done)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doctor_names_each_invalid_key_with_file_line_and_reason() {
        let report = report(
            ".proofline.yaml",
            FileValidation::Refused(serde_json::json!({
                "status": 422,
                "errors": [
                    {"key": "review.depth", "line": 3, "reason": "unknown variant `deepest`"},
                    {"key": "", "reason": "the file is not a mapping"},
                ],
                "notices": [{"key": "legacy", "line": 9, "reason": "does nothing"}],
            })),
        )
        .unwrap();
        assert_eq!(report.status, "INVALID");
        let lines: Vec<String> = report
            .errors
            .iter()
            .map(|e| line(e, false, Style::default()))
            .collect();
        assert_eq!(
            lines,
            [
                ".proofline.yaml:3: review.depth: unknown variant `deepest`",
                ".proofline.yaml: the file is not a mapping",
            ]
        );
        assert_eq!(
            line(&report.notices[0], true, Style::default()),
            ".proofline.yaml:9: notice: legacy: does nothing"
        );
    }

    #[test]
    fn doctor_finds_the_checkout_root_above_the_working_directory() {
        let checkout = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(checkout.path().join(".git")).unwrap();
        let nested = checkout.path().join("src/deep");
        std::fs::create_dir_all(&nested).unwrap();
        assert_eq!(checkout_root(&nested).unwrap(), checkout.path());
    }
}

/// Scopes that grant more than the read-only review commands need.
const ELEVATED_SCOPES: [&str; 2] = ["setup:write", "org:configure"];
/// The scopes the read-only review commands need.
const READ_SCOPES: [&str; 3] = ["reviews:read", "findings:read", "guidance:read"];

/// The fallback credential file and the permissions `doctor` found on it.
#[derive(Debug, Serialize)]
struct FileSummary {
    path: String,
    mode: String,
    owner_only: bool,
}

/// The least-privilege report `doctor --credentials` prints, as `--json` too.
#[derive(Debug, Serialize)]
struct CredentialsReport {
    /// Where the credential the CLI would use comes from: `environment`,
    /// `keychain`, `file`, or `none`.
    source: &'static str,
    organization: Option<Uuid>,
    /// The scopes the credential carries; null when the token is opaque (a
    /// `PROOFLINE_TOKEN`) and the CLI cannot read them offline.
    scopes: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    file: Option<FileSummary>,
    warnings: Vec<String>,
    /// The command that narrows an over-broad stored sign-in, when one applies.
    #[serde(skip_serializing_if = "Option::is_none")]
    hint: Option<String>,
}

/// What `doctor --credentials` found, and whether a credential exists at all.
async fn credentials_report(
    origin: &Origin,
    environment: Option<SecretString>,
    org: Option<Uuid>,
    json: bool,
    strict: bool,
) -> anyhow::Result<Verdict> {
    let file = credential_file_summary();
    let stored = credentials::load(origin, None, org).await;
    let mut warnings = Vec::new();

    if let Some(file) = &file
        && !file.owner_only
    {
        warnings.push(format!(
            "the credential file at {} is reachable by other users (mode {}); the CLI refuses it",
            file.path, file.mode
        ));
    }

    let (source, organization, scopes) = if environment.is_some() {
        if stored.is_ok() {
            warnings
                .push("PROOFLINE_TOKEN overrides the stored sign-in for every command".to_owned());
        }
        ("environment", org, None)
    } else {
        match &stored {
            Ok(credential) => (
                source_name(credential.source),
                Some(credential.organization_id),
                credential.scope.as_deref().map(|scope| {
                    scope
                        .split_whitespace()
                        .map(str::to_owned)
                        .collect::<Vec<String>>()
                }),
            ),
            Err(error) => {
                warnings.push(format!("no usable credential: {error}"));
                ("none", None, None)
            }
        }
    };

    match &scopes {
        None if source != "environment" && source != "none" => warnings.push(
            "the stored sign-in is not scoped to a subset of scopes, so it holds the console's full access"
                .to_owned(),
        ),
        Some(scopes) => {
            let elevated: Vec<&str> = ELEVATED_SCOPES
                .iter()
                .copied()
                .filter(|scope| scopes.iter().any(|held| held == scope))
                .collect();
            if !elevated.is_empty() {
                warnings.push(format!(
                    "it holds {}, which the read-only review commands do not need",
                    elevated.join(", ")
                ));
            }
            let missing: Vec<&str> = READ_SCOPES
                .iter()
                .copied()
                .filter(|scope| !scopes.iter().any(|held| held == scope))
                .collect();
            if !missing.is_empty() {
                warnings.push(format!(
                    "it lacks {}, so the review reads will be refused",
                    missing.join(", ")
                ));
            }
        }
        None => {}
    }

    if source == "none" && credentials::has_mcp_sign_in(origin).await.unwrap_or(false) {
        warnings.push(
            "an MCP-only sign-in is stored; Proofline API commands need a separate sign-in (run `proofline login`)"
                .to_owned(),
        );
    }

    let hint = scopes
        .as_ref()
        .is_some_and(|scopes| {
            scopes
                .iter()
                .any(|held| ELEVATED_SCOPES.contains(&held.as_str()))
        })
        .then(|| format!("proofline login --scope \"{}\"", READ_SCOPES.join(" ")));
    let found = source != "none";
    let clean = !strict || warnings.is_empty();
    let report = CredentialsReport {
        source,
        organization,
        scopes,
        file,
        warnings,
        hint,
    };

    let mut stdout = std::io::stdout().lock();
    if json {
        serde_json::to_writer_pretty(&mut stdout, &report)
            .context("failed to encode the credential report")?;
        writeln!(stdout)?;
    } else {
        writeln!(stdout, "credential source: {}", report.source)?;
        if let Some(organization) = report.organization {
            writeln!(stdout, "organization: {organization}")?;
        }
        match &report.scopes {
            Some(scopes) => writeln!(stdout, "scopes: {}", scopes.join(" "))?,
            None if report.source == "environment" => {
                writeln!(
                    stdout,
                    "scopes: unknown (PROOFLINE_TOKEN is opaque offline)"
                )?;
            }
            None if report.source == "none" => {}
            None => writeln!(stdout, "scopes: unscoped (full access)")?,
        }
        if let Some(file) = &report.file {
            writeln!(
                stdout,
                "credential file: {} (mode {})",
                file.path, file.mode
            )?;
        }
        for warning in &report.warnings {
            writeln!(stdout, "warning: {warning}")?;
        }
        if let Some(hint) = &report.hint {
            writeln!(stdout, "hint: {hint}")?;
        }
    }

    Ok(if found && clean {
        Verdict::Done
    } else {
        Verdict::Blocked
    })
}

const fn source_name(source: credentials::Source) -> &'static str {
    match source {
        credentials::Source::Environment => "environment",
        credentials::Source::Keychain => "keychain",
        credentials::Source::File => "file",
    }
}

/// The credential file and its permissions, when this host has one.
fn credential_file_summary() -> Option<FileSummary> {
    let path = credentials::credential_file_path()?;
    let path = path.display().to_string();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        let metadata = std::fs::metadata(&path).ok()?;
        let mode = metadata.permissions().mode() & 0o777;
        Some(FileSummary {
            path,
            mode: format!("{mode:04o}"),
            // The low six bits are the group and other permissions.
            owner_only: mode.trailing_zeros() >= 6,
        })
    }
    #[cfg(not(unix))]
    {
        Some(FileSummary {
            path,
            mode: "unknown".to_owned(),
            owner_only: true,
        })
    }
}
