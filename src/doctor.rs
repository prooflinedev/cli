//! `proofline doctor`: checks the checkout's `.proofline.yaml` through the
//! repository's API v2 configuration validation route before it is pushed, and
//! with `--status` lists the organization's setup gaps from the API v2 status
//! read.

mod environment;
pub(crate) use environment::{Purpose, inspect as environment};

use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt as _;
use uuid::Uuid;

use crate::{
    RepositoryArgs, RepositorySelector, SourceProvider, Verdict,
    api::{Api, ApiError, FileValidation, Http},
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

#[derive(Debug, clap::Args)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each bool is an independent command-line flag"
)]
pub(crate) struct DoctorArgs {
    #[command(flatten)]
    pub repository: RepositoryArgs,
    /// Print the diagnostics as one JSON object.
    #[arg(long)]
    pub json: bool,
    /// Inspect CLI, Claude Code, proxy and CA configuration, then connect to
    /// Proofline and the Clerk issuer through it.
    #[arg(long, conflicts_with_all = ["status", "repo"])]
    pub env: bool,
    /// With --env, skip the TLS requests to the Proofline origin and the
    /// Clerk issuer, so every check runs locally.
    #[arg(long, requires = "env")]
    pub offline: bool,
    /// List the organization's setup gaps instead of checking the checkout.
    #[arg(long, conflicts_with = "repo")]
    pub status: bool,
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

/// What the checkout's provider calls a proposed change: the selected
/// provider's noun, else the one for the host of a host-qualified `--repo` or
/// of the remote in local git. Without either, or on a host that settles no
/// provider before sign-in, the noun is the neutral "change".
async fn change_noun(args: &RepositoryArgs) -> &'static str {
    let host = if args.source_provider.is_some() {
        Some(String::new())
    } else if let Some(value) = args.repo.as_deref().filter(|value| value.contains(':')) {
        crate::git::RemoteRepository::parse(value).map(|remote| remote.host)
    } else {
        crate::git::remote_repository(&args.remote)
            .await
            .ok()
            .map(|remote| remote.host)
    };
    host.and_then(|host| SourceProvider::for_host(args.source_provider, &host))
        .map_or("change", SourceProvider::change_request)
}

/// Print `report`, which names no file only when the checkout has none; that
/// message names the change in `change`, the checkout's provider noun.
fn print(report: &Report, json: bool, style: Style, change: &str) -> anyhow::Result<Verdict> {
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
            "No .proofline.yaml or .proofline.yml in this checkout, so the CLI checked nothing and sent nothing. A {change}'s review reads the file at its merge base, which can still have one."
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
    ca_cert: Option<&Path>,
    style: Style,
) -> anyhow::Result<Verdict> {
    if args.status {
        return status(http.origin().clone(), token, org, ca_cert, args.json).await;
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
            let change = change_noun(&args.repository).await;
            return print(&absent, args.json, style, change);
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
            return print(&invalid, args.json, style, "change");
        }
        Found::One(file, yaml) => (file, yaml),
    };
    let using_env_token = token.is_some();
    let api = crate::connect(http, token, org).await?;
    let validation = match validation_target(&api, &args.repository).await? {
        Target::Settled(name, url) => (name, api.validate_repository_file(url, &yaml).await),
        // Validation asks under each provider in turn, so it needs no scope
        // beyond its own and a GitHub host still costs one request.
        Target::Unsettled(url, remote) => {
            let mut answer = None;
            for provider in SourceProvider::ASK_ORDER {
                let mut url = url.clone();
                url.query_pairs_mut()
                    .append_pair("provider", provider.as_str())
                    .append_pair("host", &remote.host)
                    .append_pair("full_name", &remote.full_name);
                match api.validate_repository_file(url, &yaml).await {
                    Err(error) if error.status() == Some(404) => {}
                    settled => {
                        answer = Some(settled);
                        break;
                    }
                }
            }
            let Some(answer) = answer else {
                return Err(crate::unregistered(&api, &remote));
            };
            (remote.full_name, answer)
        }
    };
    let (name, validation) = validation;
    let validation = validation.map_err(|error| {
        // Login selects by origin, so name the organization the caller chose.
        let program = crate::init::current_program();
        let prefix = crate::setup::program_prefix(&program, Some(api.origin()), org, ca_cert);
        validation_refusal(error, &name, &prefix, using_env_token)
    })?;
    print(&report(file, validation)?, args.json, style, "change")
}

/// Where a file is validated: one address, or for a remote whose host settles
/// no provider, the address still missing its repository selector.
enum Target {
    Settled(String, url::Url),
    Unsettled(url::Url, crate::git::RemoteRepository),
}

async fn validation_target(api: &Api, args: &RepositoryArgs) -> anyhow::Result<Target> {
    let org = api.organization_id().to_string();
    if let Some(id) = args
        .repo
        .as_deref()
        .and_then(|repo| Uuid::parse_str(repo).ok())
    {
        let id = id.to_string();
        let segments = crate::config::bound_route(
            "doctor",
            "repository",
            "POST",
            &[("org_id", &org), ("repo_id", &id)],
        )?;
        let url = api.origin().join(segments.iter().map(String::as_str));
        return Ok(Target::Settled(id, url));
    }
    let segments =
        crate::config::bound_route("doctor", "repository_name", "POST", &[("org_id", &org)])?;
    let mut url = api.origin().join(segments.iter().map(String::as_str));
    let selector = match args.repo.as_deref() {
        Some(name) if args.source_provider.is_none() && !name.contains(':') => {
            RepositorySelector::Name(name.to_owned())
        }
        _ => crate::repository_selector(args).await?,
    };
    let name = match selector {
        RepositorySelector::Name(name) => name,
        RepositorySelector::Remote(None, remote) => return Ok(Target::Unsettled(url, remote)),
        RepositorySelector::Remote(Some(provider), remote) => {
            url.query_pairs_mut()
                .append_pair("provider", provider.as_str())
                .append_pair("host", &remote.host);
            remote.full_name
        }
    };
    url.query_pairs_mut().append_pair("full_name", &name);
    Ok(Target::Settled(name, url))
}

fn validation_refusal(
    error: ApiError,
    name: &str,
    prefix: &str,
    using_env_token: bool,
) -> anyhow::Error {
    let ApiError::Problem {
        status: status @ (401 | 403),
        detail,
        code,
        ..
    } = &error
    else {
        return error.into();
    };
    let hint = match (*status, code.as_deref()) {
        (_, Some("private_beta_required")) => return error.into(),
        (401, _) if using_env_token => {
            Some("replace `PROOFLINE_TOKEN` with a valid token for this organization".to_owned())
        }
        (401, _) => Some("renew your Proofline sign-in for this organization".to_owned()),
        // Validation's only required scope is org:read. Older responses can
        // name that scope in the detail alone.
        (403, code)
            if code == Some("scope_required")
                || (code.is_none() && detail == "this API token needs the org:read scope") =>
        {
            Some(crate::config::scope_recovery(
                prefix,
                using_env_token,
                "org:read",
            ))
        }
        (403, Some("repository_write_access_required")) => {
            Some("ask a repository administrator for write access".to_owned())
        }
        (403, Some("sso_required")) => {
            Some("complete single sign-on in the Proofline console, then retry".to_owned())
        }
        _ => None,
    };
    let what =
        format!("Proofline refused to validate {name}'s configuration (HTTP {status}): {detail}");
    match hint {
        Some(hint) => crate::hint_only(what, hint),
        None => anyhow::anyhow!(what),
    }
}

/// Print the setup gaps `GET /v2/orgs/{org_id}/status` returns, or with
/// `json` the response as the server sent it. The read is the one API v2
/// request its generated binding names, sent once, so a refusal or an outage
/// is reported as it came back.
async fn status(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    ca_cert: Option<&Path>,
    json: bool,
) -> anyhow::Result<Verdict> {
    let (org, answer) = crate::config::organization_request(
        origin.clone(),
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
    let service = crate::setup::program_prefix("proofline", Some(&origin), None, ca_cert);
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
    let program = crate::init::current_program();
    let service = crate::setup::program_prefix(&program, Some(&origin), None, ca_cert);
    let mut stdout = std::io::stdout().lock();
    if gaps.as_array().is_some_and(Vec::is_empty) {
        // The v2 status records no provider, so the sentence names an import
        // in words that fit a GitHub repository import and a GitLab project
        // import alike.
        writeln!(
            stdout,
            "No setup gaps were reported. This view does not show waits such as an import still running. Run `{service}setup status --org {org}` for details."
        )?;
    } else {
        let layout = crate::setup::Layout::for_stdout();
        // A follow-up can use a different stored sign-in than the API read.
        let prefix = crate::setup::program_prefix(&program, Some(&origin), Some(org), ca_cert);
        for line in crate::setup::gap_list_lines(gaps, &prefix, layout)? {
            writeln!(stdout, "{line}")?;
        }
        // The install page also shows a request waiting for an organization
        // owner, so it serves both a missing App and a pending request. Only
        // an HTTPS address is printed; without one the gap's command stands.
        let app_missing = gaps.as_array().is_some_and(|gaps| {
            gaps.iter()
                .any(|gap| gap["code"] == "GITHUB_APP_NOT_INSTALLED")
        });
        let install_url = status["github_app_install_url"]
            .as_str()
            .filter(|url| app_missing && url.starts_with("https://"));
        if let Some(url) = install_url {
            if layout == crate::setup::Layout::Blocks {
                writeln!(stdout)?;
            }
            writeln!(
                stdout,
                "Install the GitHub App, or see a request waiting for an organization owner's approval, at {}",
                crate::text::one_line(url)
            )?;
        }
        if let Some(url) = status["github_repository_access_url"].as_str() {
            if layout == crate::setup::Layout::Blocks {
                writeln!(stdout)?;
            }
            writeln!(
                stdout,
                "Manage GitHub access in the existing installation's settings at {}",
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
                    {"key": "strictness", "line": 3, "reason": "must be LOW, DEFAULT or HIGH"},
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
                ".proofline.yaml:3: strictness: must be LOW, DEFAULT or HIGH",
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
