//! `proofline doctor`: checks the checkout's `.proofline.yaml` through the
//! repository's configuration validation route before it is pushed.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::{
    RepositoryArgs, Verdict,
    api::{ApiError, Http},
    connected_repository,
};

/// The file names the server reads, in its order.
const FILES: [&str; 2] = [".proofline.yaml", ".proofline.yml"];

/// The sign-in that adds `guidance:read` to the CLI's default scopes.
const LOGIN: &str = "proofline login --scope reviews:read --scope findings:read --scope reviews:request --scope guidance:read";

#[derive(Debug, clap::Args)]
pub(crate) struct DoctorArgs {
    #[command(flatten)]
    pub repository: RepositoryArgs,
    /// Print the diagnostics as one JSON object.
    #[arg(long)]
    pub json: bool,
}

/// One error or notice as the validate route returns it.
#[derive(Debug, Deserialize)]
struct Located {
    path: String,
    message: String,
    line: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct Validation {
    status: String,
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
    One(String, String),
    Both,
}

fn checkout_root(start: &Path) -> anyhow::Result<PathBuf> {
    start
        .ancestors()
        .find(|directory| directory.join(".git").exists())
        .map(Path::to_path_buf)
        .context("doctor runs in a Git checkout; no .git was found here or above")
}

async fn find(root: &Path) -> anyhow::Result<Found> {
    let mut found = Vec::new();
    for name in FILES {
        let path = root.join(name);
        match tokio::fs::read(&path).await {
            Ok(bytes) => {
                let text = String::from_utf8(bytes)
                    .with_context(|| format!("{name} is not UTF-8 text"))?;
                found.push((name.to_owned(), text));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("could not read {}", path.display()));
            }
        }
    }
    Ok(match found.len() {
        0 => Found::None,
        1 => {
            let (name, text) = found.remove(0);
            Found::One(name, text)
        }
        _ => Found::Both,
    })
}

fn diagnostics(file: &str, located: Vec<Located>) -> Vec<Diagnostic> {
    located
        .into_iter()
        .map(|item| Diagnostic {
            file: file.to_owned(),
            line: item.line,
            key: item.path,
            message: item.message,
        })
        .collect()
}

fn report(file: &str, validation: Validation) -> Report {
    Report {
        file: Some(file.to_owned()),
        status: validation.status,
        errors: diagnostics(file, validation.errors),
        notices: diagnostics(file, validation.notices),
    }
}

/// `FILE:LINE: KEY: MESSAGE`, dropping the line or key the server did not name.
fn line(diagnostic: &Diagnostic, label: &str) -> String {
    let mut text = diagnostic.line.map_or_else(
        || format!("{}: ", diagnostic.file),
        |line| format!("{}:{line}: ", diagnostic.file),
    );
    text.push_str(label);
    if !diagnostic.key.is_empty() {
        text.push_str(&diagnostic.key);
        text.push_str(": ");
    }
    text.push_str(&diagnostic.message);
    crate::text::terminal_safe(&text)
}

fn print(report: &Report, json: bool) -> anyhow::Result<Verdict> {
    let mut stdout = std::io::stdout().lock();
    if json {
        writeln!(stdout, "{}", serde_json::to_string(report)?)?;
    } else if let Some(file) = &report.file {
        for error in &report.errors {
            writeln!(stdout, "{}", line(error, ""))?;
        }
        for notice in &report.notices {
            writeln!(stdout, "{}", line(notice, "notice: "))?;
        }
        if report.errors.is_empty() {
            writeln!(stdout, "{file} has no invalid keys.")?;
        }
    } else {
        writeln!(
            stdout,
            "No .proofline.yaml in this checkout; the repository uses its stored settings."
        )?;
    }
    Ok(if report.errors.is_empty() {
        Verdict::Done
    } else {
        Verdict::Blocked
    })
}

pub(crate) async fn run(
    http: Http,
    token: Option<SecretString>,
    org: Option<Uuid>,
    args: &DoctorArgs,
) -> anyhow::Result<Verdict> {
    let root = checkout_root(&std::env::current_dir()?)?;
    let (file, yaml) = match find(&root).await? {
        Found::None => {
            let absent = Report {
                file: None,
                status: "ABSENT".to_owned(),
                errors: Vec::new(),
                notices: Vec::new(),
            };
            return print(&absent, args.json);
        }
        Found::Both => {
            let both = Report {
                file: Some(FILES[0].to_owned()),
                status: "INVALID".to_owned(),
                errors: vec![Diagnostic {
                    file: FILES[0].to_owned(),
                    line: None,
                    key: String::new(),
                    message:
                        "both .proofline.yaml and .proofline.yml exist; keep one configuration file"
                            .to_owned(),
                }],
                notices: Vec::new(),
            };
            return print(&both, args.json);
        }
        Found::One(file, yaml) => (file, yaml),
    };
    let api = crate::connect(http, token, org).await?;
    let (name, repository) = connected_repository(&api, &args.repository).await?;
    let url = api.url_validate_repository_configuration(&repository.to_string());
    let validation = match api.tool_post(url, &json!({ "yaml": yaml })).await {
        Ok(raw) => serde_json::from_value::<Validation>(raw)
            .context("Proofline sent a validation this CLI cannot read")?,
        Err(ApiError::Problem {
            status: status @ (401 | 403),
            detail,
            ..
        }) => anyhow::bail!(
            "Proofline refused to validate {name}'s configuration (HTTP {status}): {detail}. `proofline doctor` needs the guidance:read scope and GitHub write access to the repository; to add the scope, run `{LOGIN}`"
        ),
        Err(error) => return Err(error.into()),
    };
    print(&report(&file, validation), args.json)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn located(path: &str, line: Option<u64>, message: &str) -> Located {
        Located {
            path: path.to_owned(),
            message: message.to_owned(),
            line,
        }
    }

    #[test]
    fn doctor_names_each_invalid_key_with_file_line_and_reason() {
        let report = report(
            ".proofline.yaml",
            Validation {
                status: "INVALID".to_owned(),
                errors: vec![
                    located("review.depth", Some(3), "unknown variant `deepest`"),
                    located("", None, "the file is not a mapping"),
                ],
                notices: vec![located("legacy", Some(9), "does nothing")],
            },
        );
        let lines: Vec<String> = report.errors.iter().map(|e| line(e, "")).collect();
        assert_eq!(
            lines,
            [
                ".proofline.yaml:3: review.depth: unknown variant `deepest`",
                ".proofline.yaml: the file is not a mapping",
            ]
        );
        assert_eq!(
            line(&report.notices[0], "notice: "),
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
