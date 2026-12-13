//! `proofline review --preview`: prepare the local patch and run the same
//! preflight as an ordinary local review, without contacting Proofline.

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::Path;

use serde::Serialize;
use serde_json::value::RawValue;
use sha2::{Digest as _, Sha256};

use crate::git::{self, LocalChanges, LocalSelection, SnapshotPolicy};
use crate::preflight::{self, PreflightError};
use crate::text::{is_bidi_control, one_line};
use crate::{ReviewArgs, Verdict};

const SCHEMA: &str = "proofline.review-preview.v1";

#[derive(Debug, Serialize)]
struct Manifest {
    schema: &'static str,
    base_commit_sha: String,
    selection: Selection,
    path: Option<Box<RawValue>>,
    changed_files: usize,
    patch_bytes: usize,
    patch_sha256: Option<String>,
    files: Vec<FileEntry>,
    preflight: Preflight,
    upload_performed: bool,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum Selection {
    Tracked,
    Staged,
    IncludeUntracked,
}

impl Selection {
    const fn from_local(selection: LocalSelection) -> Self {
        match selection {
            LocalSelection::Tracked => Self::Tracked,
            LocalSelection::Staged => Self::Staged,
            LocalSelection::IncludeUntracked => Self::IncludeUntracked,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Tracked => "working tree (tracked files)",
            Self::Staged => "index (staged files)",
            Self::IncludeUntracked => "working tree (tracked and untracked files)",
        }
    }
}

#[derive(Debug, Serialize)]
struct FileEntry {
    old: Option<Box<RawValue>>,
    new: Option<Box<RawValue>>,
}

#[derive(Debug, Serialize)]
struct Preflight {
    status: Status,
    code: Option<&'static str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum Status {
    Passed,
    Blocked,
    Empty,
}

/// A stable allowlisted projection of a local refusal. Its wording stays on
/// stderr; no arbitrary error string or secret reaches the manifest.
#[derive(Debug, Clone, Copy)]
enum Code {
    SensitivePath,
    Secret,
    InvalidPatch,
    InvalidAllowPath,
}

impl Code {
    const fn as_str(self) -> &'static str {
        match self {
            Self::SensitivePath => "SENSITIVE_PATH",
            Self::Secret => "SECRET",
            Self::InvalidPatch => "INVALID_PATCH",
            Self::InvalidAllowPath => "INVALID_ALLOW_PATH",
        }
    }
}

const fn code_for(error: &PreflightError) -> Code {
    match error {
        PreflightError::InvalidAllowPath(_) => Code::InvalidAllowPath,
        PreflightError::EnvironmentPath(_) => Code::SensitivePath,
        PreflightError::Secret { .. } => Code::Secret,
        PreflightError::InvalidPatch => Code::InvalidPatch,
    }
}

pub(crate) async fn run(args: &ReviewArgs) -> anyhow::Result<Verdict> {
    let selection = crate::local_selection(args);
    let changes = git::local_changes_with_policy(
        Path::new("."),
        &args.repository.remote,
        selection,
        args.path.as_deref(),
        SnapshotPolicy::Preview,
    )
    .await?;
    let checked = preflight::check(&changes, &args.allow_path);
    let (status, code, diagnostic) = match checked {
        Ok(()) if changes.files() == 0 => (Status::Empty, None, None),
        Ok(()) => (Status::Passed, None, None),
        Err(error) => {
            let code = code_for(&error);
            (Status::Blocked, Some(code), Some(error))
        }
    };
    let blocked = matches!(status, Status::Blocked);
    let digest = if blocked {
        None
    } else {
        Some(format!("{:x}", Sha256::digest(changes.patch.as_bytes())))
    };
    let manifest = Manifest {
        schema: SCHEMA,
        base_commit_sha: changes.base_commit_sha.clone(),
        selection: Selection::from_local(selection),
        path: args.path.as_deref().map(json_path),
        changed_files: changes.files(),
        patch_bytes: changes.patch.len(),
        patch_sha256: digest,
        files: file_entries(&changes),
        preflight: Preflight {
            status,
            code: code.map(Code::as_str),
        },
        upload_performed: false,
    };
    if args.output.json {
        let stdout = std::io::stdout();
        let mut stdout = stdout.lock();
        serde_json::to_writer(&mut stdout, &manifest)?;
        writeln!(stdout)?;
    } else {
        human(&manifest, &changes)?;
    }
    if let Some(error) = diagnostic {
        let mut stderr = std::io::stderr().lock();
        writeln!(stderr, "error: {}", one_line(&error.to_string()))?;
    }
    if blocked {
        Ok(Verdict::Blocked)
    } else {
        Ok(Verdict::Done)
    }
}

fn file_entries(changes: &LocalChanges) -> Vec<FileEntry> {
    changes
        .paths
        .iter()
        .map(|paths| FileEntry {
            old: paths.old.as_deref().map(json_path),
            new: paths.new.as_deref().map(json_path),
        })
        .collect()
}

/// A JSON string with control and directional characters escaped, while its
/// decoded value stays exactly the path Git reported.
fn json_path(path: &str) -> Box<RawValue> {
    let quoted = serde_json::to_string(path).expect("a string always serializes as JSON");
    let mut escaped = String::with_capacity(quoted.len());
    for character in quoted.chars() {
        if character.is_control() || is_bidi_control(character) {
            write!(escaped, "\\u{:04x}", character as u32)
                .expect("writing to a String cannot fail");
        } else {
            escaped.push(character);
        }
    }
    RawValue::from_string(escaped).expect("the escaped path is a JSON string")
}

fn human(manifest: &Manifest, changes: &LocalChanges) -> std::io::Result<()> {
    let stdout = std::io::stdout();
    let mut stdout = stdout.lock();
    writeln!(stdout, "Local review preview")?;
    writeln!(stdout, "Base commit       {}", manifest.base_commit_sha)?;
    writeln!(stdout, "Selection         {}", manifest.selection.label())?;
    if let Some(path) = &manifest.path {
        writeln!(stdout, "Path              {}", one_line(path.get()))?;
    }
    writeln!(stdout, "Changed files     {}", manifest.changed_files)?;
    writeln!(stdout, "Patch bytes       {}", manifest.patch_bytes)?;
    writeln!(
        stdout,
        "Patch SHA-256     {}",
        manifest
            .patch_sha256
            .as_deref()
            .unwrap_or("withheld (preflight blocked)")
    )?;
    writeln!(
        stdout,
        "Preflight         {}{}",
        match manifest.preflight.status {
            Status::Passed => "PASSED",
            Status::Blocked => "BLOCKED",
            Status::Empty => "EMPTY",
        },
        manifest
            .preflight
            .code
            .map_or(String::new(), |code| format!(" ({code})"))
    )?;
    writeln!(
        stdout,
        "Git object writes isolated in a temporary directory"
    )?;
    writeln!(stdout, "Upload            NOT PERFORMED")?;
    if !changes.paths.is_empty() {
        writeln!(stdout, "Files")?;
        for paths in &changes.paths {
            match (&paths.old, &paths.new) {
                (Some(old), Some(new)) if old != new => {
                    writeln!(stdout, "  {} -> {}", one_line(old), one_line(new))?;
                }
                (Some(path), Some(_)) | (Some(path), None) => {
                    writeln!(stdout, "  {}", one_line(path))?;
                }
                (None, Some(path)) => writeln!(stdout, "  {} (added)", one_line(path))?,
                (None, None) => {}
            }
        }
    }
    stdout.flush()
}

/// Whether the command line names `review --preview` before any `--`. This
/// runs before Clap can report a help or usage result, so a malformed preview
/// invocation still skips release discovery.
pub fn requested<I: IntoIterator<Item = std::ffi::OsString>>(args: I) -> bool {
    let mut review = false;
    for argument in args {
        if argument == "--" {
            break;
        }
        if argument == "review" {
            review = true;
            continue;
        }
        if review
            && argument.to_str().is_some_and(|argument| {
                argument == "--preview" || argument.starts_with("--preview=")
            })
        {
            return true;
        }
    }
    false
}
