//! `proofline consumers`: asks Proofline where other repositories use the
//! functions that the checkout's local changes touch.
//!
//! A developer who changes a library lists the repositories that use it once,
//! in the Git configuration of the library's checkout:
//! `git config --add proofline.consumer OWNER/NAME`. The command reads the
//! local changes against the same base as `proofline review`, takes the name
//! of each changed function from the diff, and asks Proofline one code
//! question per listed repository through the `ask_codebase` tool. Proofline
//! answers from its newest index of that repository.

use std::io::{IsTerminal as _, Write as _};
use std::path::Path;

use clap::Args;
use secrecy::SecretString;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    Verdict,
    api::Http,
    git, knowledge, mcp,
    origin::Origin,
    progress, render,
    style::{Sgr, Style},
    text, tools,
};

/// The Git configuration key that lists the repositories using this one.
const CONSUMER_KEY: &str = "proofline.consumer";

/// The most function names one question carries. A diff that changes more
/// sends the first ones and says how many it left out.
const MAX_NAMES: usize = 20;

/// Words that come before a `(` without naming a function: control flow,
/// and the keywords of an anonymous function or a Go method's receiver.
const NOT_NAMES: &[&str] = &[
    "if", "elif", "for", "while", "switch", "catch", "match", "return", "function", "fn", "def",
    "func", "await", "new", "typeof", "sizeof", "assert", "with",
];

#[derive(Debug, Args)]
pub(crate) struct ConsumersArgs {
    /// Repository that uses this one, as owner/name. Repeat for several.
    /// Without it, the command reads every `proofline.consumer` value from
    /// the Git configuration of this checkout.
    #[arg(long = "repo", value_name = "OWNER/NAME")]
    repos: Vec<String>,
    /// Read only the staged changes.
    #[arg(long, conflicts_with = "include_untracked")]
    staged: bool,
    /// Add untracked files that Git does not ignore to the local changes.
    #[arg(long)]
    include_untracked: bool,
    /// Git remote that names this repository and whose default branch the
    /// local changes build on.
    #[arg(long, value_name = "NAME", default_value = "origin")]
    remote: String,
    /// Print the JSON result. Output that is not a terminal is always JSON.
    #[arg(long)]
    json: bool,
}

/// Runs `proofline consumers`: reads the local changes, names their
/// functions and asks each consumer repository about them.
pub(crate) async fn run(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    ca_cert: Option<&Path>,
    args: ConsumersArgs,
    style: Style,
) -> anyhow::Result<Verdict> {
    let here = Path::new(".");
    let consumers = consumers(here, &args.repos).await?;
    let library = git::remote_repository(&args.remote).await?.full_name;
    let selection = if args.staged {
        git::LocalSelection::Staged
    } else if args.include_untracked {
        git::LocalSelection::IncludeUntracked
    } else {
        git::LocalSelection::Tracked
    };
    let changes = git::local_changes(here, &args.remote, selection, None).await?;
    if changes.files() == 0 {
        progress::say(&format!(
            "Nothing to check: the local changes match {}.",
            changes.base_commit_sha
        ));
        return Ok(Verdict::Done);
    }
    let mut names = changed_names(&changes.patch);
    let left_out = names.len().saturating_sub(MAX_NAMES);
    names.truncate(MAX_NAMES);
    if names.is_empty() {
        progress::say(
            "The local changes name no function, so the command asked no repository. A changed line takes its name from the nearest line above it that starts in the first column and has a `(`.",
        );
        return Ok(Verdict::Done);
    }
    progress::say(&format!(
        "Asking {} where {} {} from {library}: {}{}.",
        plural(consumers.len(), "repository", "repositories"),
        if consumers.len() == 1 {
            "it uses"
        } else {
            "they use"
        },
        plural(names.len(), "function", "functions"),
        names.join(", "),
        if left_out > 0 {
            format!(" ({left_out} more left out)")
        } else {
            String::new()
        },
    ));
    let credential = knowledge::credential(&origin, token, org, ca_cert).await?;
    let http = Http::new(origin)?;
    let mut answers = Vec::with_capacity(consumers.len());
    for consumer in &consumers {
        let question = question(consumer, &library, &names);
        let result = mcp::call(
            &http,
            &credential,
            "ask_codebase",
            json!({"repository": consumer, "question": question}),
        )
        .await?;
        answers.push(Answer {
            repository: consumer.clone(),
            question,
            result,
        });
    }
    let verdict = verdict(&answers);
    if tools::prints_json(args.json, std::io::stdout().is_terminal()) {
        tools::json(&document(&library, &names, left_out, &answers))?;
    } else {
        let mut out = std::io::stdout().lock();
        for line in lines(&answers, style)? {
            writeln!(out, "{line}")?;
        }
    }
    if answers.iter().any(Answer::running) {
        progress::say(
            "Proofline is still answering. Run `proofline consumers` again with the same local changes to read the answers.",
        );
    }
    Ok(verdict)
}

/// One consumer repository, the question the command sent about it, and the
/// tool result Proofline returned.
struct Answer {
    repository: String,
    question: String,
    result: Value,
}

impl Answer {
    fn refused(&self) -> bool {
        self.result["isError"] == true
    }

    fn data(&self) -> &Value {
        &self.result["structuredContent"]["data"]
    }

    fn answered(&self) -> bool {
        !self.refused() && self.data()["answer"].is_object()
    }

    fn running(&self) -> bool {
        !self.refused() && matches!(self.data()["status"].as_str(), Some("PENDING" | "RUNNING"))
    }
}

/// Returns the repositories from `--repo`, or from Git's `proofline.consumer`
/// values when `--repo` is absent, each one once and in the given order.
async fn consumers(dir: &Path, flags: &[String]) -> anyhow::Result<Vec<String>> {
    let listed = if flags.is_empty() {
        git::config_all(dir, CONSUMER_KEY).await?
    } else {
        flags.to_vec()
    };
    let mut consumers: Vec<String> = Vec::new();
    for repository in listed {
        let repository = repository.trim();
        if repository.is_empty() || repository.chars().any(char::is_whitespace) {
            anyhow::bail!(
                "give each repository as owner/name without spaces; {:?} has a space or is empty",
                text::one_line(repository)
            );
        }
        if !consumers.iter().any(|seen| seen == repository) {
            consumers.push(repository.to_owned());
        }
    }
    if consumers.is_empty() {
        return Err(crate::hint_only(
            "this checkout lists no repository that uses it",
            format!(
                "run `git config --add {CONSUMER_KEY} OWNER/NAME` in this checkout for each repository that uses it, or pass --repo OWNER/NAME"
            ),
        ));
    }
    Ok(consumers)
}

/// Returns the code question about one consumer.
fn question(consumer: &str, library: &str, names: &[String]) -> String {
    format!(
        "Which files and lines in {consumer} call or import these functions from {library}: {}? List every place with its file and line.",
        names.join(", ")
    )
}

/// Returns the name of each function that `patch` changes, once each, in the
/// order the patch first shows it.
///
/// Git writes a line after each change block's `@@` header: the nearest line
/// above the block that starts in the first column with a letter, `_` or `$`.
/// That line is usually the first line of the function around the block, so
/// the command starts each block with the name on it. Then the command reads
/// the block line by line, and every line that starts the same way replaces
/// the name, so a changed signature and a later definition in the block name
/// their own function. Each added or removed line adds the name in effect at
/// that line. On every line the name is the word right before the first `(`:
/// `export function parse(input)` gives `parse`, and
/// `def charge_window(capacity):` gives `charge_window`.
fn changed_names(patch: &str) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    let mut in_block = false;
    let mut current: Option<&str> = None;
    for line in patch.lines() {
        if line.starts_with("diff --git ") {
            in_block = false;
            current = None;
        } else if let Some(header) = line.strip_prefix("@@ ") {
            in_block = true;
            current = header
                .split_once(" @@")
                .and_then(|(_, context)| function_name(context.trim_start()));
        } else if in_block && !line.starts_with('\\') {
            // Every line of a block starts with ' ', '+' or '-'.
            let Some(text) = line.get(1..) else {
                continue;
            };
            if starts_in_first_column(text) {
                current = function_name(text);
            }
            if (line.starts_with('+') || line.starts_with('-'))
                && let Some(name) = current
                && !names.iter().any(|seen| seen == name)
            {
                names.push(name.to_owned());
            }
        }
    }
    names
}

/// Returns true when `line` starts the way Git's default rule asks of a
/// function's first line: with a letter, `_` or `$` in the first column.
fn starts_in_first_column(line: &str) -> bool {
    line.chars()
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_' || first == '$')
}

/// Returns the word right before the first `(` of `line`, when the line
/// starts the way Git's default rule asks and reads like a definition.
fn function_name(line: &str) -> Option<&str> {
    if !starts_in_first_column(line) {
        return None;
    }
    let open = line.find('(')?;
    let mut before = line.get(..open)?.trim_end();
    // An assignment before the parenthesis calls a function: `x = load(a)`.
    if before.contains('=') {
        return None;
    }
    // Generic parameters sit between the name and the parenthesis:
    // `fn parse<T>(input: T)` or `function parse<T>(input: T)`.
    if before.ends_with('>') {
        let mut depth = 0_usize;
        let mut start = None;
        for (index, character) in before.char_indices().rev() {
            match character {
                '>' => depth += 1,
                '<' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        start = Some(index);
                        break;
                    }
                }
                _ => {}
            }
        }
        before = before.get(..start?)?.trim_end();
    }
    let start = before
        .char_indices()
        .rev()
        .take_while(|(_, character)| {
            character.is_ascii_alphanumeric() || *character == '_' || *character == '$'
        })
        .last()
        .map(|(index, _)| index)?;
    let name = before.get(start..)?;
    let leads = name.chars().next()?;
    if leads.is_ascii_digit() || NOT_NAMES.contains(&name) {
        return None;
    }
    Some(name)
}

/// Returns `Blocked` (exit 1) when Proofline refused a question,
/// `NotComplete` (exit 2) when an answer is missing, and `Done` (exit 0) when
/// every consumer has an answer.
fn verdict(answers: &[Answer]) -> Verdict {
    if answers.iter().any(Answer::refused) {
        Verdict::Blocked
    } else if answers.iter().all(Answer::answered) {
        Verdict::Done
    } else {
        Verdict::NotComplete
    }
}

/// Builds the JSON document: the library, the names it asked about, and each
/// consumer with its question and Proofline's tool result unchanged.
fn document(library: &str, names: &[String], left_out: usize, answers: &[Answer]) -> Value {
    json!({
        "repository": library,
        "functions": names,
        "functions_left_out": left_out,
        "consumers": answers
            .iter()
            .map(|answer| json!({
                "repository": answer.repository,
                "question": answer.question,
                "result": answer.result,
            }))
            .collect::<Vec<_>>(),
    })
}

/// Builds the terminal lines: one section per consumer with Proofline's
/// answer and the files and lines it cites.
fn lines(answers: &[Answer], style: Style) -> anyhow::Result<Vec<String>> {
    let mut out = Vec::new();
    for (index, answer) in answers.iter().enumerate() {
        if index > 0 {
            out.push(String::new());
        }
        out.push(
            style
                .paint(
                    Sgr::Bold,
                    &format!("== {} ==", text::one_line(&answer.repository)),
                )
                .to_string(),
        );
        if answer.refused() {
            let message = answer.result["structuredContent"]["error"]["message"]
                .as_str()
                .or_else(|| answer.result["content"][0]["text"].as_str())
                .unwrap_or("no reason given");
            out.push(format!(
                "  Proofline refused the question: {}",
                text::one_line(message)
            ));
            if let Some(message) = crate::api::private_beta_tool_refusal(&answer.result) {
                out.push(format!("  {}", text::one_line(&message)));
            }
            continue;
        }
        out.extend(render::code_answer(&answer.result, style)?);
    }
    Ok(out)
}

fn plural(count: usize, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_change_inside_a_function_names_it_from_the_header() {
        let patch = "diff --git a/src/parse.ts b/src/parse.ts\n--- a/src/parse.ts\n+++ b/src/parse.ts\n@@ -4,5 +4,5 @@ export function parse(input: string) {\n   const a = 1;\n-  return input.trim();\n+  return input.trim().toLowerCase();\n }\n";
        assert_eq!(changed_names(patch), ["parse"]);
    }

    #[test]
    fn a_changed_signature_names_the_function_on_the_changed_line() {
        let patch = "diff --git a/core/battery.py b/core/battery.py\n--- a/core/battery.py\n+++ b/core/battery.py\n@@ -10,3 +10,3 @@ import numpy as np\n \n-def charge_window(capacity):\n+def charge_window(capacity, horizon):\n     return capacity\n";
        assert_eq!(changed_names(patch), ["charge_window"]);
    }

    #[test]
    fn a_changed_definition_below_another_function_names_only_itself() {
        // Git names the function above the block, and the block changes the
        // next function's `def` line.
        let patch = "diff --git a/core/math.py b/core/math.py\n@@ -128,7 +128,7 @@ def available_share(available, nameplate):\n     return available / nameplate\n \n \n-def round_price(value) -> float | None:\n+def round_price(value, default: float | None = None) -> float | None:\n     \"\"\"\n";
        assert_eq!(changed_names(patch), ["round_price"]);
    }

    #[test]
    fn a_new_constant_below_a_function_names_nothing() {
        let patch = "diff --git a/src/parse.ts b/src/parse.ts\n@@ -3,3 +3,4 @@ export function parse(input: string) {\n   return input.trim();\n }\n+export const VERSION = 2;\n";
        assert!(changed_names(patch).is_empty());
    }

    #[test]
    fn each_name_appears_once_in_the_order_of_the_patch() {
        let patch = "diff --git a/src/lib.rs b/src/lib.rs\n@@ -1,3 +1,3 @@ pub fn parse<T: AsRef<str>>(input: T) -> Value {\n-    a\n+    b\n@@ -20,3 +20,3 @@ pub fn render(value: &Value) -> String {\n-    c\n+    d\n@@ -40,3 +40,3 @@ pub fn parse<T: AsRef<str>>(input: T) -> Value {\n-    e\n+    f\n";
        assert_eq!(changed_names(patch), ["parse", "render"]);
    }

    #[test]
    fn calls_assignments_and_indented_lines_name_nothing() {
        for line in [
            "logger = logging.getLogger(__name__)",
            "if (ready) {",
            "    def helper(self):",
            "export default function (input) {",
            "@decorator(name)",
            "#[derive(Debug)]",
            "class PriceInputs:",
            "",
        ] {
            assert_eq!(function_name(line), None, "{line}");
        }
    }

    #[test]
    fn definitions_in_several_languages_name_their_function() {
        for (line, name) in [
            ("pub fn parse<T>(input: T) {", "parse"),
            ("async def load_prices(day):", "load_prices"),
            ("function render(view) {", "render"),
            ("static int checksum(const char *s) {", "checksum"),
            ("func Parse(input string) error {", "Parse"),
            ("class Parser(Base):", "Parser"),
        ] {
            assert_eq!(function_name(line), Some(name), "{line}");
        }
    }

    #[test]
    fn file_headers_and_context_lines_name_nothing() {
        let patch = "diff --git a/a.py b/a.py\nnew file mode 100644\n--- /dev/null\n+++ b/a.py\n@@ -0,0 +1,2 @@\n+import os\n+value = compute(1)\n";
        assert!(changed_names(patch).is_empty());
    }

    #[test]
    fn the_question_names_the_consumer_the_library_and_every_function() {
        assert_eq!(
            question(
                "acme/app",
                "acme/core",
                &["parse".to_owned(), "render".to_owned()]
            ),
            "Which files and lines in acme/app call or import these functions from acme/core: parse, render? List every place with its file and line."
        );
    }

    #[test]
    fn the_terminal_shows_one_section_per_consumer_with_its_sources_or_refusal() {
        let answered = json!({"isError": false, "structuredContent": {"ok": true, "data": {
            "status": "ANSWERED", "route": "CODE", "commit_sha": "a".repeat(40),
            "incomplete_reason": null,
            "answer": {
                "body_markdown": {"untrusted_text": "The client imports charge_window."},
                "citations": [{"path": {"untrusted_text": "src/client.py"},
                    "start_line": 206, "end_line": 206, "blob_sha": "b"}],
                "concept_citations": [], "verification": "VERIFIED", "removed_claims": 0
            }
        }}});
        let refused = json!({"isError": true, "structuredContent": {"ok": false,
            "error": {"code": "NOT_FOUND", "message": "Repository not found."}}});
        let answers = [
            Answer {
                repository: "acme/app".to_owned(),
                question: String::new(),
                result: answered,
            },
            Answer {
                repository: "acme/web".to_owned(),
                question: String::new(),
                result: refused,
            },
        ];
        let lines = lines(&answers, Style::default()).unwrap();
        assert_eq!(lines[0], "== acme/app ==");
        assert!(lines.contains(&"  The client imports charge_window.".to_owned()));
        assert!(lines.contains(&"  src/client.py:206".to_owned()));
        assert_eq!(
            lines[lines.len() - 2..],
            [
                "== acme/web ==".to_owned(),
                "  Proofline refused the question: Repository not found.".to_owned(),
            ]
        );
    }

    #[test]
    fn the_verdict_is_zero_only_when_every_consumer_has_an_answer() {
        let answered = json!({"isError": false, "structuredContent": {"ok": true, "data": {"status": "ANSWERED", "answer": {"body_markdown": "x"}}}});
        let running = json!({"isError": false, "structuredContent": {"ok": true, "data": {"status": "RUNNING"}}});
        let refused = json!({"isError": true, "structuredContent": {"ok": false, "error": {"message": "unknown repository"}}});
        let answer = |result: &Value| Answer {
            repository: "acme/app".to_owned(),
            question: String::new(),
            result: result.clone(),
        };
        assert_eq!(verdict(&[answer(&answered)]), Verdict::Done);
        assert_eq!(
            verdict(&[answer(&answered), answer(&running)]),
            Verdict::NotComplete
        );
        assert_eq!(
            verdict(&[answer(&running), answer(&refused)]),
            Verdict::Blocked
        );
    }
}
