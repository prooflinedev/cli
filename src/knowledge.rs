//! Native knowledge commands over the existing MCP authorization boundary.
use crate::{
    Verdict,
    api::{Api, ApiError, Http},
    credentials, git, mcp,
    origin::Origin,
    render,
    style::Style,
    tools,
};
use clap::{Args, Subcommand};
use secrecy::{ExposeSecret as _, SecretString};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::io::{IsTerminal as _, Write as _};
use uuid::Uuid;

type Request = (&'static str, Value);

#[derive(Debug, Args)]
pub(crate) struct Repository {
    /// Repository as owner/name.
    #[arg(long)]
    repo: String,
    /// Full indexed commit SHA; omit to use the newest completed build.
    #[arg(long)]
    commit: Option<String>,
}
impl Repository {
    fn arguments(&self) -> anyhow::Result<Value> {
        let mut value = json!({"repository": self.repo});
        if let Some(commit) = &self.commit {
            git::commit_sha(commit)?;
            value["commit"] = json!(commit);
        }
        Ok(value)
    }
}
#[derive(Debug, Subcommand)]
pub(crate) enum WikiCommand {
    /// Retired: list wiki pages on an older Proofline server.
    ///
    /// The hosted service refuses this read. To ask a new question about
    /// code, run `proofline ask --repo owner/name 'QUESTION'`.
    List {
        #[command(flatten)]
        repository: Repository,
        /// Print the JSON tool result instead of the page list. Output that
        /// is not a terminal is always JSON.
        #[arg(long)]
        json: bool,
    },
    /// Retired: print a wiki page from an older Proofline server.
    ///
    /// The hosted service refuses this read. To ask a new question about
    /// code, run `proofline ask --repo owner/name 'QUESTION'`.
    Get {
        page_key: String,
        #[command(flatten)]
        repository: Repository,
        /// Print the JSON tool result instead of the page text. Output that
        /// is not a terminal is always JSON.
        #[arg(long)]
        json: bool,
    },
}
impl WikiCommand {
    /// The terminal view of this command's tool result, and whether
    /// `--json` asks for the result instead.
    pub fn view(&self) -> (View, bool) {
        match self {
            Self::List { json, .. } => (render::wiki_pages, *json),
            Self::Get { json, .. } => (render::wiki_page, *json),
        }
    }

    pub fn request(self) -> anyhow::Result<Request> {
        match self {
            Self::List { repository, .. } => Ok(("list_wiki_pages", repository.arguments()?)),
            Self::Get {
                page_key,
                repository,
                ..
            } => {
                let mut args = repository.arguments()?;
                args["page_key"] = json!(page_key);
                Ok(("get_wiki_page", args))
            }
        }
    }
}
#[derive(Debug, Args)]
#[command(mut_arg("commit", |arg| arg.help(
    "Full commit SHA for a code question. \
     A usable navigation index or a saved, completed wiki build must exist at that commit. \
     Omit to use the commit of the newest usable navigation index for this repository."
)))]
pub(crate) struct AskArgs {
    question: String,
    #[command(flatten)]
    repository: Repository,
    /// Print the JSON result. Output that is not a terminal is always JSON.
    #[arg(long)]
    json: bool,
}
impl AskArgs {
    pub fn request(&self) -> anyhow::Result<Request> {
        let mut args = self.repository.arguments()?;
        args["question"] = json!(self.question);
        Ok(("ask_codebase", args))
    }

    /// The key that makes the same question about the same repository on
    /// the same UTC day return the same investigation, as `ask_codebase`
    /// does for code questions, so asking again reads its progress.
    fn request_key(&self) -> String {
        let day = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_secs() / 86_400);
        let mut hasher = Sha256::new();
        for part in [self.repository.repo.as_bytes(), self.question.as_bytes()] {
            hasher.update(part.len().to_be_bytes());
            hasher.update(part);
        }
        hasher.update(day.to_be_bytes());
        hex::encode(hasher.finalize())
    }
}

/// The MCP credential for these commands. Its `login --mcp` recovery names
/// the running executable, this deployment and the explicit `ca_cert`.
async fn credential(
    origin: &Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    ca_cert: Option<&std::path::Path>,
) -> anyhow::Result<credentials::Credential> {
    let program = crate::init::current_program();
    credentials::deployment_mcp_credential(origin, token, org, &program, ca_cert).await
}

/// A personal grant can start an investigation without any MCP scopes.
/// Proofline classifies the question and checks the grant on the server.
pub(crate) async fn ask(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    ca_cert: Option<&std::path::Path>,
    args: AskArgs,
    style: Style,
) -> anyhow::Result<Verdict> {
    let view: Option<(View, bool, Style)> = Some((render::code_answer, args.json, style));
    let credential = credential(&origin, token, org, ca_cert).await?;
    let http = Http::new(origin)?;
    let (name, arguments) = args.request()?;
    if credential.token.expose_secret().starts_with("plp_") {
        let api = Api::new(
            http.clone(),
            credential.token.clone(),
            credential.organization_id,
        );
        let body = json!({
            "repository": args.repository.repo,
            "question": args.question,
            "request_key": args.request_key(),
        });
        match api.ask_environment_question(&body).await {
            Ok(outcome) if outcome["outcome"] == "CODE_QUESTION" => {}
            Ok(outcome) => {
                if let Some(investigation) = outcome["investigation_id"].as_str() {
                    let receipt = api.environment_question(investigation).await?;
                    return tools::read(&receipt, args.json, |receipt| {
                        render::environment_answer(receipt, style)
                    });
                }
                let lines = (!tools::prints_json(args.json, std::io::stdout().is_terminal()))
                    .then(|| render::environment_refusal(&outcome, &args.repository.repo, style))
                    .flatten();
                match lines {
                    Some(lines) => {
                        let mut out = std::io::stdout().lock();
                        for line in lines {
                            writeln!(out, "{line}")?;
                        }
                    }
                    None => {
                        tools::json(&outcome)?;
                    }
                }
                return Ok(Verdict::Blocked);
            }
            Err(denial) if denial.status() == Some(403) && !private_beta(&denial) => {
                // A code-only personal credential can still ask through MCP.
                let Ok(value) = mcp::call(&http, &credential, name, arguments).await else {
                    return Err(denial.into());
                };
                if value.pointer("/structuredContent/data/environment_question")
                    == Some(&json!(true))
                    || value["isError"] == true
                {
                    tools::json(&value)?;
                    return Err(denial.into());
                }
                return print(&value, view);
            }
            Err(error) => {
                if let ApiError::Problem { detail, .. } = &error
                    && private_beta(&error)
                {
                    anyhow::bail!("{}", crate::api::format_private_beta_message(detail));
                }
                return Err(error.into());
            }
        }
    }
    let value = mcp::call(&http, &credential, name, arguments).await?;
    print(&value, view)
}

/// Whether the environment-question refusal says the organization is
/// outside the investigations beta. MCP would only point back to the same
/// routes, so the CLI prints this refusal alone.
fn private_beta(denial: &ApiError) -> bool {
    // A server that predates the `private_beta_required` code on this route
    // sends the refusal without one; only this detail tells it apart.
    const LEGACY_PRIVATE_BETA_REASON: &str = "Investigations are in private beta for this organization. An organization administrator can request access in the console.";
    denial.is_private_beta_required()
        || matches!(
            denial,
            ApiError::Problem {
                status: 403,
                detail,
                ..
            } if detail == LEGACY_PRIVATE_BETA_REASON
        )
}

/// A terminal view of a tool result.
pub(crate) type View = fn(&Value, Style) -> anyhow::Result<Vec<String>>;

pub(crate) const FIX_LIST_SOURCE: &str = "proofline.sh/fix-list-source";

/// Prints a tool result: at a terminal through `view` when the tool
/// succeeded and `--json` was not given, and otherwise as JSON.
pub(crate) fn print<F>(value: &Value, view: Option<(F, bool, Style)>) -> anyhow::Result<Verdict>
where
    F: FnOnce(&Value, Style) -> anyhow::Result<Vec<String>>,
{
    let refused = value.get("isError").and_then(Value::as_bool) == Some(true);
    match view {
        Some((view, json, style))
            if !refused && !tools::prints_json(json, std::io::stdout().is_terminal()) =>
        {
            let mut out = std::io::stdout().lock();
            for line in view(value, style)? {
                writeln!(out, "{line}")?;
            }
        }
        _ => {
            tools::json(value)?;
        }
    }
    if let Some(message) = crate::api::private_beta_tool_refusal(value) {
        eprintln!("{message}");
    }
    Ok(if refused {
        Verdict::Blocked
    } else {
        Verdict::Done
    })
}
#[derive(Debug, Subcommand)]
pub(crate) enum PlanCommand {
    /// Retired: read a plan from an older Proofline server.
    ///
    /// The hosted service refuses this read. To ask a new question about
    /// code, run `proofline ask --repo owner/name 'QUESTION'`.
    Get { plan_id: Uuid },
    /// Retired: start a plan's implementation on an older Proofline server.
    ///
    /// The hosted service no longer starts plan implementations and refuses
    /// this call. To ask a new question about code, run
    /// `proofline ask --repo owner/name 'QUESTION'`.
    Implement { plan_id: Uuid },
    /// Retired: read a plan implementation from an older Proofline server.
    ///
    /// The hosted service refuses this read. To ask a new question about
    /// code, run `proofline ask --repo owner/name 'QUESTION'`.
    Implementation { implementation_id: Uuid },
}
impl PlanCommand {
    pub fn request(self) -> Request {
        match self {
            Self::Get { plan_id } => ("get_plan", json!({"plan_id": plan_id})),
            Self::Implement { plan_id } => {
                ("start_plan_implementation", json!({"plan_id": plan_id}))
            }
            Self::Implementation { implementation_id } => (
                "get_plan_implementation",
                json!({"implementation_id": implementation_id}),
            ),
        }
    }
}
pub(crate) async fn run(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    ca_cert: Option<&std::path::Path>,
    (name, arguments): Request,
) -> anyhow::Result<Verdict> {
    let credential = credential(&origin, token, org, ca_cert).await?;
    let value = mcp::call(&Http::new(origin)?, &credential, name, arguments).await?;
    print(&value, None::<(View, bool, Style)>)
}

/// As [`run`], with a terminal view of the tool result.
pub(crate) async fn read<F>(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    ca_cert: Option<&std::path::Path>,
    (name, arguments): Request,
    view: (F, bool, Style),
) -> anyhow::Result<Verdict>
where
    F: FnOnce(&Value, Style) -> anyhow::Result<Vec<String>>,
{
    let credential = credential(&origin, token, org, ca_cert).await?;
    let mut value = mcp::call(&Http::new(origin)?, &credential, name, arguments).await?;
    if name == "list_open_findings"
        && tools::prints_json(view.1, std::io::stdout().is_terminal())
        && value["isError"] != true
        && let Some(meta) = value.get_mut("_meta").and_then(Value::as_object_mut)
    {
        // The source link is terminal presentation metadata. Preserve the
        // tool document this command has always printed for scripts.
        meta.shift_remove(FIX_LIST_SOURCE);
    }
    print(&value, Some(view))
}

/// `proofline walkthrough`: read a review's stored walkthrough.
pub(crate) mod walkthrough {
    use crate::{
        Verdict,
        api::Http,
        mcp,
        origin::Origin,
        style::{Sgr, Style},
        text::one_line,
        tools,
    };
    use secrecy::SecretString;
    use serde_json::{Value, json};
    use std::io::IsTerminal as _;
    use uuid::Uuid;

    /// Reads the walkthrough of `review`. At a terminal a refusal exits
    /// nonzero with the server's message; otherwise the tool document is
    /// printed unchanged, refusal included.
    pub(crate) async fn read(
        origin: Origin,
        token: Option<SecretString>,
        org: Option<Uuid>,
        ca_cert: Option<&std::path::Path>,
        review: Uuid,
        json: bool,
        style: Style,
    ) -> anyhow::Result<Verdict> {
        let credential = super::credential(&origin, token, org, ca_cert).await?;
        let value = mcp::call(
            &Http::new(origin)?,
            &credential,
            "get_walkthrough",
            json!({"review_id": review}),
        )
        .await?;
        if value["isError"] == true && !tools::prints_json(json, std::io::stdout().is_terminal()) {
            anyhow::bail!("{}", refusal(&value));
        }
        super::print(&value, Some((render, json, style)))
    }

    /// The server's message for a refused read.
    fn refusal(value: &Value) -> String {
        value
            .pointer("/structuredContent/error/message")
            .or_else(|| value.pointer("/content/0/text"))
            .and_then(Value::as_str)
            .map_or_else(
                || "Proofline refused to read this walkthrough".to_owned(),
                one_line,
            )
    }

    fn untrusted(value: &Value) -> Option<String> {
        value["untrusted_text"]
            .as_str()
            .map(one_line)
            .filter(|text| !text.trim().is_empty())
    }

    /// Only typed destinations can enter the link list. Never interpret
    /// Markdown, escapes or terminal hyperlinks in repository text.
    fn destination(reference: &Value, sentence: &str) -> Option<String> {
        let title = untrusted(reference)?;
        let raw = reference["url"].as_str()?;
        let url = url::Url::parse(raw).ok()?;
        if !sentence.contains(&title)
            || url.scheme() != "https"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || url.as_str() != raw
            || one_line(raw) != raw
        {
            return None;
        }
        let segments = url.path_segments()?.collect::<Vec<_>>();
        let named = |names: &[&str]| names.iter().all(|name| !name.is_empty());
        let numbered = |number: &str| number.parse::<u64>().is_ok_and(|n| n > 0);
        let known = match segments.as_slice() {
            // GitHub and Enterprise Server: owner/repo/issues|pull/N.
            [owner, repo, "issues" | "pull", number] => named(&[owner, repo]) && numbered(number),
            // GitLab, under any depth of groups:
            // group/project/-/issues|merge_requests/N.
            [project @ .., "-", "issues" | "merge_requests", number] => {
                project.len() >= 2 && named(project) && numbered(number)
            }
            _ => false,
        };
        known.then(|| format!("{title}  {url}"))
    }

    /// The terminal view: the pinned repository and head, the console link,
    /// then each part in reading order with its sentences and their citations.
    fn render(result: &Value, style: Style) -> anyhow::Result<Vec<String>> {
        let data = match &result["structuredContent"] {
            body if body["ok"] == true && body["data"].is_object() => &body["data"],
            _ => anyhow::bail!("the service's walkthrough is not the published document"),
        };
        let review = data["review_id"]
            .as_str()
            .map_or_else(|| "-".to_owned(), one_line);
        let link = data["walkthrough_url"].as_str().map(one_line);
        let walkthrough = &data["walkthrough"];
        if walkthrough.is_null() {
            let console = if link.is_some() {
                "Open the console link below."
            } else {
                "Open the review in the console."
            };
            let mut out = vec![
                format!("Review {review} has no stored walkthrough."),
                format!(
                    "{console} On the latest review's Walkthrough tab, choose `Write a walkthrough` to request one for the reviewed commit."
                ),
            ];
            out.extend(link);
            out.extend([
                "Your organization needs access to the PR automation private beta.".to_owned(),
                "You need write access to the repository or, on GitLab, the Developer role or higher in the project.".to_owned(),
                "On GitHub, you can also comment `@prooflinedev walkthrough` on the pull request. This requests a walkthrough for the current head even if you selected an older review.".to_owned(),
                "On GitHub Enterprise Server, use the installed App's configured @mention in place of `@prooflinedev`.".to_owned(),
                "On GitLab, you can also post `@proofline walkthrough` as a merge request note. This requests a walkthrough of the latest review of the current head.".to_owned(),
            ]);
            return Ok(out);
        }
        let parts = walkthrough["parts"]
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("the service's walkthrough has no parts"))?;
        let mut out = vec![
            style
                .paint(Sgr::Bold, &format!("Walkthrough of review {review}"))
                .to_string(),
        ];
        // Older servers only identify the repository in a citation.
        let repository = data["repository_id"].as_str().or_else(|| {
            parts
                .iter()
                .flat_map(|part| part["explanation"].as_array().into_iter().flatten())
                .find_map(|sentence| sentence["citation"]["repository_id"].as_str())
        });
        let head = data["head_commit_sha"].as_str().map(one_line);
        match (repository, head) {
            (Some(repository), Some(head)) => {
                out.push(format!("Repository {} at {head}", one_line(repository)));
            }
            (None, Some(head)) => out.push(format!("Head {head}")),
            (Some(repository), None) => out.push(format!("Repository {}", one_line(repository))),
            (None, None) => {}
        }
        let header_end = out.len();
        let truncated = walkthrough["truncated"] == true;
        let mut unexplained = Vec::new();
        let mut destinations = Vec::new();
        let mut prose = |value: &Value| {
            let text = untrusted(value)?;
            for reference in value["references"].as_array().into_iter().flatten() {
                if let Some(line) = destination(reference, &text)
                    && !destinations.contains(&line)
                {
                    destinations.push(line);
                }
            }
            Some(text)
        };
        if let Some(purpose) = prose(&walkthrough["purpose"]) {
            out.push(String::new());
            out.push(purpose);
        }
        for part in parts {
            let sentences = part["explanation"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|sentence| {
                    let citation = citation(&sentence["citation"])?;
                    Some((prose(&sentence["text"])?, citation))
                })
                .collect::<Vec<_>>();
            if sentences.is_empty() {
                unexplained.push(prose(&part["description"]));
                continue;
            }

            out.push(String::new());
            let heading = match (part["number"].as_u64(), prose(&part["title"])) {
                (Some(n), Some(title)) => format!("{n}. {title}"),
                (Some(n), None) => format!("Part {n}"),
                (None, Some(title)) => title,
                (None, None) => String::new(),
            };
            if !heading.is_empty() {
                out.push(style.paint(Sgr::Bold, &heading).to_string());
            }
            if let Some(description) = prose(&part["description"]) {
                out.push(format!("  {description}"));
            }
            for (text, citation) in sentences {
                out.push(format!("  {text}"));
                out.push(
                    style
                        .paint(Sgr::Dim, &format!("    {citation}"))
                        .to_string(),
                );
            }
        }
        let has_unexplained = !unexplained.is_empty();
        if has_unexplained {
            out.push(String::new());
            out.push(
                style
                    .paint(Sgr::Bold, "Changes without explanations")
                    .to_string(),
            );
            out.extend(
                unexplained
                    .into_iter()
                    .flatten()
                    .map(|text| format!("  {text}")),
            );
        }
        if !destinations.is_empty() {
            out.push(String::new());
            out.extend(destinations);
        }
        let scorecard = &walkthrough["scorecard_explanation"];
        if !truncated && let Some(text) = untrusted(&scorecard["text"]) {
            out.push(String::new());
            out.push(style.paint(Sgr::Bold, "Scorecard").to_string());
            out.push(format!("  {text}"));
            for finding in scorecard["findings"].as_array().into_iter().flatten() {
                if let Some(claim) = untrusted(&finding["claim"]) {
                    out.push(format!("  - {claim}"));
                }
            }
        }
        let notice = match (has_unexplained, truncated) {
            (true, true) => "View the files and remaining parts in the console",
            (true, false) => "View the files in the console",
            (false, true) => "The console shows the remaining parts",
            (false, false) => {
                if let Some(link) = link {
                    out.insert(header_end, link);
                }
                return Ok(out);
            }
        };
        out.push(String::new());
        out.push(link.map_or_else(|| format!("{notice}."), |link| format!("{notice}: {link}")));
        Ok(out)
    }

    /// The cited file may have moved or been deleted on the review head.
    fn citation(citation: &Value) -> Option<String> {
        let path = untrusted(&citation["path"])?;
        let location = match (
            citation["start_line"].as_u64(),
            citation["end_line"].as_u64(),
        ) {
            (Some(start), Some(end)) if end > start => format!("{path}:{start}-{end}"),
            (Some(start), _) => format!("{path}:{start}"),
            (None, _) => path,
        };
        let side = match citation["side"].as_str() {
            Some("HEAD") => "HEAD",
            Some("BASE") => "BASE",
            _ => "(side unavailable)",
        };
        let commit = citation["commit_sha"]
            .as_str()
            .filter(|sha| !sha.trim().is_empty())
            .map_or_else(|| "(commit unavailable)".to_owned(), one_line);
        Some(format!("{side} {commit}  {location}"))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        const REVIEW: &str = "0199abcd-1000-7000-8000-000000000001";
        const REPOSITORY: &str = "0199abcd-1000-7000-8000-000000000003";
        const HEAD: &str = "cccccccccccccccccccccccccccccccccccccccc";
        const LINK: &str = "https://proofline.example/orgs/by-id/o/reviews/r/walkthrough";

        fn result(walkthrough: Value) -> Value {
            json!({"structuredContent": {"ok": true, "data": {
                "review_id": REVIEW, "head_commit_sha": HEAD, "walkthrough_url": LINK,
                "walkthrough": walkthrough,
            }}})
        }

        fn stored(truncated: bool) -> Value {
            json!({
                "purpose": {"untrusted_text": "Reduce database reads."},
                "parts": [
                    {"number": 1, "title": {"untrusted_text": "Cache lookup"}, "description": null,
                     "explanation": [
                        {"text": {"untrusted_text": "The handler checks the cache first."},
                         "citation": {"repository_id": REPOSITORY, "commit_sha": HEAD, "side": "HEAD",
                            "path": {"untrusted_text": "src/cache.rs"}, "start_line": 14, "end_line": 16}},
                     ]},
                    {"number": 2, "title": {"untrusted_text": "Old\nstore\x1b[2J"},
                     "description": {"untrusted_text": "Removes the store."},
                     "explanation": [
                        {"text": {"untrusted_text": "The store is gone."},
                         "citation": {"repository_id": REPOSITORY, "commit_sha": "b", "side": "BASE",
                            "path": {"untrusted_text": "src/store.rs"}, "start_line": 3, "end_line": 3}},
                     ]},
                ],
                "truncated": truncated,
            })
        }

        #[test]
        fn a_stored_walkthrough_lists_parts_in_reading_order_with_citations() {
            let lines = render(&result(stored(false)), Style::default()).unwrap();
            assert_eq!(
                lines,
                [
                    format!("Walkthrough of review {REVIEW}"),
                    format!("Repository {REPOSITORY} at {HEAD}"),
                    LINK.to_owned(),
                    String::new(),
                    "Reduce database reads.".to_owned(),
                    String::new(),
                    "1. Cache lookup".to_owned(),
                    "  The handler checks the cache first.".to_owned(),
                    format!("    HEAD {HEAD}  src/cache.rs:14-16"),
                    String::new(),
                    "2. Old store\u{fffd}[2J".to_owned(),
                    "  Removes the store.".to_owned(),
                    "  The store is gone.".to_owned(),
                    "    BASE b  src/store.rs:3".to_owned(),
                ]
            );
            assert!(lines.iter().all(|line| !line.contains('\x1b')));
        }

        #[test]
        fn absent_and_truncated_scorecards_keep_the_older_terminal_output() {
            for truncated in [false, true] {
                let mut record = stored(truncated);
                let old = render(&result(record.clone()), Style::default()).unwrap();
                record["scorecard_explanation"] = Value::Null;
                assert_eq!(
                    render(&result(record.clone()), Style::default()).unwrap(),
                    old
                );
                if truncated {
                    record["scorecard_explanation"] = json!({
                        "text":{"untrusted_text":"A late finding."},
                        "findings":[{"claim":{"untrusted_text":"The cache is stale."}}]
                    });
                    assert_eq!(render(&result(record), Style::default()).unwrap(), old);
                }
            }
        }

        #[test]
        fn a_rename_keeps_each_side_and_never_borrows_a_missing_pin() {
            let mut record = stored(false);
            let old = &mut record["parts"][1]["explanation"][0]["citation"];
            old["path"] = json!({"untrusted_text": "old/cache.rs"});
            old["start_line"] = json!(14);
            old["end_line"] = json!(16);
            old["commit_sha"] = Value::Null;
            let lines = render(&result(record), Style::default()).unwrap();
            assert!(lines.contains(&format!("    HEAD {HEAD}  src/cache.rs:14-16")));
            assert_eq!(
                lines.last().unwrap(),
                "    BASE (commit unavailable)  old/cache.rs:14-16"
            );
        }

        #[test]
        fn citation_fields_stay_on_one_terminal_line() {
            let mut record = stored(false);
            let citation = &mut record["parts"][0]["explanation"][0]["citation"];
            citation["commit_sha"] = json!("c\n\x1b[2J");
            citation["path"] = json!({"untrusted_text": "src/\tcache.rs"});
            let lines = render(&result(record), Style::default()).unwrap();
            assert!(lines.contains(&"    HEAD c \u{fffd}[2J  src/ cache.rs:14-16".to_owned()));
        }

        #[test]
        fn unexplained_changes_follow_the_numbered_parts_and_share_the_console_link() {
            let mut record = stored(true);
            record["parts"][1]["number"] = json!(4);
            let parts = record["parts"].as_array_mut().unwrap();
            parts.insert(
                1,
                json!({"number": 2, "explanation": [],
                "description": {"untrusted_text": "Update\nthe docs."}}),
            );
            parts.insert(
                2,
                json!({"number": 3, "explanation": [],
                "description": {"untrusted_text": "[withheld: environment value]"}}),
            );
            let lines = render(&result(record), Style::default()).unwrap();
            assert!(lines.contains(&"1. Cache lookup".to_owned()));
            assert!(lines.iter().any(|line| line.starts_with("4. Old store")));
            assert!(
                !lines
                    .iter()
                    .any(|s| s.starts_with("2.") || s.starts_with("3."))
            );
            assert_eq!(lines.join("\n").matches(LINK).count(), 1);
            assert_eq!(
                &lines[lines.len() - 6..],
                [
                    String::new(),
                    "Changes without explanations".to_owned(),
                    "  Update the docs.".to_owned(),
                    "  [withheld: environment value]".to_owned(),
                    String::new(),
                    format!("View the files and remaining parts in the console: {LINK}"),
                ]
            );
        }

        #[test]
        fn only_unexplained_changes_need_no_placeholder_part_or_file_count() {
            let lines = render(&result(json!({"parts": [
                {"number": 1, "explanation": [], "title": null, "description": null},
                {"number": 2, "explanation": [], "description": {"untrusted_text": "Adjust defaults."}}
            ]})), Style::default()).unwrap();
            assert_eq!(
                lines,
                [
                    format!("Walkthrough of review {REVIEW}"),
                    format!("Head {HEAD}"),
                    String::new(),
                    "Changes without explanations".to_owned(),
                    "  Adjust defaults.".to_owned(),
                    String::new(),
                    format!("View the files in the console: {LINK}"),
                ]
            );
        }

        #[test]
        fn links_only_displayed_prose_and_never_interprets_terminal_controls() {
            let mut record = stored(false);
            let url = "https://ghe.example:8443/acme/api/pull/42";
            let title = "Cache\x1b[2J\u{202e}\nreads";
            let label = json!({"untrusted_text": title, "references": [
                {"untrusted_text": title, "url": url},
                {"untrusted_text": title, "url": "https://ghe.example/a/b/issues/5\x1b]8;;evil"},
                {"untrusted_text": title, "url": "javascript:alert(1)"},
                {"untrusted_text": title, "url": "https://ghe.example@evil.example/a/b/issues/6"},
                {"untrusted_text": "Detached", "url": "https://ghe.example/a/b/issues/7"},
            ]});
            record["parts"][0]["title"] = label.clone();
            record["parts"][0]["explanation"][0]["text"] = label;
            let lines = render(&result(record), Style::default()).unwrap();
            let shown = lines.join("\n");
            assert_eq!(shown.matches(url).count(), 1);
            assert!(shown.contains(&format!("Cache�[2J� reads  {url}")));
            assert!(!shown.contains(['\x1b', '\u{202e}']));
            assert!(
                !shown.contains("evil")
                    && !shown.contains("javascript")
                    && !shown.contains("Detached")
            );
        }

        #[test]
        fn the_review_identifies_the_repository_even_without_a_matching_citation() {
            let other = "0199abcd-1000-7000-8000-000000000004";
            for summary in [
                stored(false),
                json!({"purpose": {"untrusted_text": "Reduce reads."}, "parts": [], "truncated": false}),
                json!({"purpose": null, "parts": [], "truncated": true}),
            ] {
                let mut response = result(summary);
                response["structuredContent"]["data"]["repository_id"] = json!(other);
                let lines = render(&response, Style::default()).unwrap();
                assert_eq!(lines[1], format!("Repository {other} at {HEAD}"));
                assert!(lines.iter().any(|line| line.contains(LINK)));
            }
        }

        #[test]
        fn a_purpose_alone_is_still_a_stored_walkthrough() {
            let mut record = stored(true);
            record["parts"] = json!([]);
            let lines = render(&result(record), Style::default()).unwrap();
            assert_eq!(
                lines,
                [
                    format!("Walkthrough of review {REVIEW}"),
                    format!("Head {HEAD}"),
                    String::new(),
                    "Reduce database reads.".to_owned(),
                    String::new(),
                    format!("The console shows the remaining parts: {LINK}")
                ]
            );
        }

        #[test]
        fn no_stored_walkthrough_explains_the_current_head_and_access_requirements() {
            let mut empty = result(Value::Null);
            empty["structuredContent"]["data"]["walkthrough_url"] = Value::Null;
            assert_eq!(
                render(&empty, Style::default()).unwrap(),
                [
                    format!("Review {REVIEW} has no stored walkthrough."),
                    "Open the review in the console. On the latest review's Walkthrough tab, choose `Write a walkthrough` to request one for the reviewed commit.".to_owned(),
                    "Your organization needs access to the PR automation private beta.".to_owned(),
                    "You need write access to the repository or, on GitLab, the Developer role or higher in the project.".to_owned(),
                    "On GitHub, you can also comment `@prooflinedev walkthrough` on the pull request. This requests a walkthrough for the current head even if you selected an older review.".to_owned(),
                    "On GitHub Enterprise Server, use the installed App's configured @mention in place of `@prooflinedev`.".to_owned(),
                    "On GitLab, you can also post `@proofline walkthrough` as a merge request note. This requests a walkthrough of the latest review of the current head.".to_owned(),
                ]
            );
        }

        #[test]
        fn a_refusal_carries_the_servers_message() {
            let value = json!({"isError": true, "content": [{"type": "text", "text": "fallback"}],
                "structuredContent": {"ok": false, "error": {"code": "NOT_FOUND", "message": "Review not found."}}});
            assert_eq!(refusal(&value), "Review not found.");
            assert!(render(&value, Style::default()).is_err());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refusal(detail: &str, code: Option<&str>) -> ApiError {
        ApiError::Problem {
            origin: "https://proofline.example".to_owned(),
            status: 403,
            detail: detail.to_owned(),
            code: code.map(str::to_owned),
            problem_type: None,
            configuration: None,
            retry_after: None,
        }
    }

    #[test]
    fn a_private_beta_refusal_skips_the_mcp_fallback() {
        assert!(private_beta(&refusal(
            "Investigations are in private beta.",
            Some("private_beta_required")
        )));
        assert!(private_beta(&refusal(
            "Investigations are in private beta for this organization. An organization administrator can request access in the console.",
            None
        )));
    }

    #[test]
    fn other_refusals_keep_the_mcp_fallback() {
        assert!(!private_beta(&refusal(
            "This token does not hold investigations:request.",
            Some("scope_required")
        )));
        assert!(!private_beta(&refusal(
            "Ask an environment question with your own personal token.",
            None
        )));
    }
}
