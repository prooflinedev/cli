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
        format!("{:x}", hasher.finalize())
    }
}

/// A personal grant can start an investigation without any MCP scopes.
/// Proofline classifies the question and checks the grant on the server.
pub(crate) async fn ask(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    args: AskArgs,
    style: Style,
) -> anyhow::Result<Verdict> {
    let view: Option<(View, bool, Style)> = Some((render::code_answer, args.json, style));
    let credential = credentials::mcp_credential(&origin, token, org).await?;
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
fn print<F>(value: &Value, view: Option<(F, bool, Style)>) -> anyhow::Result<Verdict>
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
    (name, arguments): Request,
) -> anyhow::Result<Verdict> {
    let credential = credentials::mcp_credential(&origin, token, org).await?;
    let value = mcp::call(&Http::new(origin)?, &credential, name, arguments).await?;
    print(&value, None::<(View, bool, Style)>)
}

/// As [`run`], with a terminal view of the tool result.
pub(crate) async fn read<F>(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    (name, arguments): Request,
    view: (F, bool, Style),
) -> anyhow::Result<Verdict>
where
    F: FnOnce(&Value, Style) -> anyhow::Result<Vec<String>>,
{
    let credential = credentials::mcp_credential(&origin, token, org).await?;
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
