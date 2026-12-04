//! `proofline init`: the one command the console's setup prompt runs. It
//! signs in, waits for the organization's GitHub App installation, and prints
//! the setup brief. It reads installation only through `get_setup_status`.

use std::io::Write as _;
use std::time::Duration;

use clap::Args;
use secrecy::SecretString;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::api::{ApiError, Http, McpHttpError};
use crate::credentials::{self, Credential};
use crate::device::{self, DeviceError};
use crate::mcp::{self, McpError};
use crate::{LoginArgs, StorageRefused, Verdict, config, login, say, setup};

/// Blocker codes for an organization with no usable installation yet: none
/// exists, or an owner has not approved the requested one.
const WAITING: [&str; 2] = ["GITHUB_NOT_INSTALLED", "GITHUB_APPROVAL_PENDING"];
const DEFAULT_POLL: Duration = Duration::from_secs(5);
const MAX_POLL: Duration = Duration::from_secs(30);

#[derive(Debug, Args)]
pub(crate) struct InitArgs {
    /// Minutes to wait for the GitHub App installation. 0 checks once.
    #[arg(long, default_value_t = 15, value_name = "MINUTES")]
    timeout: u64,
    /// Print the sign-in and install addresses instead of opening a browser.
    #[arg(long)]
    no_browser: bool,
    /// The organization to sign in to, as github/LOGIN, when a browser
    /// sign-in is needed.
    #[arg(long, value_name = "github/LOGIN")]
    organization: Option<String>,
}

/// Why `init` stopped short. Each maps to its own exit code.
#[derive(Debug)]
enum Stop {
    /// The person or Proofline refused the sign-in, or refused the token.
    Refused(String),
    /// Proofline could not be reached, failed or sent an unreadable answer.
    Unavailable(String),
}

/// What one setup status read says about the GitHub App.
#[derive(Debug, PartialEq, Eq)]
enum Installation {
    Recorded,
    /// No installation yet, with the address that installs the App.
    Missing {
        install_url: Option<String>,
    },
}

pub(crate) async fn run(
    http: Http,
    token: Option<SecretString>,
    org: Option<Uuid>,
    args: &InitArgs,
) -> anyhow::Result<Verdict> {
    let wait = Duration::from_secs(args.timeout.saturating_mul(60));
    if tokio::time::Instant::now().checked_add(wait).is_none() {
        anyhow::bail!("--timeout is too large");
    }
    let outcome = match sign_in(&http, token, org, args).await? {
        Ok((credential, reused)) => {
            match wait_for_installation(&http, &credential, args, wait).await {
                // A stored sign-in's setup grant ends with the browser session
                // that approved it; a fresh sign-in renews it.
                Err(Stop::Refused(reason)) if reused => {
                    say(&format!(
                        "The stored sign-in was refused for setup ({reason}). Signing in again."
                    ));
                    match device_sign_in(&http, org, args).await? {
                        Ok(credential) => {
                            wait_for_installation(&http, &credential, args, wait).await
                        }
                        Err(stop) => Err(stop),
                    }
                }
                outcome => outcome,
            }
        }
        Err(stop) => Err(stop),
    };
    Ok(match outcome {
        Ok(true) => {
            say("The GitHub App is installed. The setup brief follows.");
            write!(std::io::stdout().lock(), "{}", setup::GUIDE)?;
            Verdict::Done
        }
        Ok(false) => {
            say(&format!(
                "The GitHub App installation was not recorded within {} minutes. Install it at the address above, then run `proofline init` again.",
                args.timeout
            ));
            Verdict::NotComplete
        }
        Err(Stop::Refused(reason)) => {
            say(&format!("proofline: {reason}"));
            say("`proofline setup guide` prints the setup brief without a sign-in.");
            Verdict::Refused
        }
        Err(Stop::Unavailable(reason)) => {
            say(&format!("proofline: {reason}"));
            Verdict::Unavailable
        }
    })
}

/// The credential to set up with, and whether it is a reused stored sign-in.
/// The outer error is a local failure, such as a keychain write.
async fn sign_in(
    http: &Http,
    token: Option<SecretString>,
    org: Option<Uuid>,
    args: &InitArgs,
) -> anyhow::Result<Result<(Credential, bool), Stop>> {
    if token.is_some() {
        return Ok(credentials::load(http.origin(), token, org)
            .await
            .map(|credential| (credential, false))
            .map_err(|error| Stop::Refused(error.to_string())));
    }
    if let Ok(stored) = credentials::load(http.origin(), None, org).await
        && reusable(&stored, device::now())
    {
        say(&format!(
            "Using the stored sign-in for organization {}.",
            stored.organization_id
        ));
        return Ok(Ok((stored, true)));
    }
    Ok(device_sign_in(http, org, args)
        .await?
        .map(|credential| (credential, false)))
}

/// A stored sign-in serves setup while it holds `setup:write` and has not
/// expired.
fn reusable(stored: &Credential, now: u64) -> bool {
    stored
        .scope
        .as_deref()
        .is_some_and(|scope| scope.split_whitespace().any(|scope| scope == "setup:write"))
        && stored.expires_at.is_none_or(|expires_at| expires_at > now)
}

async fn device_sign_in(
    http: &Http,
    org: Option<Uuid>,
    args: &InitArgs,
) -> anyhow::Result<Result<Credential, Stop>> {
    let login_args = LoginArgs {
        scopes: config::SETUP_SCOPES.map(str::to_owned).to_vec(),
        no_browser: args.no_browser,
        organization: args.organization.clone(),
    };
    match login(http, &login_args, org, false).await {
        Ok(credential) => Ok(Ok(credential)),
        Err(error) => sign_in_stop(error).map(Err),
    }
}

/// Sorts a failed sign-in into a refusal, an unavailable Proofline, or a
/// local failure that stays an error.
fn sign_in_stop(error: anyhow::Error) -> anyhow::Result<Stop> {
    if let Some(StorageRefused(message)) = error.downcast_ref::<StorageRefused>() {
        return Ok(Stop::Refused(message.clone()));
    }
    let Some(device) = error.downcast_ref::<DeviceError>() else {
        return Err(error);
    };
    Ok(match device {
        DeviceError::Api(api) if unavailable(api) => Stop::Unavailable(device.to_string()),
        _ => Stop::Refused(device.to_string()),
    })
}

fn unavailable(error: &ApiError) -> bool {
    error
        .status()
        .is_none_or(|status| status >= 500 || status == 429)
}

/// Reads setup status until it records an installation or `wait` passes.
/// The wait starts after sign-in, so a slow approval does not shorten it.
/// `Ok(false)` means the wait passed first.
async fn wait_for_installation(
    http: &Http,
    credential: &Credential,
    args: &InitArgs,
    wait: Duration,
) -> Result<bool, Stop> {
    let deadline = tokio::time::Instant::now() + wait;
    let mut announced = None;
    loop {
        let status = setup_status(http, credential).await?;
        let Installation::Missing { install_url } = installation(&status) else {
            return Ok(true);
        };
        if announced.as_ref() != Some(&install_url) {
            announce(install_url.as_deref(), args.no_browser);
            announced = Some(install_url);
        }
        let pause = poll_interval(&status);
        if tokio::time::Instant::now() + pause > deadline {
            return Ok(false);
        }
        tokio::time::sleep(pause).await;
    }
}

fn announce(install_url: Option<&str>, no_browser: bool) {
    let Some(address) = install_url else {
        say(
            "The organization has no GitHub App installation, and setup status names no install address. Run `proofline setup` to open installation. Waiting for the installation...",
        );
        return;
    };
    let opened = !no_browser
        && address
            .parse::<url::Url>()
            .is_ok_and(|address| webbrowser::open(address.as_str()).is_ok());
    say(if opened {
        "The organization has no GitHub App installation. Install it in the browser window that opened. If none did, open this address:"
    } else {
        "The organization has no GitHub App installation. Open this address in a browser to install it:"
    });
    say(address);
    say("Waiting for the installation...");
}

async fn setup_status(http: &Http, credential: &Credential) -> Result<Value, Stop> {
    let value = match mcp::call(http, credential, "get_setup_status", json!({})).await {
        Ok(value) => value,
        Err(McpError::Http(McpHttpError::Http(status @ (401 | 403)))) => {
            return Err(Stop::Refused(format!(
                "Proofline refused the token with HTTP {status}"
            )));
        }
        Err(error) => return Err(Stop::Unavailable(format!("setup status: {error}"))),
    };
    if value.get("isError").and_then(Value::as_bool) != Some(true) {
        return value
            .pointer("/structuredContent/data")
            .cloned()
            .ok_or_else(|| Stop::Unavailable("setup status returned no data".to_owned()));
    }
    let error = value.pointer("/structuredContent/error");
    let message = error
        .and_then(|error| error.get("message"))
        .and_then(Value::as_str)
        .map_or_else(
            || "setup status was refused".to_owned(),
            crate::text::one_line,
        );
    Err(
        match error
            .and_then(|error| error.get("code"))
            .and_then(Value::as_str)
        {
            Some("NOT_AUTHORIZED") => Stop::Refused(format!(
                "{message}. Setup needs a browser-approved sign-in with setup:write; a personal token cannot carry it"
            )),
            _ => Stop::Unavailable(format!("setup status: {message}")),
        },
    )
}

/// Whether setup status records a GitHub App installation, read from its
/// blockers.
fn installation(status: &Value) -> Installation {
    let blockers = status
        .get("blockers")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let Some(blocker) = blockers.iter().find(|blocker| {
        blocker
            .get("code")
            .and_then(Value::as_str)
            .is_some_and(|code| WAITING.contains(&code))
    }) else {
        return Installation::Recorded;
    };
    let install_url = blocker
        .pointer("/action/external_url")
        .or_else(|| status.get("github_repository_access_url"))
        .and_then(Value::as_str)
        .filter(|address| address.starts_with("https://"))
        .map(str::to_owned);
    Installation::Missing { install_url }
}

/// The pause the server asks for between reads, within bounds.
fn poll_interval(status: &Value) -> Duration {
    status
        .get("refresh_after_ms")
        .and_then(Value::as_u64)
        .map_or(DEFAULT_POLL, |ms| {
            Duration::from_millis(ms).clamp(Duration::from_secs(1), MAX_POLL)
        })
}

#[cfg(test)]
mod tests {
    use secrecy::SecretString;
    use serde_json::json;
    use uuid::Uuid;

    use super::{
        DEFAULT_POLL, Installation, MAX_POLL, Stop, installation, poll_interval, reusable,
        sign_in_stop,
    };
    use crate::StorageRefused;
    use crate::api::ApiError;
    use crate::credentials::{Credential, Source};
    use crate::device::DeviceError;

    const INSTALL: &str = "https://github.com/apps/proofline/installations/new";

    #[test]
    fn a_missing_or_pending_installation_waits_with_its_install_address() {
        for code in ["GITHUB_NOT_INSTALLED", "GITHUB_APPROVAL_PENDING"] {
            let status = json!({"blockers": [
                {"code": "MODEL_MISSING"},
                {"code": code, "action": {"label": "Install the GitHub App", "external_url": INSTALL}},
            ]});
            assert_eq!(
                installation(&status),
                Installation::Missing {
                    install_url: Some(INSTALL.to_owned())
                },
                "{code}"
            );
        }
    }

    #[test]
    fn the_repository_access_address_stands_in_for_a_missing_action() {
        let status = json!({
            "blockers": [{"code": "GITHUB_NOT_INSTALLED"}],
            "github_repository_access_url": INSTALL,
        });
        assert_eq!(
            installation(&status),
            Installation::Missing {
                install_url: Some(INSTALL.to_owned())
            }
        );
        let unsafe_address = json!({"blockers": [
            {"code": "GITHUB_NOT_INSTALLED", "action": {"external_url": "javascript:alert(1)"}},
        ]});
        assert_eq!(
            installation(&unsafe_address),
            Installation::Missing { install_url: None }
        );
    }

    #[test]
    fn other_blockers_do_not_hold_an_installed_organization() {
        for status in [
            json!({"blockers": []}),
            json!({}),
            json!({"blockers": [{"code": "GITHUB_INSTALLATION_SUSPENDED"}, {"code": "MODEL_MISSING"}]}),
        ] {
            assert_eq!(installation(&status), Installation::Recorded, "{status}");
        }
    }

    #[test]
    fn polling_follows_the_server_within_bounds() {
        assert_eq!(poll_interval(&json!({})), DEFAULT_POLL);
        assert_eq!(poll_interval(&json!({"refresh_after_ms": 10})).as_secs(), 1);
        assert_eq!(
            poll_interval(&json!({"refresh_after_ms": 3000})).as_secs(),
            3
        );
        assert_eq!(
            poll_interval(&json!({"refresh_after_ms": 600_000})),
            MAX_POLL
        );
    }

    fn stored(scope: &str, expires_at: Option<u64>) -> Credential {
        Credential {
            token: SecretString::from("pld_init_fixture"),
            organization_id: Uuid::nil(),
            scope: Some(scope.to_owned()),
            expires_at,
            source: Source::Keychain,
        }
    }

    #[test]
    fn only_an_unexpired_setup_sign_in_is_reused() {
        assert!(reusable(
            &stored("reviews:read setup:write", Some(200)),
            100
        ));
        assert!(reusable(&stored("setup:write", None), 100));
        assert!(!reusable(
            &stored("reviews:read setup:write", Some(100)),
            100
        ));
        assert!(!reusable(&stored("reviews:read findings:read", None), 100));
    }

    fn problem(status: u16) -> ApiError {
        ApiError::Problem {
            origin: "https://proofline.example".to_owned(),
            status,
            detail: "detail".to_owned(),
            code: None,
            problem_type: None,
            configuration: None,
        }
    }

    #[test]
    fn sign_in_failures_sort_into_refused_and_unavailable() {
        let refused = [
            anyhow::Error::new(StorageRefused("no keychain".to_owned())),
            anyhow::Error::new(DeviceError::Expired),
            anyhow::Error::new(DeviceError::Refused("denied".to_owned())),
            anyhow::Error::new(DeviceError::Api(problem(400))),
        ];
        for error in refused {
            assert!(matches!(sign_in_stop(error), Ok(Stop::Refused(_))));
        }
        let unavailable = [
            DeviceError::Api(problem(503)),
            DeviceError::Api(problem(429)),
            DeviceError::Api(ApiError::Transport {
                origin: "https://proofline.example".to_owned(),
                reason: "refused".to_owned(),
            }),
        ];
        for error in unavailable {
            assert!(matches!(
                sign_in_stop(anyhow::Error::new(error)),
                Ok(Stop::Unavailable(_))
            ));
        }
        assert!(sign_in_stop(anyhow::anyhow!("keychain write failed")).is_err());
    }
}
