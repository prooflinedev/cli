//! Clerk sign-in for `proofline login` and `proofline init`. The deployment
//! decides whether a run signs in through Clerk: its console publishes the
//! issuer and public client ID and says whether Clerk is its default sign-in.
//! A run can opt in before that, or supply both settings itself.
//!
//! The person signs in at Clerk in a browser on this machine (the PKCE flow),
//! or on Proofline's device page when no browser can open here. Both ask for a
//! token for Proofline's API resource and no scopes: a Clerk token carries the
//! person's full access, and a narrower sign-in exchanges it for a scoped
//! Proofline token with [`exchange`]. A sign-in for `setup:write` or
//! `org:configure` asks Clerk for its scopes ([`approved_scopes`]), so
//! Proofline's page shows them to the administrator who approves them. An
//! unscoped sign-in keeps Clerk's refresh token, and [`renew`] replaces its
//! access token once it expires.

use std::time::Duration;

use anyhow::Context as _;
use secrecy::{ExposeSecret as _, SecretString};
use url::Url;
use uuid::Uuid;

use crate::api::Http;
pub use crate::clerk_pkce::SignIn;
use crate::clerk_pkce::{BrowserUnavailable, PublicClient, browser_available, open_browser};
use crate::credentials::{Credential, Renewal, Resource};
use crate::device::{self, DeviceError, clerk};
use crate::origin::Origin;
use crate::progress::Wait;

pub const ISSUER_VARIABLE: &str = "PROOFLINE_CLERK_ISSUER";
pub const DISCOVERY_VARIABLE: &str = "PROOFLINE_CLERK_DISCOVERY";
pub const CLIENT_ID_VARIABLE: &str = "PROOFLINE_CLERK_CLIENT_ID";

/// How long the browser flow waits for the person to finish at Clerk.
const BROWSER_TIMEOUT: Duration = Duration::from_secs(300);

/// The Clerk instance and public application this run signs in with.
#[derive(Debug)]
pub struct Settings {
    issuer: Origin,
    client_id: String,
}

/// Where this run gets its Clerk settings.
#[derive(Debug)]
pub enum Config {
    /// Both variables are set, and the deployment is not asked.
    Explicit(Settings),
    /// `PROOFLINE_CLERK_DISCOVERY=1`: sign in through Clerk with the settings
    /// the deployment publishes, whether or not Clerk is its default.
    Deployment,
    /// No variable is set: the deployment says whether sign-in uses Clerk.
    Default,
}

/// What a deployment publishes at `/auth/clerk/cli-config`.
struct Published {
    settings: Settings,
    /// Whether a run that did not opt in signs in through Clerk.
    default: bool,
}

impl Config {
    /// Reads the run's choice from the environment.
    pub fn from_environment() -> anyhow::Result<Self> {
        Self::from_variables(|name| std::env::var(name).ok())
    }

    /// Reads the run's choice from the variables `read` returns, as
    /// [`Self::from_environment`] does; `doctor --env` checks the same choice.
    pub(crate) fn from_variables(read: impl Fn(&str) -> Option<String>) -> anyhow::Result<Self> {
        let variable = |name| {
            read(name)
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
        };
        let explicit = Self::read(variable(ISSUER_VARIABLE), variable(CLIENT_ID_VARIABLE))?;
        Ok(explicit.unwrap_or_else(|| {
            if read(DISCOVERY_VARIABLE).is_some_and(|value| value == "1") {
                Self::Deployment
            } else {
                Self::Default
            }
        }))
    }

    /// One variable without the other is refused: half an opt-in must not
    /// fall back to the other sign-in unnoticed.
    pub fn read(issuer: Option<String>, client_id: Option<String>) -> anyhow::Result<Option<Self>> {
        let (issuer, client_id) = match (issuer, client_id) {
            (None, None) => return Ok(None),
            (Some(issuer), Some(client_id)) => (issuer, client_id),
            (set, _) => {
                let (set, missing) = if set.is_some() {
                    (ISSUER_VARIABLE, CLIENT_ID_VARIABLE)
                } else {
                    (CLIENT_ID_VARIABLE, ISSUER_VARIABLE)
                };
                anyhow::bail!(
                    "{set} is set but {missing} is not; set both to sign in through Clerk, or neither"
                );
            }
        };
        let issuer = Origin::parse(&issuer)
            .with_context(|| format!("{ISSUER_VARIABLE} does not name a Clerk issuer"))?;
        Ok(Some(Self::Explicit(Settings { issuer, client_id })))
    }

    /// The settings a new sign-in uses, or `None` when it is Proofline's own
    /// device sign-in: the run did not opt in, and the deployment publishes
    /// no Clerk settings or does not make Clerk its default. An opted-in run
    /// never falls back; a deployment without settings refuses it.
    pub async fn for_sign_in(self, http: &Http) -> anyhow::Result<Option<Settings>> {
        self.settings(http, Published::selected_for_sign_in).await
    }

    /// The settings that renew a kept sign-in, whichever sign-in is the
    /// deployment's default now.
    async fn for_renewal(self, http: &Http) -> anyhow::Result<Option<Settings>> {
        self.settings(http, |_, _| true).await
    }

    async fn settings(
        self,
        http: &Http,
        usable: impl FnOnce(&Published, bool) -> bool,
    ) -> anyhow::Result<Option<Settings>> {
        let required = match self {
            Self::Explicit(settings) => return Ok(Some(settings)),
            Self::Deployment => true,
            Self::Default => false,
        };
        let published = Published::read(http).await.with_context(|| {
            format!(
                "could not read /auth/clerk/cli-config from {}",
                http.origin()
            )
        })?;
        match published {
            Some(published) => Ok(usable(&published, required).then_some(published.settings)),
            None if required => anyhow::bail!(
                "{} publishes no Clerk sign-in settings at /auth/clerk/cli-config (HTTP 404); unset {DISCOVERY_VARIABLE} to use its own sign-in",
                http.origin()
            ),
            None => Ok(None),
        }
    }
}

impl Published {
    fn selected_for_sign_in(&self, required: bool) -> bool {
        required || self.default
    }

    /// `None` when the deployment answers HTTP 404: it has no Clerk sign-in.
    async fn read(http: &Http) -> anyhow::Result<Option<Self>> {
        let url = http.origin().join(["auth", "clerk", "cli-config"]);
        let (reply, _) = http.send(http.get(url)).await?;
        if reply.status == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !reply.status.is_success() {
            return Err(http.problem(&reply).into());
        }
        Self::parse(&reply.body).map(Some)
    }

    /// Reads a `/auth/clerk/cli-config` answer under the rules sign-in uses.
    fn parse(body: &[u8]) -> anyhow::Result<Self> {
        #[derive(serde::Deserialize)]
        struct Response {
            issuer: String,
            client_id: String,
            #[serde(default)]
            default: bool,
        }

        let response: Response = serde_json::from_slice(body)?;
        let issuer = Origin::parse(&response.issuer)
            .map_err(|_| anyhow::anyhow!("issuer must be a Clerk origin"))?;
        let client_id = response.client_id.trim();
        anyhow::ensure!(!client_id.is_empty(), "client_id is empty");
        Ok(Self {
            settings: Settings {
                issuer,
                client_id: client_id.to_owned(),
            },
            default: response.default,
        })
    }
}

/// The published issuer a new sign-in would use, or `None` for device sign-in.
pub(crate) fn published_issuer(body: &[u8], required: bool) -> anyhow::Result<Option<Origin>> {
    let published = Published::parse(body)?;
    Ok(published
        .selected_for_sign_in(required)
        .then_some(published.settings.issuer))
}

impl Settings {
    pub(crate) const fn issuer(&self) -> &Origin {
        &self.issuer
    }

    /// What renews a sign-in these settings issued with `refresh_token`.
    pub(crate) fn renewal(&self, refresh_token: SecretString) -> Renewal {
        Renewal {
            refresh_token,
            issuer: self.issuer.clone(),
            client_id: self.client_id.clone(),
        }
    }
}

/// The Proofline API resource a CLI token names as its audience.
fn api_resource(proofline: &Origin) -> Url {
    resource_url(proofline, Resource::Api)
}

fn resource_url(proofline: &Origin, resource: Resource) -> Url {
    match resource {
        Resource::Api => proofline.join(["api"]),
        Resource::Mcp => proofline.join(["mcp"]),
    }
}

/// Why a kept Clerk sign-in was not renewed.
#[derive(Debug, thiserror::Error)]
pub(crate) enum RenewalError {
    /// This run is not configured for the issuer and client that issued the
    /// sign-in, so its refresh token goes nowhere.
    #[error("this run's Clerk settings name another issuer or client")]
    OtherClient,
    /// Clerk refused the refresh token, which expired or was revoked.
    #[error("Clerk refused the refresh token")]
    Refused,
    #[error(transparent)]
    Failed(anyhow::Error),
}

/// Renews an expired sign-in for exactly `resource` at `proofline` with the
/// refresh token it kept. The refresh token goes only to the token endpoint
/// of the issuer that issued it, for the same public client, and only when
/// this run's Clerk settings still name both. One request, never repeated.
pub(crate) async fn renew(
    proofline: &Origin,
    resource: Resource,
    renewal: &Renewal,
) -> Result<clerk::Tokens, RenewalError> {
    let settings = Config::from_environment()
        .map_err(RenewalError::Failed)?
        .for_renewal(
            &Http::new(proofline.clone()).map_err(|error| RenewalError::Failed(error.into()))?,
        )
        .await
        .map_err(RenewalError::Failed)?
        .ok_or(RenewalError::OtherClient)?;
    if settings.issuer.as_key() != renewal.issuer.as_key()
        || settings.client_id != renewal.client_id
    {
        return Err(RenewalError::OtherClient);
    }
    let failed = |error: DeviceError| match error {
        DeviceError::Refused(_) => RenewalError::Refused,
        error => RenewalError::Failed(error.into()),
    };
    let issuer = Http::new(settings.issuer).map_err(|error| RenewalError::Failed(error.into()))?;
    let document = clerk::document(&issuer).await.map_err(failed)?;
    let token_endpoint = clerk::token_metadata(&issuer, &document).map_err(failed)?;
    let resource = resource_url(proofline, resource);
    clerk::refresh(
        &issuer,
        &token_endpoint,
        &settings.client_id,
        &renewal.refresh_token,
        &resource,
    )
    .await
    .map_err(failed)
}

/// Proofline's own device page with the code filled in, shown in place of
/// Clerk's `verification_uri`.
fn device_page(proofline: &Origin, user_code: &str) -> Url {
    let mut url = proofline.join(["auth", "clerk", "device"]);
    url.query_pairs_mut().append_pair("user_code", user_code);
    url
}

/// What the device flow prints while it waits. The address stands alone on
/// its line, as in [`crate::sign_in_lines`].
fn device_lines(code: &str, address: &Url) -> [String; 4] {
    [
        format!("Your sign-in code is {code}."),
        "Open this address in a browser to approve it:".to_owned(),
        address.to_string(),
        "Choose the organizations this sign-in may reach there. Waiting for approval...".to_owned(),
    ]
}

/// The scopes a scoped sign-in asks Clerk for. `setup:write` and
/// `org:configure` act for the browser session that approves them, so the
/// approval page must show the request: Clerk gets every scope, and the
/// exchange accepts the token only with that approval. Any other sign-in asks
/// Clerk for none and narrows at the exchange alone.
#[must_use]
pub fn approved_scopes(scopes: &[String]) -> &[String] {
    if scopes
        .iter()
        .any(|scope| matches!(scope.as_str(), "setup:write" | "org:configure"))
    {
        scopes
    } else {
        &[]
    }
}

/// Signs the person in at Clerk for the API of `proofline`: in a browser
/// here when `browser` allows it and one opens, with the device flow
/// otherwise. `scopes` are the ones Clerk is asked for. `say` prints progress.
pub async fn sign_in(
    proofline: &Origin,
    config: &Settings,
    browser: bool,
    scopes: &[String],
    say: impl Fn(&str),
) -> anyhow::Result<SignIn> {
    let issuer = Http::new(config.issuer.clone())?;
    let document = clerk::document(&issuer).await?;
    let resource = api_resource(proofline);
    if browser && browser_available() {
        let client = browser_client(config, &issuer, &document, resource.clone())?;
        say("Finish signing in to Proofline in the browser window that opens. Waiting...");
        let signing_in = Wait::start("Waiting for the browser sign-in")
            .during(client.authorize_sign_in(scopes, BROWSER_TIMEOUT))
            .await;
        match signing_in {
            Ok(signed) => return Ok(signed),
            Err(error) if error.is::<BrowserUnavailable>() => say("No browser could open here."),
            Err(error) => return Err(error),
        }
    }
    let metadata = clerk::device_metadata(&issuer, &document)?;
    let challenge = clerk::start(&issuer, &metadata, &config.client_id, scopes, &resource).await?;
    let address = device_page(proofline, challenge.user_code.expose_secret());
    for line in device_lines(challenge.user_code.expose_secret(), &address) {
        say(&line);
    }
    let tokens = Wait::start("Waiting for approval")
        .during(clerk::finish(
            &issuer,
            &metadata,
            &config.client_id,
            &challenge,
            &resource,
        ))
        .await?;
    Ok(SignIn {
        access_token: tokens.access_token,
        refresh_token: tokens.refresh_token,
        expires_at: tokens.expires_at,
    })
}

/// Clerk's device grant cannot issue the audience the shared MCP resource requires.
pub(crate) async fn sign_in_mcp(
    proofline: &Origin,
    config: &Settings,
    port: Option<u16>,
    say: impl Fn(&str),
) -> anyhow::Result<SignIn> {
    let issuer = Http::new(config.issuer.clone())?;
    let document = clerk::document(&issuer).await?;
    let resource = resource_url(proofline, Resource::Mcp);
    let client = browser_client(config, &issuer, &document, resource)?;
    let open = |url: Url, port| async move {
        if browser_available() {
            say("Finish signing in for MCP in the browser window that opens.");
            if open_browser(url.clone()).await.is_ok() {
                return Ok(());
            }
        }
        say(&format!(
            "Listening for the MCP callback on 127.0.0.1:{port}."
        ));
        say(
            "If connected over SSH, run this on your own machine. Replace SSH_HOST with your SSH destination.",
        );
        say(&format!("ssh -L {port}:127.0.0.1:{port} -N SSH_HOST"));
        say(
            "Open this address in your browser and keep any SSH forward running until sign-in finishes.",
        );
        say(url.as_str());
        Ok(())
    };
    Wait::start("Waiting for the browser sign-in")
        .during(client.authorize_with(&[], BROWSER_TIMEOUT, port.unwrap_or(0), open))
        .await
}

fn browser_client(
    config: &Settings,
    issuer: &Http,
    document: &[u8],
    resource: Url,
) -> anyhow::Result<PublicClient> {
    let (authorization_endpoint, token_endpoint) = clerk::browser_metadata(issuer, document)?;
    Ok(PublicClient {
        client_id: config.client_id.clone(),
        authorization_endpoint,
        token_endpoint,
        resource,
    })
}

/// Exchanges a Clerk access token for a Proofline CLI token limited to
/// `scopes`, in `organization` when one is selected. The answer is the one
/// `/auth/device/token` gives, checked against `requested` the same way. A
/// refusal carries the server's message.
pub async fn exchange(
    http: &Http,
    access_token: &SecretString,
    organization: Option<&str>,
    scopes: &[String],
    requested: Option<Uuid>,
) -> Result<Credential, DeviceError> {
    let url = http.origin().join(["auth", "clerk", "cli-token"]);
    let mut body = serde_json::Map::new();
    if let Some(organization) = organization {
        body.insert("organization".to_owned(), serde_json::json!(organization));
    }
    body.insert("scopes".to_owned(), serde_json::json!(scopes));
    let request = http
        .post(url)
        .bearer_auth(access_token.expose_secret())
        .json(&body);
    let (reply, _) = http.send(request).await?;
    if !reply.status.is_success() {
        return Err(http.problem(&reply).into());
    }
    device::issued(http, &reply, requested)
}

/// One organization an unscoped Clerk sign-in can act in.
#[derive(Debug, serde::Deserialize)]
pub struct Organization {
    pub id: Uuid,
    pub name: String,
}

/// Asks Proofline which organizations the signed-in account can act in with
/// this Clerk token, for a sign-in that named none.
pub async fn organizations(
    http: &Http,
    access_token: &SecretString,
) -> Result<Vec<Organization>, DeviceError> {
    #[derive(serde::Deserialize)]
    struct Listed {
        organizations: Vec<Organization>,
    }
    let url = http.origin().join(["auth", "clerk", "cli-organizations"]);
    let request = http.get(url).bearer_auth(access_token.expose_secret());
    let (reply, _) = http.send(request).await?;
    if !reply.status.is_success() {
        return Err(http.problem(&reply).into());
    }
    let listed = serde_json::from_slice::<Listed>(&reply.body)
        .map_err(|_| http.protocol("the organization list is not valid JSON"))?;
    Ok(listed.organizations)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(issuer: Option<&str>, client_id: Option<&str>) -> anyhow::Result<Option<Config>> {
        Config::read(issuer.map(str::to_owned), client_id.map(str::to_owned))
    }

    #[test]
    fn explicit_settings_need_both_variables() {
        assert!(read(None, None).unwrap().is_none());
        let Some(Config::Explicit(config)) =
            read(Some("https://clerk.example.com"), Some("cli")).unwrap()
        else {
            panic!("expected explicit settings")
        };
        assert_eq!(config.issuer.to_string(), "https://clerk.example.com");
        assert_eq!(config.client_id, "cli");
    }

    #[test]
    fn half_an_opt_in_names_the_missing_variable() {
        let error = read(Some("https://clerk.example.com"), None).unwrap_err();
        assert!(
            error
                .to_string()
                .starts_with("PROOFLINE_CLERK_ISSUER is set but PROOFLINE_CLERK_CLIENT_ID is not"),
            "{error}"
        );
        let error = read(None, Some("cli")).unwrap_err();
        assert!(
            error
                .to_string()
                .starts_with("PROOFLINE_CLERK_CLIENT_ID is set but PROOFLINE_CLERK_ISSUER is not"),
            "{error}"
        );
    }

    #[test]
    fn an_issuer_that_is_no_origin_is_refused() {
        for issuer in [
            "clerk.example.com",
            "http://clerk.example.com",
            "https://clerk.example.com/oauth",
        ] {
            let error = read(Some(issuer), Some("cli")).unwrap_err();
            assert!(
                error.to_string().contains("PROOFLINE_CLERK_ISSUER"),
                "{error}"
            );
        }
    }

    #[test]
    fn only_a_delegated_sign_in_asks_clerk_for_its_scopes() {
        let scopes = |names: &[&str]| {
            names
                .iter()
                .map(|name| (*name).to_owned())
                .collect::<Vec<_>>()
        };
        assert!(approved_scopes(&scopes(&["reviews:read", "findings:read"])).is_empty());
        for delegated in ["setup:write", "org:configure"] {
            let asked = scopes(&["reviews:read", delegated]);
            assert_eq!(approved_scopes(&asked), asked.as_slice());
        }
    }

    #[test]
    fn the_device_address_is_proofline_s_page_with_the_code() {
        let proofline = Origin::parse("https://proofline.example").unwrap();
        let address = device_page(&proofline, "BCDF-GHJK");
        assert_eq!(
            address.as_str(),
            "https://proofline.example/auth/clerk/device?user_code=BCDF-GHJK"
        );
        assert_eq!(device_lines("BCDF-GHJK", &address)[2], address.as_str());
        assert_eq!(
            api_resource(&proofline).as_str(),
            "https://proofline.example/api"
        );
    }
}
