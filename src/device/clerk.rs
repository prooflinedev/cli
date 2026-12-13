//! Device sign-in against Clerk as the authorization server, for a machine
//! where no browser can open. The CLI is a public client: it sends its client
//! ID and no secret. Every request goes to the issuer's own origin, at the
//! endpoints the issuer's metadata advertises. The same metadata names the
//! endpoints of the browser flow in [`crate::clerk_pkce`].
//!
//! The tokens return as Clerk issued them. A Clerk organization claim is not
//! a Proofline organization, so nothing here reads one.

use reqwest::header;
use secrecy::{ExposeSecret as _, SecretString};
use serde::Deserialize;
use url::Url;

use super::{Attempt, Challenge, DeviceError, GRANT, now, oauth_error, poll};
use crate::api::{Http, Reply};
use crate::origin::Origin;
use crate::text::terminal_safe;

/// The interval RFC 8628 gives a response that names none.
const DEFAULT_INTERVAL_SECONDS: u64 = 5;
const FORM: &str = "application/x-www-form-urlencoded";

/// The endpoints an issuer advertises for the device grant.
#[derive(Debug)]
pub struct Metadata {
    device_authorization_endpoint: Url,
    token_endpoint: Url,
}

#[derive(Deserialize)]
struct MetadataBody {
    issuer: String,
    authorization_endpoint: Option<String>,
    device_authorization_endpoint: Option<String>,
    token_endpoint: Option<String>,
    #[serde(default)]
    grant_types_supported: Vec<String>,
}

#[derive(Deserialize)]
struct ChallengeBody {
    device_code: String,
    user_code: String,
    verification_uri: String,
    verification_uri_complete: Option<String>,
    expires_in: u64,
    interval: Option<u64>,
}

#[derive(Deserialize)]
struct TokenBody {
    access_token: String,
    refresh_token: Option<String>,
    id_token: Option<String>,
    expires_in: Option<u64>,
    scope: Option<String>,
}

/// What Clerk issued for an approved sign-in. It names no organization.
#[derive(Debug)]
pub struct Tokens {
    pub access_token: SecretString,
    pub refresh_token: Option<SecretString>,
    pub id_token: Option<SecretString>,
    /// Seconds since the Unix epoch, when the response gives a lifetime.
    pub expires_at: Option<u64>,
    pub scope: Option<String>,
}

impl Metadata {
    /// Reads the metadata document that `issuer` served. The document must
    /// name `issuer` as its issuer and advertise the device grant, and both
    /// endpoints must be on the issuer's origin.
    pub fn read(issuer: &Origin, document: &[u8]) -> Result<Self, MetadataError> {
        let body = body(issuer, document)?;
        let Some(device_authorization_endpoint) = body.device_authorization_endpoint.filter(|_| {
            body.grant_types_supported
                .iter()
                .any(|grant| grant == GRANT)
        }) else {
            return Err(MetadataError::DeviceGrantUnsupported);
        };
        Ok(Self {
            device_authorization_endpoint: endpoint(issuer, Some(device_authorization_endpoint))?,
            token_endpoint: endpoint(issuer, body.token_endpoint)?,
        })
    }
}

/// The authorization and token endpoints the document `issuer` served names
/// for the browser flow, under the checks of [`Metadata::read`].
pub fn browser_endpoints(issuer: &Origin, document: &[u8]) -> Result<(Url, Url), MetadataError> {
    let body = body(issuer, document)?;
    Ok((
        endpoint(issuer, body.authorization_endpoint)?,
        endpoint(issuer, body.token_endpoint)?,
    ))
}

fn body(issuer: &Origin, document: &[u8]) -> Result<MetadataBody, MetadataError> {
    let body: MetadataBody =
        serde_json::from_slice(document).map_err(|_| MetadataError::Malformed)?;
    if Origin::parse(&body.issuer).ok().map(|named| named.as_key()) != Some(issuer.as_key()) {
        return Err(MetadataError::OtherIssuer);
    }
    Ok(body)
}

fn endpoint(issuer: &Origin, raw: Option<String>) -> Result<Url, MetadataError> {
    let url = raw
        .and_then(|raw| Url::parse(&raw).ok())
        .ok_or(MetadataError::Malformed)?;
    if url.origin().ascii_serialization() != issuer.as_key() {
        return Err(MetadataError::OtherOrigin);
    }
    Ok(url)
}

/// Why an issuer's metadata cannot start a device sign-in.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum MetadataError {
    #[error("the authorization server metadata is malformed")]
    Malformed,
    #[error("the authorization server metadata names another issuer")]
    OtherIssuer,
    #[error("the authorization server metadata names an endpoint on another origin")]
    OtherOrigin,
    #[error("the authorization server does not advertise the device grant")]
    DeviceGrantUnsupported,
}

/// Fetches the authorization server metadata (RFC 8414) of the issuer `http`
/// reaches. The caller chooses that issuer; nothing a server sends changes it.
pub async fn discover(http: &Http) -> Result<Metadata, DeviceError> {
    let document = document(http).await?;
    device_metadata(http, &document)
}

/// Fetches the metadata document without reading it, for a caller that may
/// need the browser endpoints, the device endpoints or both.
pub async fn document(http: &Http) -> Result<Vec<u8>, DeviceError> {
    let url = http
        .origin()
        .join([".well-known", "oauth-authorization-server"]);
    let (reply, _) = http
        .send(http.get(url).header(header::ACCEPT, "application/json"))
        .await?;
    if !reply.status.is_success() {
        return Err(http.problem(&reply).into());
    }
    Ok(reply.body)
}

/// Reads the device endpoints from a document [`document`] fetched.
pub fn device_metadata(http: &Http, document: &[u8]) -> Result<Metadata, DeviceError> {
    Metadata::read(http.origin(), document).map_err(|error| metadata_error(http, error))
}

/// Reads the token endpoint from a document [`document`] fetched, which must
/// be on the issuer's origin.
pub fn token_metadata(http: &Http, document: &[u8]) -> Result<Url, DeviceError> {
    body(http.origin(), document)
        .and_then(|body| endpoint(http.origin(), body.token_endpoint))
        .map_err(|error| metadata_error(http, error))
}

/// Reads the browser endpoints from a document [`document`] fetched.
pub fn browser_metadata(http: &Http, document: &[u8]) -> Result<(Url, Url), DeviceError> {
    browser_endpoints(http.origin(), document).map_err(|error| metadata_error(http, error))
}

fn metadata_error(http: &Http, error: MetadataError) -> DeviceError {
    match error {
        MetadataError::DeviceGrantUnsupported => {
            DeviceError::DeviceGrantUnsupported(http.origin().to_string())
        }
        other => http.protocol(other.to_string()).into(),
    }
}

/// Asks Clerk for a sign-in code for the public client `client_id` with
/// `scopes`, or the client's defaults when empty. `resource` names the
/// audience asked for; Clerk's device grant ignores it today.
pub async fn start(
    http: &Http,
    metadata: &Metadata,
    client_id: &str,
    scopes: &[String],
    resource: &Url,
) -> Result<Challenge, DeviceError> {
    let mut form = url::form_urlencoded::Serializer::new(String::new());
    form.append_pair("client_id", client_id);
    form.append_pair("resource", resource.as_str());
    if !scopes.is_empty() {
        form.append_pair("scope", &scopes.join(" "));
    }
    let reply = post(http, &metadata.device_authorization_endpoint, form.finish()).await?;
    if !reply.status.is_success() {
        return Err(refusal(http, &reply));
    }
    let body: ChallengeBody = serde_json::from_slice(&reply.body)
        .map_err(|_| http.protocol("the device authorization response is malformed"))?;
    Ok(Challenge {
        device_code: SecretString::from(body.device_code),
        user_code: SecretString::from(body.user_code),
        verification_uri: body.verification_uri,
        verification_uri_complete: body.verification_uri_complete.map(SecretString::from),
        expires_in: body.expires_in,
        interval: body.interval.unwrap_or(DEFAULT_INTERVAL_SECONDS).max(1),
    })
}

/// Polls Clerk's token endpoint until the person approves or denies the
/// code, or it expires.
pub async fn finish(
    http: &Http,
    metadata: &Metadata,
    client_id: &str,
    challenge: &Challenge,
    resource: &Url,
) -> Result<Tokens, DeviceError> {
    let form = SecretString::from(
        url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", GRANT)
            .append_pair("device_code", challenge.device_code.expose_secret())
            .append_pair("client_id", client_id)
            .append_pair("resource", resource.as_str())
            .finish(),
    );
    poll(challenge.expires_in, challenge.interval, async || {
        let reply = post(
            http,
            &metadata.token_endpoint,
            form.expose_secret().to_owned(),
        )
        .await?;
        if reply.status.is_success() {
            return Ok(Attempt::Done(tokens(http, &reply)?));
        }
        match oauth_error(&reply).as_deref() {
            Some("authorization_pending") => Ok(Attempt::Pending),
            Some("slow_down") => Ok(Attempt::SlowDown),
            Some("expired_token") => Err(DeviceError::Expired),
            Some("access_denied") => Err(DeviceError::Refused(
                "the sign-in was denied in the browser".to_owned(),
            )),
            _ => Err(refusal(http, &reply)),
        }
    })
    .await?
    .ok_or(DeviceError::Expired)
}

/// Exchanges `refresh_token` at the token endpoint for a new access token
/// for the public client `client_id` and `resource`. It sends one request
/// and never repeats it: Clerk may rotate the refresh token on each use.
pub async fn refresh(
    http: &Http,
    token_endpoint: &Url,
    client_id: &str,
    refresh_token: &SecretString,
    resource: &Url,
) -> Result<Tokens, DeviceError> {
    let form = SecretString::from(
        url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "refresh_token")
            .append_pair("refresh_token", refresh_token.expose_secret())
            .append_pair("client_id", client_id)
            .append_pair("resource", resource.as_str())
            .finish(),
    );
    let reply = post(http, token_endpoint, form.expose_secret().to_owned()).await?;
    if !reply.status.is_success() {
        return Err(refusal(http, &reply));
    }
    tokens(http, &reply)
}

fn tokens(http: &Http, reply: &Reply) -> Result<Tokens, DeviceError> {
    let token: TokenBody = serde_json::from_slice(&reply.body)
        .map_err(|_| http.protocol("the token response is malformed"))?;
    Ok(Tokens {
        access_token: SecretString::from(token.access_token),
        refresh_token: token
            .refresh_token
            .filter(|token| !token.trim().is_empty())
            .map(SecretString::from),
        id_token: token.id_token.map(SecretString::from),
        expires_at: token
            .expires_in
            .map(|seconds| now().saturating_add(seconds)),
        scope: token.scope,
    })
}

async fn post(http: &Http, url: &Url, form: String) -> Result<Reply, DeviceError> {
    let request = http
        .post(url.clone())
        .header(header::CONTENT_TYPE, FORM)
        .header(header::ACCEPT, "application/json")
        .body(form);
    Ok(http.send(request).await?.0)
}

/// A refusal that names Clerk's error code and nothing else from the body:
/// an error description is free text that could repeat a code or a token.
fn refusal(http: &Http, reply: &Reply) -> DeviceError {
    match oauth_error(reply) {
        Some(code) if reply.status.is_client_error() => {
            let code: String = terminal_safe(&code).chars().take(64).collect();
            DeviceError::Refused(format!("{} answered `{code}`", http.origin()))
        }
        _ => http.problem(reply).into(),
    }
}

#[cfg(test)]
mod tests;
