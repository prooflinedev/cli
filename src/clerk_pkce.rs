//! Clerk authorization-code flow for a native public client (RFC 8252).

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use axum::Router;
use axum::extract::{Query, Request};
use axum::http::{Method, StatusCode, header};
use axum::serve::Listener;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use secrecy::{ExposeSecret as _, SecretString, zeroize::Zeroizing};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use url::Url;

const CALLBACK_PATH: &str = "/callback";
const MAX_TOKEN_RESPONSE: usize = 64 * 1024;

#[cfg(target_os = "linux")]
fn has_container_marker() -> bool {
    let root = std::path::Path::new("/");
    // The CLI integration tests exercise both environments inside CI's container.
    #[cfg(debug_assertions)]
    let test_root = std::env::var_os("PROOFLINE_TEST_CONTAINER_ROOT");
    #[cfg(debug_assertions)]
    let root = test_root.as_deref().map_or(root, std::path::Path::new);
    root.join(".dockerenv").exists() || root.join("run/.containerenv").exists()
}

/// A launcher can exit successfully in SSH or on a headless desktop while
/// its browser has no route back to this process's loopback listener.
pub(crate) fn browser_available() -> bool {
    if !has_local_browser_session(|name| {
        std::env::var_os(name).is_some_and(|value| !value.is_empty())
    }) {
        return false;
    }
    #[cfg(target_os = "linux")]
    if has_container_marker() {
        return false;
    }
    webbrowser::Browser::is_available()
}

fn has_local_browser_session(set: impl Fn(&str) -> bool) -> bool {
    let remote = [
        "SSH_CONNECTION",
        "SSH_CLIENT",
        "SSH_TTY",
        "container",
        "KUBERNETES_SERVICE_HOST",
    ]
    .into_iter()
    .any(&set);
    !remote
        && (!cfg!(target_os = "linux")
            || ["DISPLAY", "WAYLAND_DISPLAY", "WSL_INTEROP"]
                .into_iter()
                .any(set))
}

/// Tries to open an address that the caller can also show for manual use.
pub(crate) fn try_open_browser(address: &str, no_browser: bool) -> bool {
    !no_browser
        && browser_available()
        && address
            .parse::<Url>()
            .is_ok_and(|url| webbrowser::open(url.as_str()).is_ok())
}

/// A terminal browser may block its launcher until the window closes. The
/// callback and timeout can finish while this thread is still waiting.
pub(crate) async fn open_browser(url: Url) -> io::Result<()> {
    let (opened, result) = oneshot::channel();
    std::thread::Builder::new().spawn(move || {
        let _ = opened.send(webbrowser::open(url.as_str()));
    })?;
    result.await.map_err(io::Error::other)?
}

/// Trusted public application settings for one Clerk instance. Register
/// `http://127.0.0.1/callback` with Clerk; the port can vary per sign-in.
#[derive(Debug)]
pub struct PublicClient {
    pub client_id: String,
    pub authorization_endpoint: Url,
    pub token_endpoint: Url,
    pub resource: Url,
}

/// No browser opened for the sign-in, so the caller can offer the device flow.
#[derive(Debug, thiserror::Error)]
#[error("could not open the browser for Clerk sign-in")]
pub struct BrowserUnavailable;

/// Clerk returned a validated denial of the browser authorization.
#[derive(Debug, thiserror::Error)]
#[error("Clerk sign-in was cancelled or refused")]
pub(crate) struct AuthorizationRefused;

/// The tokens Clerk issued. The caller keeps the refresh token only for an
/// unscoped sign-in, and drops it with the access token after an exchange.
#[derive(Debug)]
pub struct SignIn {
    pub access_token: SecretString,
    pub refresh_token: Option<SecretString>,
    /// Seconds since the Unix epoch, when Clerk gave a lifetime.
    pub expires_at: Option<u64>,
}

#[derive(Deserialize)]
struct Token {
    access_token: SecretString,
    refresh_token: Option<SecretString>,
    token_type: String,
    expires_in: Option<u64>,
}

impl PublicClient {
    /// Opens the system browser and returns the access token to the caller
    /// for audience, scope and organization-grant verification.
    pub async fn authorize(&self, scopes: &[String], timeout: Duration) -> Result<SecretString> {
        Ok(self.authorize_sign_in(scopes, timeout).await?.access_token)
    }

    pub(crate) async fn authorize_sign_in(
        &self,
        scopes: &[String],
        timeout: Duration,
    ) -> Result<SignIn> {
        self.authorize_with(scopes, timeout, 0, |url, _| open_browser(url))
            .await
    }

    pub(crate) async fn authorize_with<F>(
        &self,
        scopes: &[String],
        timeout: Duration,
        port: u16,
        open: impl FnOnce(Url, u16) -> F,
    ) -> Result<SignIn>
    where
        F: Future<Output = io::Result<()>>,
    {
        self.authorize_with_listener(
            scopes,
            timeout,
            open,
            TcpListener::bind((Ipv4Addr::LOCALHOST, port)),
        )
        .await
    }

    async fn authorize_with_listener<F, L>(
        &self,
        scopes: &[String],
        timeout: Duration,
        open: impl FnOnce(Url, u16) -> F,
        listener: impl Future<Output = io::Result<L>>,
    ) -> Result<SignIn>
    where
        F: Future<Output = io::Result<()>>,
        L: Listener<Addr = SocketAddr>,
    {
        for endpoint in [&self.authorization_endpoint, &self.token_endpoint] {
            ensure!(
                matches!(endpoint.scheme(), "http" | "https")
                    && crate::origin::Origin::parse(&endpoint.origin().ascii_serialization())
                        .is_ok()
                    && endpoint.username().is_empty()
                    && endpoint.password().is_none()
                    && endpoint.fragment().is_none(),
                "invalid Clerk OAuth endpoint"
            );
        }
        let listener = listener.await?;
        let address = listener.local_addr()?;
        let redirect = format!("http://{address}{CALLBACK_PATH}");
        let state = random_value()?;
        let verifier = SecretString::from(random_value()?);
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.expose_secret().as_bytes()));
        let mut url = self.authorization_endpoint.clone();
        url.query_pairs_mut().extend_pairs([
            ("response_type", "code"),
            ("client_id", self.client_id.as_str()),
            ("redirect_uri", redirect.as_str()),
            ("resource", self.resource.as_str()),
            ("state", state.as_str()),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
        ]);
        if !scopes.is_empty() {
            url.query_pairs_mut()
                .append_pair("scope", &scopes.join(" "));
        }

        let code = tokio::time::timeout(timeout, async {
            let callback = receive_code(listener, address.to_string(), state);
            tokio::pin!(callback);
            tokio::select! {
                code = &mut callback => code,
                opened = open(url, address.port()) => {
                    opened.map_err(|_| BrowserUnavailable)?;
                    callback.await
                }
            }
        })
        .await
        .context("timed out waiting for the Clerk browser callback")??;

        self.exchange(&redirect, code, verifier).await
    }

    async fn exchange(
        &self,
        redirect: &str,
        code: SecretString,
        verifier: SecretString,
    ) -> Result<SignIn> {
        let client = crate::api::client_builder()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(Duration::from_secs(30))
            .build()?;
        let mut response = client
            .post(self.token_endpoint.clone())
            .form(&[
                ("grant_type", "authorization_code"),
                ("client_id", self.client_id.as_str()),
                ("redirect_uri", redirect),
                ("code", code.expose_secret()),
                ("code_verifier", verifier.expose_secret()),
                ("resource", self.resource.as_str()),
            ])
            .send()
            .await
            .map_err(reqwest::Error::without_url)
            .context("could not reach the Clerk token endpoint")?;
        ensure!(
            response.status().is_success(),
            "Clerk refused the code exchange (HTTP {})",
            response.status()
        );
        let mut body = Zeroizing::new(Vec::new());
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(reqwest::Error::without_url)?
        {
            ensure!(
                chunk.len() <= MAX_TOKEN_RESPONSE - body.len(),
                "Clerk token response exceeded 64 KiB"
            );
            body.extend_from_slice(&chunk);
        }
        let token: Token = serde_json::from_slice(&body)
            .map_err(|_| anyhow!("invalid response from the Clerk token endpoint"))?;
        ensure!(
            token.token_type.eq_ignore_ascii_case("bearer")
                && !token.access_token.expose_secret().trim().is_empty(),
            "Clerk did not return a bearer access token"
        );
        Ok(SignIn {
            access_token: token.access_token,
            refresh_token: token
                .refresh_token
                .filter(|token| !token.expose_secret().trim().is_empty()),
            expires_at: token
                .expires_in
                .map(|seconds| crate::device::now().saturating_add(seconds)),
        })
    }
}

fn random_value() -> Result<String> {
    let mut bytes = Zeroizing::new([0; 32]);
    getrandom::fill(bytes.as_mut()).map_err(|_| anyhow!("could not generate OAuth randomness"))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes.as_slice()))
}

#[derive(Deserialize)]
struct Callback {
    state: String,
    code: Option<SecretString>,
    error: Option<String>,
}

fn callback_code(request: &Request, address: &str, state: &str) -> Result<SecretString> {
    ensure!(
        request.method() == Method::GET
            && request.uri().authority().is_none()
            && request.uri().path() == CALLBACK_PATH
            && request
                .headers()
                .get(header::HOST)
                .and_then(|v| v.to_str().ok())
                == Some(address),
        "invalid Clerk callback address or method"
    );
    let Query(callback) = Query::<Callback>::try_from_uri(request.uri())
        .map_err(|_| anyhow!("invalid Clerk callback parameters"))?;
    ensure!(
        callback.state == state,
        "Clerk callback state did not match"
    );
    match callback.error.as_deref() {
        Some("access_denied") if callback.code.is_none() => bail!(AuthorizationRefused),
        Some(_) => bail!("Clerk sign-in was cancelled or refused"),
        None => {}
    }
    callback
        .code
        .filter(|code| !code.expose_secret().trim().is_empty())
        .context("Clerk callback did not contain an authorization code")
}

async fn receive_code(
    listener: impl Listener<Addr = SocketAddr>,
    address: String,
    state: String,
) -> Result<SecretString> {
    let (send_code, code) = oneshot::channel();
    let send_code = Arc::new(Mutex::new(Some(send_code)));
    let app = Router::new().fallback(move |request: Request| async move {
        let result = callback_code(&request, &address, &state);
        let accepted = result.is_ok();
        let delivered = send_code
            .lock()
            .expect("callback sender")
            .take()
            .is_some_and(|sender| sender.send(result).is_ok());
        let (status, message) = if accepted && delivered {
            (
                StatusCode::OK,
                "Return to your terminal to finish signing in.",
            )
        } else {
            (
                StatusCode::BAD_REQUEST,
                "Sign-in failed. Return to your terminal.",
            )
        };
        (
            status,
            [
                (header::CACHE_CONTROL, "no-store"),
                (header::REFERRER_POLICY, "no-referrer"),
            ],
            message,
        )
    });
    let (stop, stopped) = oneshot::channel::<()>();
    let server = axum::serve(listener, app).with_graceful_shutdown(async {
        let _ = stopped.await;
    });
    // Finish the browser's HTTP response and close the listener before posting the code.
    let ((), code) = tokio::try_join!(
        async { server.await.context("could not serve the Clerk callback") },
        async {
            let result = code.await.context("Clerk callback closed")?;
            drop(stop);
            Ok(result)
        }
    )?;
    code
}

#[cfg(test)]
mod tests;
