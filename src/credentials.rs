//! Where the CLI keeps its token: the operating system keychain, one entry per
//! console origin. `PROOFLINE_TOKEN` takes precedence and is never stored.

use std::sync::Arc;

use keyring_core::{CredentialStore, Entry, Error};
use secrecy::{ExposeSecret as _, SecretString};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::api::Http;
use crate::mcp;
use crate::origin::Origin;

const SERVICE: &str = "proofline";

/// A token and the organization it works in. A device token is bound to the
/// organization approved in the browser; an environment token names its
/// organization separately, or works in only one, which the server lists.
#[derive(Debug)]
pub struct Credential {
    pub token: SecretString,
    pub organization_id: Uuid,
    pub scope: Option<String>,
    pub expires_at: Option<u64>,
    pub source: Source,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Environment,
    Keychain,
}

#[derive(Serialize, Deserialize)]
struct Stored {
    token: String,
    organization_id: Uuid,
    scope: Option<String>,
    expires_at: Option<u64>,
}

#[derive(Debug, thiserror::Error)]
pub enum CredentialError {
    #[error("not signed in to {0}; run `proofline login`, or set PROOFLINE_TOKEN")]
    Missing(String),
    #[error(
        "PROOFLINE_TOKEN does not name a single organization, so name one with --org or PROOFLINE_ORGANIZATION_ID"
    )]
    OrganizationRequired,
    #[error(
        "could not read PROOFLINE_TOKEN's organization ({0}); name it with --org or PROOFLINE_ORGANIZATION_ID"
    )]
    OrganizationUnknown(String),
    #[error(
        "this sign-in works in organization {0}; run `proofline login` and choose the other organization"
    )]
    OtherOrganization(Uuid),
    #[error(
        "the operating system keychain is unavailable ({0}); set PROOFLINE_TOKEN to a personal token instead"
    )]
    Keychain(String),
    #[error("the stored Proofline credential is unreadable; run `proofline login` again")]
    Corrupt,
    #[error(
        "PROOFLINE_TOKEN is set but holds only whitespace; set it to the token, or unset it to use the stored sign-in"
    )]
    BlankToken,
    #[error(
        "PROOFLINE_TOKEN contains whitespace or a control character inside the token, such as a line break, so it is not a token; set it to the token alone"
    )]
    MalformedToken,
}

/// `PROOFLINE_TOKEN` as the environment holds it, for [`load`]. An empty
/// variable is unset, as a workflow passes a secret it does not have. Any
/// other value is set, one that holds only whitespace included: [`load`]
/// refuses that one, so no other credential answers for it.
pub fn environment_token(raw: &str) -> Option<SecretString> {
    (!raw.is_empty()).then(|| SecretString::from(raw))
}

/// The keychain entry for a console origin. Opening the Linux Secret Service
/// connects to the session bus, so this runs inside [`blocking`].
fn entry(key: &str) -> keyring_core::Result<Entry> {
    platform_store()?.build(SERVICE, key, None)
}

// Each store files the entry where keyring 3 did, so existing sign-ins stay
// readable: the login keychain's generic password with service `proofline`
// and the origin as account on macOS, the generic credential
// `<origin>.proofline` on Windows, and the item whose `service` and
// `username` attributes match on the Secret Service.
#[cfg(target_os = "macos")]
fn platform_store() -> keyring_core::Result<Arc<CredentialStore>> {
    let store: Arc<CredentialStore> = apple_native_keyring_store::keychain::Store::new()?;
    Ok(store)
}

#[cfg(windows)]
fn platform_store() -> keyring_core::Result<Arc<CredentialStore>> {
    let store: Arc<CredentialStore> = windows_native_keyring_store::Store::new()?;
    Ok(store)
}

#[cfg(all(unix, not(target_vendor = "apple")))]
fn platform_store() -> keyring_core::Result<Arc<CredentialStore>> {
    let store: Arc<CredentialStore> = dbus_secret_service_keyring_store::Store::new()?;
    Ok(store)
}

fn keychain_error(error: Error) -> CredentialError {
    // The keyring error's text names the platform failure and never the secret.
    CredentialError::Keychain(error.to_string())
}

/// Resolves the credential for `origin`. An environment token wins over the
/// keychain, and `organization` wins over the stored organization.
pub async fn load(
    origin: &Origin,
    environment_token: Option<SecretString>,
    organization: Option<Uuid>,
) -> Result<Credential, CredentialError> {
    if let Some(given) = environment_token {
        // Whitespace around the token is not part of it: a secret saved with
        // its line break, or read from a file with CRLF line endings, is the
        // token followed by `\n` or `\r`. What is left is checked before the
        // organization lookup and every other request that carries the
        // token. An HTTP header cannot carry a control character, so the
        // client would refuse to build each request and report the console
        // as unreachable; whitespace inside the token would be sent, and no
        // token contains any.
        let trimmed = given.expose_secret().trim();
        if trimmed.is_empty() {
            return Err(CredentialError::BlankToken);
        }
        if trimmed
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
        {
            return Err(CredentialError::MalformedToken);
        }
        let token = SecretString::from(trimmed);
        let organization_id = match organization {
            Some(organization) => organization,
            None => sole_organization(origin, &token).await?,
        };
        return Ok(Credential {
            token,
            organization_id,
            scope: None,
            expires_at: None,
            source: Source::Environment,
        });
    }
    let stored = stored_for(origin, organization).await?;
    Ok(Credential {
        token: SecretString::from(stored.token),
        organization_id: stored.organization_id,
        scope: stored.scope,
        expires_at: stored.expires_at,
        source: Source::Keychain,
    })
}

/// Resolves only the token for `origin`, with no request. The raw MCP bridge
/// relays each call's own target, so it needs no organization: a service
/// account key cannot list organizations, and a person's token can reach
/// several. A stored sign-in still refuses a different `organization`, as
/// [`load`] does.
pub async fn load_token(
    origin: &Origin,
    environment_token: Option<SecretString>,
    organization: Option<Uuid>,
) -> Result<SecretString, CredentialError> {
    if let Some(token) = environment_token {
        return Ok(token);
    }
    let stored = stored_for(origin, organization).await?;
    Ok(SecretString::from(stored.token))
}

/// The sign-in stored for `origin`, refused when `organization` names another.
async fn stored_for(
    origin: &Origin,
    organization: Option<Uuid>,
) -> Result<Stored, CredentialError> {
    let stored = read(origin)
        .await?
        .ok_or_else(|| CredentialError::Missing(origin.to_string()))?;
    for_organization(stored, organization)
}

fn for_organization(stored: Stored, organization: Option<Uuid>) -> Result<Stored, CredentialError> {
    match organization {
        Some(requested) if requested != stored.organization_id => {
            Err(CredentialError::OtherOrganization(stored.organization_id))
        }
        _ => Ok(stored),
    }
}

/// A personal token belongs to one organization, and the console shows no
/// organization ID to copy, so the server names it.
async fn sole_organization(origin: &Origin, token: &SecretString) -> Result<Uuid, CredentialError> {
    let http = Http::new(origin.clone())
        .map_err(|error| CredentialError::OrganizationUnknown(error.to_string()))?;
    mcp::sole_organization(&http, token)
        .await
        .map_err(|error| CredentialError::OrganizationUnknown(error.to_string()))?
        .ok_or(CredentialError::OrganizationRequired)
}

async fn read(origin: &Origin) -> Result<Option<Stored>, CredentialError> {
    let key = origin.as_key();
    let secret = blocking(move || entry(&key)?.get_password()).await;
    match secret {
        Ok(raw) => serde_json::from_str(&raw)
            .map(Some)
            .map_err(|_| CredentialError::Corrupt),
        Err(Error::NoEntry) => Ok(None),
        Err(error) => Err(keychain_error(error)),
    }
}

/// Fails when the keychain cannot be read, so a sign-in can stop before the
/// person approves a token the CLI could not keep.
pub async fn probe(origin: &Origin) -> Result<(), CredentialError> {
    match read(origin).await {
        Ok(_) | Err(CredentialError::Corrupt) => Ok(()),
        Err(error) => Err(error),
    }
}

pub async fn store(origin: &Origin, credential: &Credential) -> Result<(), CredentialError> {
    let stored = Stored {
        token: credential.token.expose_secret().to_owned(),
        organization_id: credential.organization_id,
        scope: credential.scope.clone(),
        expires_at: credential.expires_at,
    };
    let raw = serde_json::to_string(&stored).map_err(|_| CredentialError::Corrupt)?;
    let key = origin.as_key();
    blocking(move || entry(&key)?.set_password(&raw))
        .await
        .map_err(keychain_error)
}

/// Removes the stored credential. Returns whether one existed.
pub async fn remove(origin: &Origin) -> Result<bool, CredentialError> {
    let key = origin.as_key();
    match blocking(move || entry(&key)?.delete_credential()).await {
        Ok(()) => Ok(true),
        Err(Error::NoEntry) => Ok(false),
        Err(error) => Err(keychain_error(error)),
    }
}

/// The session bus address for the Secret Service keychain when the
/// environment names no bus. The keychain library finds the bus only through
/// `DBUS_SESSION_BUS_ADDRESS` or `$XDG_RUNTIME_DIR/bus`, and some coding agents
/// start MCP servers with neither variable. systemd and elogind serve the user
/// bus at `/run/user/<uid>/bus`.
#[cfg(target_os = "linux")]
pub fn default_session_bus() -> Option<String> {
    use std::os::unix::fs::MetadataExt as _;

    let named = |name: &str| std::env::var_os(name).is_some_and(|value| !value.is_empty());
    let environment_names_bus = named("DBUS_SESSION_BUS_ADDRESS") || named("XDG_RUNTIME_DIR");
    // `/proc/self` belongs to the effective user, who owns the session bus.
    let uid = match std::fs::metadata("/proc/self") {
        Ok(metadata) => metadata.uid(),
        // Without the user identity, leave discovery to the keychain library.
        Err(_) => return None,
    };
    let bus = std::path::Path::new("/run/user")
        .join(uid.to_string())
        .join("bus");
    user_bus_address(environment_names_bus, &bus)
}

/// `unix:path=<bus>` when the environment names no bus and `bus` is a socket.
/// A numeric user bus path needs no D-Bus address escaping.
#[cfg(target_os = "linux")]
fn user_bus_address(environment_names_bus: bool, bus: &std::path::Path) -> Option<String> {
    use std::os::unix::fs::FileTypeExt as _;

    if environment_names_bus {
        return None;
    }
    let socket = match std::fs::metadata(bus) {
        Ok(metadata) => metadata.file_type().is_socket(),
        // An unavailable path establishes no fallback; normal lookup still runs.
        Err(_) => return None,
    };
    socket.then(|| format!("unix:path={}", bus.display()))
}

/// Keychain calls block on the platform's IPC, so they run off the runtime.
async fn blocking<T: Send + 'static>(
    call: impl FnOnce() -> keyring_core::Result<T> + Send + 'static,
) -> keyring_core::Result<T> {
    tokio::task::spawn_blocking(call)
        .await
        .unwrap_or_else(|join| Err(Error::PlatformFailure(Box::new(join))))
}

#[cfg(test)]
mod environment_token_tests {
    use super::*;

    /// Nothing listens here; a request would fail as unreachable instead.
    fn origin() -> Origin {
        Origin::parse("http://127.0.0.1:1").unwrap()
    }

    /// The token as a caller of [`load`] holds it, read from the environment
    /// or not.
    fn given(raw: &str) -> Option<SecretString> {
        Some(SecretString::from(raw))
    }

    #[test]
    fn only_an_empty_environment_variable_is_unset() {
        assert!(environment_token("").is_none());
        for raw in ["pl_token", "pl_token\n", " ", "\r\n", "\u{a0}"] {
            assert_eq!(
                environment_token(raw).unwrap().expose_secret(),
                raw,
                "{raw:?}"
            );
        }
    }

    #[tokio::test]
    async fn whitespace_around_the_token_is_not_part_of_it() {
        // `\u{a0}` is a no-break space, as a token copied from a page can
        // carry, and `\u{2003}` an em space.
        for raw in [
            "pl_token",
            "pl_token\n",
            "pl_token\r\n",
            " \tpl_token  ",
            "\u{a0}pl_token\u{a0}",
            "\u{2003}pl_token\u{2003}",
        ] {
            for token in [given(raw), environment_token(raw)] {
                let credential = load(&origin(), token, Some(Uuid::nil())).await.unwrap();
                assert_eq!(credential.token.expose_secret(), "pl_token", "{raw:?}");
                assert_eq!(credential.source, Source::Environment);
            }
        }
    }

    #[tokio::test]
    async fn a_whitespace_only_token_is_refused_before_any_request() {
        for blank in [" ", "\n", "\r\n", " \t ", "\u{a0}", "\u{a0} \u{2003}"] {
            for organization in [Some(Uuid::nil()), None] {
                for token in [given(blank), environment_token(blank)] {
                    let error = load(&origin(), token, organization).await.unwrap_err();
                    assert!(
                        matches!(error, CredentialError::BlankToken),
                        "{blank:?}: {error}"
                    );
                }
            }
        }
        // A caller that passes an empty token has still set one.
        let error = load(&origin(), given(""), None).await.unwrap_err();
        assert!(matches!(error, CredentialError::BlankToken), "{error}");
    }

    #[tokio::test]
    async fn whitespace_or_a_control_character_inside_the_token_is_refused_before_any_request() {
        for raw in [
            "pl_to\nken",
            "pl_to\rken",
            "pl_to\u{7f}ken",
            "pl_to\tken",
            "pl_to ken",
            "pl_to\u{a0}ken",
            "\u{a0}pl_to ken\n",
            // A C1 control: not ASCII and not whitespace.
            "pl_to\u{81}ken",
        ] {
            for organization in [Some(Uuid::nil()), None] {
                let error = load(&origin(), given(raw), organization).await.unwrap_err();
                assert!(
                    matches!(error, CredentialError::MalformedToken),
                    "{raw:?}: {error}"
                );
                assert!(!error.to_string().contains("pl_to"), "{error}");
            }
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn user_bus_is_used_only_when_the_environment_names_no_bus() {
        let directory = tempfile::tempdir().unwrap();
        let bus = directory.path().join("bus");
        let _listener = std::os::unix::net::UnixListener::bind(&bus).unwrap();

        assert_eq!(
            user_bus_address(false, &bus),
            Some(format!("unix:path={}", bus.display()))
        );
        // An address or runtime directory in the environment stays in charge.
        assert_eq!(user_bus_address(true, &bus), None);

        let file = directory.path().join("file");
        std::fs::write(&file, b"").unwrap();
        assert_eq!(user_bus_address(false, &file), None);
        assert_eq!(
            user_bus_address(false, &directory.path().join("missing")),
            None
        );
    }
}

#[cfg(test)]
mod organization_tests {
    use super::*;

    fn stored(organization_id: Uuid) -> Stored {
        Stored {
            token: "t".into(),
            organization_id,
            scope: None,
            expires_at: None,
        }
    }

    #[test]
    fn a_stored_sign_in_refuses_another_organization() {
        let signed_in = Uuid::from_u128(1);
        let other = Uuid::from_u128(2);
        assert!(for_organization(stored(signed_in), None).is_ok());
        assert!(for_organization(stored(signed_in), Some(signed_in)).is_ok());
        assert!(matches!(
            for_organization(stored(signed_in), Some(other)),
            Err(CredentialError::OtherOrganization(id)) if id == signed_in
        ));
    }
}
