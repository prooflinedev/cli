//! Where the CLI keeps its token: the operating system keychain, one entry per
//! console origin. On Linux and macOS, when the keychain cannot be reached at
//! all, as in a container or CI runner without a Secret Service bus, the token
//! goes to an owner-only credential file instead (see [`file`]). The keychain
//! stays first whenever it answers, and a locked or refusing keychain is an
//! error, not a reason to write the file. `PROOFLINE_TOKEN` takes precedence
//! and is never stored.

use std::sync::Arc;

use keyring_core::{CredentialStore, Entry, Error};
use secrecy::{ExposeSecret as _, SecretString};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::api::Http;
use crate::mcp;
use crate::origin::Origin;

#[cfg(unix)]
mod file;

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
    File,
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
    #[error("the Proofline credential file is unusable: {0}")]
    File(String),
    #[error("refusing the Proofline credential file: {0}")]
    FileUnsafe(String),
}

/// How a keychain call failed. Only an unreachable keychain hands over to the
/// credential file; every other failure is reported as it is.
enum KeychainFailure {
    Unreachable(String),
    Other(CredentialError),
}

impl From<Error> for KeychainFailure {
    fn from(error: Error) -> Self {
        match error {
            // The Secret Service reports a missing or silent session bus as a
            // platform failure, and a locked collection as no storage access.
            Error::PlatformFailure(_) => Self::Unreachable(error.to_string()),
            error => Self::Other(keychain_error(error)),
        }
    }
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
    if let Some(token) = environment_token {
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
    let (stored, source) = stored_for(origin, organization).await?;
    Ok(Credential {
        token: SecretString::from(stored.token),
        organization_id: stored.organization_id,
        scope: stored.scope,
        expires_at: stored.expires_at,
        source,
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
    let (stored, _) = stored_for(origin, organization).await?;
    Ok(SecretString::from(stored.token))
}

/// The sign-in stored for `origin`, refused when `organization` names another.
async fn stored_for(
    origin: &Origin,
    organization: Option<Uuid>,
) -> Result<(Stored, Source), CredentialError> {
    let (stored, source) = read(origin)
        .await?
        .ok_or_else(|| CredentialError::Missing(origin.to_string()))?;
    Ok((for_organization(stored, organization)?, source))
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

/// The sign-in for `origin` and where it was found: the keychain first, then
/// the credential file, which also serves a host whose keychain came back.
async fn read(origin: &Origin) -> Result<Option<(Stored, Source)>, CredentialError> {
    let key = origin.as_key();
    let lookup = key.clone();
    let keychain = match blocking(move || entry(&lookup)?.get_password()).await {
        Ok(raw) => {
            return serde_json::from_str(&raw)
                .map(|stored| Some((stored, Source::Keychain)))
                .map_err(|_| CredentialError::Corrupt);
        }
        Err(Error::NoEntry) => None,
        Err(error) => match KeychainFailure::from(error) {
            KeychainFailure::Unreachable(detail) => Some(detail),
            KeychainFailure::Other(error) => return Err(error),
        },
    };
    let stored = fallback::read(&key, keychain)?;
    Ok(stored.map(|stored| (stored, Source::File)))
}

/// Fails when no sign-in could be kept, so a sign-in can stop before the
/// person approves a token the CLI could not keep.
pub async fn probe(origin: &Origin) -> Result<(), CredentialError> {
    let key = origin.as_key();
    match blocking(move || entry(&key)?.get_password()).await {
        Ok(_) | Err(Error::NoEntry) => Ok(()),
        Err(error) => match KeychainFailure::from(error) {
            KeychainFailure::Unreachable(detail) => fallback::prepare(detail),
            KeychainFailure::Other(CredentialError::Corrupt) => Ok(()),
            KeychainFailure::Other(error) => Err(error),
        },
    }
}

/// Keeps the sign-in in the keychain, or in the credential file when the
/// keychain cannot be reached. Returns where it went.
pub async fn store(origin: &Origin, credential: &Credential) -> Result<Source, CredentialError> {
    let stored = Stored {
        token: credential.token.expose_secret().to_owned(),
        organization_id: credential.organization_id,
        scope: credential.scope.clone(),
        expires_at: credential.expires_at,
    };
    let raw = serde_json::to_string(&stored).map_err(|_| CredentialError::Corrupt)?;
    let key = origin.as_key();
    let lookup = key.clone();
    match blocking(move || entry(&lookup)?.set_password(&raw)).await {
        Ok(()) => Ok(Source::Keychain),
        Err(error) => match KeychainFailure::from(error) {
            KeychainFailure::Unreachable(detail) => {
                fallback::write(&key, stored, detail).map(|()| Source::File)
            }
            KeychainFailure::Other(error) => Err(error),
        },
    }
}

/// Removes the stored credential from the keychain and the credential file.
/// Returns whether one existed.
pub async fn remove(origin: &Origin) -> Result<bool, CredentialError> {
    let key = origin.as_key();
    let lookup = key.clone();
    let keychain = match blocking(move || entry(&lookup)?.delete_credential()).await {
        Ok(()) => Some(true),
        Err(Error::NoEntry) => Some(false),
        Err(error) => match KeychainFailure::from(error) {
            KeychainFailure::Unreachable(detail) => {
                return fallback::remove(&key, Some(detail));
            }
            KeychainFailure::Other(error) => return Err(error),
        },
    };
    let file = fallback::remove(&key, None)?;
    Ok(keychain == Some(true) || file)
}

/// The credential file where the platform has one. Each call names the
/// keychain's failure, if any, so a platform without the file reports it.
#[cfg(unix)]
mod fallback {
    use super::file::CredentialFile;
    use super::{CredentialError, Stored};

    /// With a working keychain, a host with no configuration directory simply
    /// has no file.
    pub(super) fn read(
        key: &str,
        keychain: Option<String>,
    ) -> Result<Option<Stored>, CredentialError> {
        match CredentialFile::for_user() {
            Ok(file) => file.read(key),
            Err(_) if keychain.is_none() => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub(super) fn prepare(keychain: String) -> Result<(), CredentialError> {
        CredentialFile::for_user()
            .and_then(|file| file.prepare())
            .map_err(|error| unusable(&keychain, &error))
    }

    pub(super) fn write(
        key: &str,
        stored: Stored,
        keychain: String,
    ) -> Result<(), CredentialError> {
        CredentialFile::for_user()
            .and_then(|file| file.write(key, stored))
            .map_err(|error| unusable(&keychain, &error))
    }

    pub(super) fn remove(key: &str, keychain: Option<String>) -> Result<bool, CredentialError> {
        match CredentialFile::for_user() {
            Ok(file) => file.remove(key),
            Err(_) if keychain.is_none() => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Neither store can keep a sign-in: name both failures.
    fn unusable(keychain: &str, file: &CredentialError) -> CredentialError {
        CredentialError::Keychain(format!("{keychain}; {file}"))
    }
}

/// Windows Credential Manager is part of every session, so the keychain's
/// failure stands.
#[cfg(not(unix))]
mod fallback {
    use super::{CredentialError, Stored};

    pub(super) fn read(
        _key: &str,
        keychain: Option<String>,
    ) -> Result<Option<Stored>, CredentialError> {
        keychain.map_or(Ok(None), |detail| Err(CredentialError::Keychain(detail)))
    }

    pub(super) fn prepare(keychain: String) -> Result<(), CredentialError> {
        Err(CredentialError::Keychain(keychain))
    }

    pub(super) fn write(
        _key: &str,
        _stored: Stored,
        keychain: String,
    ) -> Result<(), CredentialError> {
        Err(CredentialError::Keychain(keychain))
    }

    pub(super) fn remove(_key: &str, keychain: Option<String>) -> Result<bool, CredentialError> {
        keychain.map_or(Ok(false), |detail| Err(CredentialError::Keychain(detail)))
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
mod fallback_tests {
    use super::*;

    fn unreachable(error: Error) -> bool {
        matches!(
            KeychainFailure::from(error),
            KeychainFailure::Unreachable(_)
        )
    }

    #[test]
    fn only_an_unreachable_keychain_hands_over_to_the_file() {
        let platform = || -> keyring_core::error::PlatformError {
            Box::new(std::io::Error::other("no session bus"))
        };
        assert!(unreachable(Error::PlatformFailure(platform())));
        // A locked keychain or a bad entry is reported, never bypassed.
        assert!(!unreachable(Error::NoStorageAccess(platform())));
        assert!(!unreachable(Error::BadEncoding(Vec::new())));
        assert!(!unreachable(Error::Invalid(
            "service".into(),
            "empty".into()
        )));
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
