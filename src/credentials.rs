//! Where the CLI keeps its token: the operating system keychain, one record per
//! console origin, which a process reads once and then keeps in memory (see
//! [`Records`]). On Linux and macOS, when the keychain cannot be reached at
//! all, as in a container or CI runner without a Secret Service bus, the token
//! goes to an owner-only credential file instead (see [`file`]). The keychain
//! first clears any sign-ins superseded by an offline scoped login. A locked or refusing keychain is an
//! error, not a reason to write the file. `PROOFLINE_TOKEN` takes precedence
//! and is never stored.
//!
//! A Clerk access token names one resource, so an origin also holds one Clerk
//! credential for each [`Resource`], filed beside the device sign-in in the
//! origin's record. Each is stored and chosen alone. An unscoped Clerk sign-in also
//! keeps the refresh token Clerk issued with it, and an expired one is renewed
//! from its own record before any request uses it (see [`stored_for`]).

use std::collections::HashMap;
use std::sync::{Arc, LazyLock};

use keyring_core::{CredentialStore, Error};
use secrecy::{ExposeSecret as _, SecretString};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::api::{Http, McpHttpError};
use crate::clerk_sign_in;
use crate::device;
use crate::mcp::{self, McpError};
use crate::origin::Origin;

#[cfg(unix)]
mod file;
#[cfg(target_os = "macos")]
mod macos;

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

/// The Proofline resource a Clerk access token names as its audience.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resource {
    /// The Proofline API.
    Api,
    /// The shared `/mcp` resource.
    Mcp,
}

impl Resource {
    const fn name(self) -> &'static str {
        match self {
            Self::Api => "api",
            Self::Mcp => "mcp",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Environment,
    Keychain,
    File,
}

/// What renews a Clerk credential once it expires: the refresh token Clerk
/// issued with it, and the issuer and public client that issued both.
#[derive(Debug)]
pub struct Renewal {
    pub refresh_token: SecretString,
    pub issuer: Origin,
    pub client_id: String,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct Stored {
    token: String,
    organization_id: Uuid,
    scope: Option<String>,
    expires_at: Option<u64>,
    /// The organization's display name, when the sign-in learned it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    organization_name: Option<String>,
    /// Only a Clerk record without `--scope` has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    renewal: Option<StoredRenewal>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct StoredRenewal {
    refresh_token: String,
    issuer: String,
    client_id: String,
}

impl From<&Renewal> for StoredRenewal {
    fn from(renewal: &Renewal) -> Self {
        Self {
            refresh_token: renewal.refresh_token.expose_secret().to_owned(),
            issuer: renewal.issuer.as_key(),
            client_id: renewal.client_id.clone(),
        }
    }
}

impl From<&Credential> for Stored {
    fn from(credential: &Credential) -> Self {
        Self {
            token: credential.token.expose_secret().to_owned(),
            organization_id: credential.organization_id,
            scope: credential.scope.clone(),
            expires_at: credential.expires_at,
            organization_name: None,
            renewal: None,
        }
    }
}

#[derive(Debug)]
pub enum CredentialError {
    Missing(String),
    OrganizationRequired,
    OrganizationUnknown(String),
    /// Proofline could not answer the organization lookup: the request did
    /// not arrive, or the service answered HTTP 429 or 5xx. A later retry
    /// can succeed.
    OrganizationUnavailable(String),
    OtherOrganization(Uuid),
    Expired {
        origin: String,
        renew: String,
    },
    NotRenewed {
        origin: String,
        reason: String,
        renew: String,
    },
    Keychain(String),
    Corrupt,
    File(String),
    FileUnsafe(String),
}

impl CredentialError {
    /// What failed, without the next step.
    pub fn what(&self) -> String {
        match self {
            Self::Missing(origin) => format!("not signed in to {origin}"),
            Self::OrganizationRequired => {
                "PROOFLINE_TOKEN does not name a single organization".to_owned()
            }
            Self::OrganizationUnknown(reason) => {
                format!("could not read PROOFLINE_TOKEN's organization ({reason})")
            }
            Self::OrganizationUnavailable(reason) => {
                format!("could not read PROOFLINE_TOKEN's organization: {reason}")
            }
            Self::OtherOrganization(organization) => {
                format!("this sign-in works in organization {organization}")
            }
            Self::Expired { origin, .. } => format!("the sign-in to {origin} has expired"),
            Self::NotRenewed { origin, reason, .. } => {
                format!("the sign-in to {origin} has expired and could not be renewed ({reason})")
            }
            Self::Keychain(detail) => {
                format!("the operating system keychain is unavailable ({detail})")
            }
            Self::Corrupt => "the stored Proofline credential is unreadable".to_owned(),
            Self::File(detail) => format!("the Proofline credential file is unusable: {detail}"),
            Self::FileUnsafe(detail) => format!("refusing the Proofline credential file: {detail}"),
        }
    }

    /// The one thing to run or set next, when the CLI knows it.
    pub fn hint(&self) -> Option<String> {
        Some(match self {
            Self::Missing(_) => "run `proofline login`, or set PROOFLINE_TOKEN".to_owned(),
            Self::OrganizationRequired | Self::OrganizationUnknown(_) => {
                "name the organization with --org or PROOFLINE_ORGANIZATION_ID".to_owned()
            }
            Self::OrganizationUnavailable(_) => "try again later".to_owned(),
            Self::OtherOrganization(_) => {
                "run `proofline login` and choose the other organization".to_owned()
            }
            Self::Expired { renew, .. } | Self::NotRenewed { renew, .. } => {
                format!("run `{renew}` again")
            }
            Self::Keychain(_) => "set PROOFLINE_TOKEN to a personal token instead".to_owned(),
            Self::Corrupt => "run `proofline login` again".to_owned(),
            Self::File(_) | Self::FileUnsafe(_) => return None,
        })
    }
}

impl std::fmt::Display for CredentialError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.what())?;
        self.hint()
            .map_or(Ok(()), |hint| write!(formatter, "; {hint}"))
    }
}

impl std::error::Error for CredentialError {}

/// How a keychain call failed. Only an unreachable keychain hands over to the
/// credential file; every other failure is reported as it is. Each holds the
/// keyring error's text, which names the platform failure and never the secret.
#[derive(Clone)]
enum KeychainFailure {
    Unreachable(String),
    Refused(String),
}

impl From<Error> for KeychainFailure {
    fn from(error: Error) -> Self {
        #[cfg(target_os = "macos")]
        if let Some(unreachable) = macos::keychain_unreachable(&error) {
            return if unreachable {
                Self::Unreachable(error.to_string())
            } else {
                Self::Refused(error.to_string())
            };
        }
        match error {
            // The Secret Service reports a missing or silent session bus as a
            // platform failure, and a locked collection as no storage access.
            Error::PlatformFailure(_) => Self::Unreachable(error.to_string()),
            error => Self::Refused(error.to_string()),
        }
    }
}

// Each store files an entry where keyring 3 did, so sign-ins that earlier
// releases stored stay readable: the login keychain's generic password with
// service `proofline` and the entry's key as account on macOS, the generic
// credential `<key>.proofline` on Windows, and the item whose `service` and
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

/// Opens the keychain. Opening the Linux Secret Service connects to the
/// session bus, so this runs inside [`blocking`].
type OpenKeychain = dyn Fn() -> keyring_core::Result<Arc<CredentialStore>> + Send + Sync;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Layout {
    Legacy,
    DeveloperId,
}

impl Layout {
    fn account(self, origin: &Origin) -> String {
        match self {
            Self::Legacy => Records::key(origin),
            Self::DeveloperId => format!("{}#developer-id-sign-ins", origin.as_key()),
        }
    }

    fn accounts(self, origin: &Origin) -> Vec<String> {
        let mut keys = Records::keychain_keys(origin);
        if self == Self::DeveloperId {
            keys.push(self.account(origin));
        }
        keys
    }
}

/// Every sign-in the keychain holds for one console origin, in one record.
/// Each sign-in is still chosen on its own: no lookup falls back to another.
/// One record lets a process learn all of them in one keychain read, which
/// matters where the platform asks the person to approve each read.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
struct Records {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    device: Option<Stored>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    clerk_api: Option<Stored>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    clerk_mcp: Option<Stored>,
}

impl Records {
    /// A serialized origin holds no `#`, so the key matches no origin.
    fn key(origin: &Origin) -> String {
        format!("{}#sign-ins", origin.as_key())
    }

    /// Every keychain entry `origin` can have: its record, and the entries
    /// that releases before the record filed one sign-in each under.
    fn keychain_keys(origin: &Origin) -> Vec<String> {
        let mut keys = Slot::keys(origin);
        keys.push(Self::key(origin));
        keys
    }

    const fn slot(&self, slot: Slot) -> Option<&Stored> {
        match slot {
            Slot::Device => self.device.as_ref(),
            Slot::Clerk(Resource::Api) => self.clerk_api.as_ref(),
            Slot::Clerk(Resource::Mcp) => self.clerk_mcp.as_ref(),
        }
    }

    const fn slot_mut(&mut self, slot: Slot) -> &mut Option<Stored> {
        match slot {
            Slot::Device => &mut self.device,
            Slot::Clerk(Resource::Api) => &mut self.clerk_api,
            Slot::Clerk(Resource::Mcp) => &mut self.clerk_mcp,
        }
    }

    /// The origin's record as the keychain holds it now, or `None` for one
    /// that does not parse. An origin without a record may still have the
    /// entries of an earlier release, which [`Self::adopt`] moves into one.
    fn fetch(
        store: &CredentialStore,
        origin: &Origin,
        layout: Layout,
    ) -> keyring_core::Result<Option<Self>> {
        match store
            .build(SERVICE, &layout.account(origin), None)?
            .get_password()
        {
            Ok(raw) => Ok(serde_json::from_str(&raw).ok()),
            Err(Error::NoEntry) => Self::adopt(store, origin, layout),
            Err(error) => Err(error),
        }
    }

    fn adopt(
        store: &CredentialStore,
        origin: &Origin,
        layout: Layout,
    ) -> keyring_core::Result<Option<Self>> {
        if layout == Layout::DeveloperId {
            match store
                .build(SERVICE, &Self::key(origin), None)?
                .get_password()
            {
                Ok(raw) => {
                    let Ok(records) = serde_json::from_str::<Self>(&raw) else {
                        return Ok(None);
                    };
                    // Creating a fresh native item gives it the verified creator's
                    // designated requirement. Updating the old item keeps its ACL.
                    store
                        .build(SERVICE, &layout.account(origin), None)?
                        .set_password(&raw)?;
                    delete_keys(store, &Self::keychain_keys(origin))?;
                    return Ok(Some(records));
                }
                Err(Error::NoEntry) => {}
                Err(error) => return Err(error),
            }
        }
        Self::adopt_slots(store, origin, layout).map(Some)
    }

    /// Moves the sign-ins an earlier release filed under one entry each into
    /// the origin's record, so only the first run after an update reads them.
    /// An entry that does not parse holds no usable sign-in and goes too.
    fn adopt_slots(
        store: &CredentialStore,
        origin: &Origin,
        layout: Layout,
    ) -> keyring_core::Result<Self> {
        let mut records = Self::default();
        let mut found = false;
        for slot in Slot::ALL {
            match store
                .build(SERVICE, &slot.key(origin), None)?
                .get_password()
            {
                Ok(raw) => {
                    found = true;
                    *records.slot_mut(slot) = serde_json::from_str(&raw).ok();
                }
                Err(Error::NoEntry) => {}
                Err(error) => return Err(error),
            }
        }
        if found {
            records.put(store, origin, layout)?;
            delete_keys(store, &Slot::keys(origin))?;
        }
        Ok(records)
    }

    /// Writes the record. Once it holds no sign-in, removes it instead, with
    /// any entry a still-running earlier release has filed since [`Self::adopt`].
    fn put(
        &self,
        store: &CredentialStore,
        origin: &Origin,
        layout: Layout,
    ) -> keyring_core::Result<()> {
        if *self == Self::default() {
            return delete_keys(store, &layout.accounts(origin)).map(drop);
        }
        let entry = store.build(SERVICE, &layout.account(origin), None)?;
        let raw = serde_json::to_string(self)
            .map_err(|_| Error::Invalid("record".to_owned(), "not serializable".to_owned()))?;
        entry.set_password(&raw)
    }
}

/// What the keychain answered for one origin.
#[derive(Clone)]
enum Kept {
    Records(Arc<Records>),
    /// The origin's record is not one this CLI can read.
    Corrupt,
    Failed(KeychainFailure),
}

/// Where sign-ins are kept: the platform keychain and, on Linux and macOS, the
/// user's credential file. Tests substitute a keychain fixture and a temporary
/// file.
struct Stores {
    keychain: Arc<OpenKeychain>,
    layout: fn() -> keyring_core::Result<Layout>,
    #[cfg(unix)]
    file: Box<dyn Fn() -> Result<file::CredentialFile, CredentialError> + Send + Sync>,
    /// The keychain's answer for each origin this process asked about. The
    /// lock is held across a keychain call, so concurrent lookups share one.
    kept: tokio::sync::Mutex<HashMap<String, Kept>>,
}

impl Stores {
    /// The process's stores. Every command shares them, and so shares the one
    /// keychain read.
    fn platform() -> &'static Self {
        static PLATFORM: LazyLock<Stores> = LazyLock::new(|| Stores {
            keychain: Arc::new(platform_store),
            #[cfg(target_os = "macos")]
            layout: macos::layout,
            #[cfg(not(target_os = "macos"))]
            layout: || Ok(Layout::Legacy),
            #[cfg(unix)]
            file: Box::new(file::CredentialFile::for_user),
            kept: tokio::sync::Mutex::default(),
        });
        &PLATFORM
    }

    /// Reconcile an offline scoped login before touching this origin's keychain.
    async fn with_keychain<T: Send + 'static>(
        &self,
        origin: &Origin,
        call: impl FnOnce(&CredentialStore, Layout) -> keyring_core::Result<T> + Send + 'static,
    ) -> keyring_core::Result<T> {
        let open = Arc::clone(&self.keychain);
        let layout = self.layout;
        #[cfg(unix)]
        let (file, origin) = ((self.file)(), origin.clone());
        #[cfg(not(unix))]
        let _ = origin;
        blocking(move || {
            let layout = layout()?;
            let store = open()?;
            #[cfg(unix)]
            match file {
                Ok(file) => return file.with_keychain(&origin, store.as_ref(), layout, call),
                Err(error) if layout == Layout::DeveloperId => {
                    return Err(Error::NoStorageAccess(Box::new(error)));
                }
                Err(_) => {}
            }
            call(store.as_ref(), layout)
        })
        .await
    }

    /// Whether this process has already asked the keychain about `origin`.
    async fn remembers(&self, origin: &Origin) -> bool {
        self.kept.lock().await.contains_key(&origin.as_key())
    }

    /// What the keychain holds for `origin`, read once in this process.
    /// `Again` reads it once more, for a caller with reason to think another
    /// process has replaced what this one remembers.
    async fn kept(&self, origin: &Origin, read: Read) -> Kept {
        let mut kept = self.kept.lock().await;
        let key = origin.as_key();
        if let (Read::Once, Some(known)) = (read, kept.get(&key)) {
            return known.clone();
        }
        let subject = origin.clone();
        let answer = match self
            .with_keychain(origin, move |store, layout| {
                Records::fetch(store, &subject, layout)
            })
            .await
        {
            Ok(Some(records)) => Kept::Records(Arc::new(records)),
            Ok(None) => Kept::Corrupt,
            Err(error) => Kept::Failed(error.into()),
        };
        kept.insert(key, answer.clone());
        answer
    }

    /// Applies `change` to the record the keychain holds now, not to the one
    /// this process read earlier: another process may have signed in, renewed
    /// or signed out since, and writing a remembered record back would undo
    /// that. The keychain is written only when `change` altered the record,
    /// or to replace one that could not be read.
    async fn change<T: Send + 'static>(
        &self,
        origin: &Origin,
        change: impl FnOnce(&mut Records) -> T + Send + 'static,
    ) -> Result<T, KeychainFailure> {
        let mut kept = self.kept.lock().await;
        let subject = origin.clone();
        let result = self
            .with_keychain(origin, move |store, layout| {
                let current = Records::fetch(store, &subject, layout)?;
                let mut records = current.clone().unwrap_or_default();
                let outcome = change(&mut records);
                if current.as_ref() != Some(&records) {
                    records.put(store, &subject, layout)?;
                }
                Ok((records, outcome))
            })
            .await;
        let (answer, result) = match result {
            Ok((records, outcome)) => (Kept::Records(Arc::new(records)), Ok(outcome)),
            Err(error) => {
                let failure = KeychainFailure::from(error);
                (Kept::Failed(failure.clone()), Err(failure))
            }
        };
        kept.insert(origin.as_key(), answer);
        result
    }

    /// Replaces `slot` with `next` only when the keychain record still holds
    /// `before`. Unlike [`Self::change`], a record that cannot be parsed or
    /// whose slot changed is left untouched.
    async fn replace_if_unchanged(
        &self,
        origin: &Origin,
        slot: Slot,
        before: Stored,
        next: Stored,
    ) -> Result<KeychainSwap, KeychainFailure> {
        let mut kept = self.kept.lock().await;
        let subject = origin.clone();
        let result = self
            .with_keychain(origin, move |store, layout| {
                let Some(mut records) = Records::fetch(store, &subject, layout)? else {
                    return Ok((None, KeychainSwap::Corrupt));
                };
                let outcome = if records.slot(slot) == Some(&before) {
                    *records.slot_mut(slot) = Some(next);
                    records.put(store, &subject, layout)?;
                    KeychainSwap::Written
                } else {
                    KeychainSwap::Changed(records.slot(slot).cloned())
                };
                Ok((Some(records), outcome))
            })
            .await;
        let (answer, result) = match result {
            Ok((Some(records), outcome)) => (Kept::Records(Arc::new(records)), Ok(outcome)),
            Ok((None, outcome)) => (Kept::Corrupt, Ok(outcome)),
            Err(error) => {
                let failure = KeychainFailure::from(error);
                (Kept::Failed(failure.clone()), Err(failure))
            }
        };
        kept.insert(origin.as_key(), answer);
        result
    }
}

enum KeychainSwap {
    /// The slot still held `before`, and now holds `next`.
    Written,
    /// The slot held another record or was empty, so the keychain was left
    /// untouched.
    Changed(Option<Stored>),
    /// The origin's keychain record could not be parsed; left untouched.
    Corrupt,
}

enum RenewedWrite {
    Written(Source),
    Superseded(Option<(Stored, Source)>),
}

#[derive(Clone, Copy)]
enum Read {
    Once,
    Again,
}

/// Which of an origin's sign-ins a credential is. The credential file, and
/// the keychain of releases before [`Records`], file each under its own key.
#[derive(Clone, Copy)]
enum Slot {
    /// The device sign-in, filed under the origin alone as it always was.
    Device,
    Clerk(Resource),
}

impl Slot {
    const ALL: [Self; 3] = [
        Self::Device,
        Self::Clerk(Resource::Api),
        Self::Clerk(Resource::Mcp),
    ];

    /// A serialized origin holds no `#`, so a Clerk key matches no origin.
    fn key(self, origin: &Origin) -> String {
        match self {
            Self::Device => origin.as_key(),
            Self::Clerk(resource) => format!("{}#clerk-{}", origin.as_key(), resource.name()),
        }
    }

    /// Every key `origin` can have in the credential file.
    fn keys(origin: &Origin) -> Vec<String> {
        Self::ALL.map(|slot| slot.key(origin)).to_vec()
    }
}

/// The sign-in selected for an API command. Only a Proofline credential can
/// also be used for the browser-delegated setup diagnostics in `status`.
pub(crate) struct ApiCredential {
    pub credential: Credential,
    pub from_clerk: bool,
    /// The organization's display name the stored sign-in recorded.
    pub organization_name: Option<String>,
}

/// An explicit token wins. Only an absent Clerk API entry permits using the
/// Proofline slot, where a device sign-in and a scoped sign-in keep their token.
pub(crate) async fn load_api(
    origin: &Origin,
    environment_token: Option<SecretString>,
    organization: Option<Uuid>,
) -> anyhow::Result<ApiCredential> {
    api_in(Stores::platform(), origin, environment_token, organization).await
}

async fn api_in(
    stores: &Stores,
    origin: &Origin,
    environment_token: Option<SecretString>,
    organization: Option<Uuid>,
) -> anyhow::Result<ApiCredential> {
    if environment_token.is_none() {
        match load_named(
            stores,
            origin,
            Slot::Clerk(Resource::Api),
            None,
            organization,
        )
        .await
        {
            Ok((credential, organization_name)) => {
                return Ok(ApiCredential {
                    credential,
                    from_clerk: true,
                    organization_name,
                });
            }
            Err(CredentialError::Missing(_)) => {}
            Err(error) => return Err(error.into()),
        }
    }
    let (credential, organization_name) = load_named(
        stores,
        origin,
        Slot::Device,
        environment_token,
        organization,
    )
    .await?;
    Ok(ApiCredential {
        credential,
        from_clerk: false,
        organization_name,
    })
}

/// Resolves an environment token or the Proofline sign-in for `origin`.
/// A stored sign-in refuses a different `organization`.
pub async fn load(
    origin: &Origin,
    environment_token: Option<SecretString>,
    organization: Option<Uuid>,
) -> Result<Credential, CredentialError> {
    let stores = Stores::platform();
    load_slot(
        stores,
        origin,
        Slot::Device,
        environment_token,
        organization,
    )
    .await
}

async fn mcp_credential_with_prefix(
    origin: &Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    prefix: &str,
) -> anyhow::Result<Credential> {
    if token.is_some() {
        return Ok(load(origin, token, org).await?);
    }
    let stores = Stores::platform();
    let (credential, from_clerk) = stored_mcp(stores, origin, org, prefix).await?;
    if from_clerk && expired_at(credential.expires_at, device::now()) {
        let (stored, source) = stored_for_with_prefix(
            stores,
            origin,
            Slot::Clerk(Resource::Mcp),
            Some(credential.organization_id),
            prefix,
        )
        .await?;
        return Ok(stored.into_credential(source).0);
    }
    Ok(credential)
}

/// The credential native MCP commands use; an explicit token resolves its
/// organization as usual. Its `login --mcp` recovery names the running
/// `program`, `origin` and explicit `ca_cert`, and adds `--org` once.
pub(crate) async fn deployment_mcp_credential(
    origin: &Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    program: &str,
    ca_cert: Option<&std::path::Path>,
) -> anyhow::Result<Credential> {
    let prefix = mcp_prefix(program, origin, ca_cert);
    mcp_credential_with_prefix(origin, token, org, &prefix).await
}

/// `setup status` and `setup candidates` read with the browser-delegated setup
/// grant `init` stored, so the commands it prints need no MCP sign-in beside a
/// Clerk API sign-in. Only an unexpired grant holding `setup:write` for `org`,
/// or for its own organization when none is named, is selected; any other
/// case, and an explicit token, resolves as [`deployment_mcp_credential`] does.
pub(crate) async fn setup_read_credential(
    origin: &Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    program: &str,
    ca_cert: Option<&std::path::Path>,
) -> anyhow::Result<Credential> {
    if token.is_none()
        && let Some(grant) = setup_grant(Stores::platform(), origin, org).await?
    {
        return Ok(grant);
    }
    deployment_mcp_credential(origin, token, org, program, ca_cert).await
}

/// The command prefix setup reads use for `login --mcp`
/// recovery messages. Omits `--org` because callers append `--org <target>`.
fn mcp_prefix(program: &str, origin: &Origin, ca_cert: Option<&std::path::Path>) -> String {
    crate::setup::program_prefix(program, Some(origin), None, ca_cert)
}

async fn setup_grant(
    stores: &Stores,
    origin: &Origin,
    org: Option<Uuid>,
) -> Result<Option<Credential>, CredentialError> {
    let found = read(stores, origin, Slot::Device, Read::Once).await?;
    Ok(found
        .filter(|(stored, _)| {
            org.is_none_or(|org| org == stored.organization_id)
                && !expired(stored, device::now())
                && stored
                    .scope
                    .as_deref()
                    .is_some_and(|scope| scope.split_whitespace().any(|held| held == "setup:write"))
        })
        .map(|(stored, source)| stored.into_credential(source).0))
}

/// The stored MCP sign-in, and whether it is the Clerk record. A refusal
/// names `login --mcp` after `prefix`, the words that reach this deployment,
/// for the requested organization or a placeholder, never the stored one.
async fn stored_mcp(
    stores: &Stores,
    origin: &Origin,
    org: Option<Uuid>,
    prefix: &str,
) -> anyhow::Result<(Credential, bool)> {
    let target = org.map_or_else(|| "ORGANIZATION_ID".to_owned(), |org| org.to_string());
    let command = format!("{prefix}login --mcp --org {target}");
    if let Some((stored, source)) =
        read(stores, origin, Slot::Clerk(Resource::Mcp), Read::Once).await?
    {
        let id = stored.organization_id;
        anyhow::ensure!(
            org.is_none_or(|org| org == id),
            "MCP sign-in to {origin} is for organization {id}; run `{command}` for the intended organization"
        );
        // The stdio bridge needs even an expired record so it can name the
        // pending JSON-RPC request if the refresh grant was revoked.
        return Ok((stored.into_credential(source).0, true));
    }
    if read(stores, origin, Slot::Clerk(Resource::Api), Read::Once)
        .await?
        .is_some()
    {
        anyhow::bail!("no MCP sign-in for {origin}; run `{command}`");
    }
    Ok((
        load_slot(stores, origin, Slot::Device, None, org).await?,
        false,
    ))
}

async fn load_slot(
    stores: &Stores,
    origin: &Origin,
    slot: Slot,
    environment_token: Option<SecretString>,
    organization: Option<Uuid>,
) -> Result<Credential, CredentialError> {
    load_named(stores, origin, slot, environment_token, organization)
        .await
        .map(|(credential, _)| credential)
}

/// [`load_slot`], with the organization name a stored record kept.
async fn load_named(
    stores: &Stores,
    origin: &Origin,
    slot: Slot,
    environment_token: Option<SecretString>,
    organization: Option<Uuid>,
) -> Result<(Credential, Option<String>), CredentialError> {
    if let Some(token) = environment_token {
        let organization_id = match organization {
            Some(organization) => organization,
            None => sole_organization(origin, &token).await?,
        };
        let credential = Credential {
            token,
            organization_id,
            scope: None,
            expires_at: None,
            source: Source::Environment,
        };
        return Ok((credential, None));
    }
    let (stored, source) = stored_for(stores, origin, slot, organization).await?;
    Ok(stored.into_credential(source))
}

impl Stored {
    fn into_credential(self, source: Source) -> (Credential, Option<String>) {
        (
            Credential {
                token: SecretString::from(self.token),
                organization_id: self.organization_id,
                scope: self.scope,
                expires_at: self.expires_at,
                source,
            },
            self.organization_name,
        )
    }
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
    let stores = Stores::platform();
    load_slot_token(
        stores,
        origin,
        Slot::Device,
        environment_token,
        organization,
    )
    .await
}

/// Resolves only the token of the Clerk credential for exactly `resource`,
/// with no request, as [`load_token`] does for the device sign-in. A missing
/// or expired credential, or one approved for another organization, is
/// refused: the credential for the other resource and the device sign-in are
/// never used in its place.
pub async fn load_clerk_token(
    origin: &Origin,
    resource: Resource,
    environment_token: Option<SecretString>,
    organization: Option<Uuid>,
) -> Result<SecretString, CredentialError> {
    let stores = Stores::platform();
    let slot = Slot::Clerk(resource);
    load_slot_token(stores, origin, slot, environment_token, organization).await
}

async fn load_slot_token(
    stores: &Stores,
    origin: &Origin,
    slot: Slot,
    environment_token: Option<SecretString>,
    organization: Option<Uuid>,
) -> Result<SecretString, CredentialError> {
    if let Some(token) = environment_token {
        return Ok(token);
    }
    let (stored, _) = stored_for(stores, origin, slot, organization).await?;
    Ok(SecretString::from(stored.token))
}

/// The record in `slot` for `origin`, refused when `organization` names
/// another. A Clerk credential past its expiry is refused here, because the
/// CLI chooses it by resource; the server alone judges a device sign-in's
/// expiry, as before. An expired Clerk credential that kept a refresh token
/// is renewed first, so the expired token never reaches the resource and no
/// request that was already sent is repeated. One that expired while this
/// process remembered it is read from the keychain again before that.
async fn stored_for(
    stores: &Stores,
    origin: &Origin,
    slot: Slot,
    organization: Option<Uuid>,
) -> Result<(Stored, Source), CredentialError> {
    stored_for_with_prefix(stores, origin, slot, organization, "proofline ").await
}

async fn stored_for_with_prefix(
    stores: &Stores,
    origin: &Origin,
    slot: Slot,
    organization: Option<Uuid>,
    prefix: &str,
) -> Result<(Stored, Source), CredentialError> {
    let remembered = stores.remembers(origin).await;
    let mut found = read(stores, origin, slot, Read::Once).await?;
    if let (Slot::Clerk(_), true, Some((stored, _))) = (slot, remembered, &found)
        && expired(stored, device::now())
    {
        // A long-lived process outlives the credential it read at its start.
        // Another process may have renewed it since, and Clerk must not be
        // sent the refresh token that renewal has already used.
        found = read(stores, origin, slot, Read::Again).await?;
    }
    let (stored, source) = found.ok_or_else(|| CredentialError::Missing(origin.to_string()))?;
    if let Slot::Clerk(resource) = slot
        && expired(&stored, device::now())
    {
        let renew = match resource {
            Resource::Api => format!("{prefix}login --org {}", stored.organization_id),
            Resource::Mcp => format!(
                "{prefix}login --mcp --org {}",
                organization.unwrap_or(stored.organization_id)
            ),
        };
        let expired = CredentialError::Expired {
            origin: origin.to_string(),
            renew: renew.clone(),
        };
        if stored.renewal.is_none() || organization.is_some_and(|id| id != stored.organization_id) {
            return Err(expired);
        }
        return match renewed(stores, origin, resource, stored, source).await {
            Ok(renewed) => Ok(renewed),
            Err(Unrenewed::Refused) => Err(expired),
            Err(Unrenewed::Store(error)) => Err(error),
            Err(Unrenewed::Failed(reason)) => Err(CredentialError::NotRenewed {
                origin: origin.to_string(),
                reason,
                renew,
            }),
        };
    }
    Ok((for_organization(stored, organization)?, source))
}

enum Unrenewed {
    /// Clerk refused the refresh token, or this run's settings name another
    /// issuer or client: only a new sign-in helps.
    Refused,
    Store(CredentialError),
    Failed(String),
}

/// Uses `current` when another process replaced `before` with a different,
/// unexpired credential for the same organization; otherwise treats the
/// renewal as refused so a concurrent `logout` or incompatible sign-in wins.
fn adopt_current(
    before: &Stored,
    current: Option<(Stored, Source)>,
) -> Result<(Stored, Source), Unrenewed> {
    match current {
        Some((current, source))
            if current.token != before.token && !expired(&current, device::now()) =>
        {
            for_organization(current, Some(before.organization_id))
                .map(|current| (current, source))
                .map_err(Unrenewed::Store)
        }
        _ => Err(Unrenewed::Refused),
    }
}

/// Exchanges the refresh token of the expired `stored` record once, and keeps
/// the new access token, its expiry and any rotated refresh token only if the
/// store it came from still holds `stored`. If another process signed out or
/// signed in meanwhile, that change stays; a different, unexpired record for
/// the same organization is used as it stands, both after a refusal and when
/// saving the renewal loses the race.
async fn renewed(
    stores: &Stores,
    origin: &Origin,
    resource: Resource,
    stored: Stored,
    source: Source,
) -> Result<(Stored, Source), Unrenewed> {
    let slot = Slot::Clerk(resource);
    let kept = stored.renewal.as_ref().ok_or(Unrenewed::Refused)?;
    let renewal = Renewal {
        refresh_token: SecretString::from(kept.refresh_token.clone()),
        issuer: Origin::parse(&kept.issuer)
            .map_err(|_| Unrenewed::Store(CredentialError::Corrupt))?,
        client_id: kept.client_id.clone(),
    };
    let tokens = match clerk_sign_in::renew(origin, resource, &renewal).await {
        Ok(tokens) => tokens,
        Err(clerk_sign_in::RenewalError::Refused | clerk_sign_in::RenewalError::OtherClient) => {
            let current = read(stores, origin, slot, Read::Again)
                .await
                .map_err(Unrenewed::Store)?;
            return adopt_current(&stored, current);
        }
        Err(clerk_sign_in::RenewalError::Failed(error)) => {
            return Err(Unrenewed::Failed(format!("{error:#}")));
        }
    };
    if expired_at(tokens.expires_at, device::now()) {
        return Err(Unrenewed::Failed(
            "Clerk issued an access token that has already expired".to_owned(),
        ));
    }
    let next = Stored {
        token: tokens.access_token.expose_secret().to_owned(),
        organization_id: stored.organization_id,
        scope: stored.scope.clone(),
        expires_at: tokens.expires_at,
        organization_name: stored.organization_name.clone(),
        renewal: Some(StoredRenewal::from(&Renewal {
            refresh_token: tokens.refresh_token.unwrap_or(renewal.refresh_token),
            ..renewal
        })),
    };
    match store_renewed(stores, origin, slot, &stored, &next, source)
        .await
        .map_err(Unrenewed::Store)?
    {
        RenewedWrite::Written(written) => Ok((next, written)),
        RenewedWrite::Superseded(current) => adopt_current(&stored, current),
    }
}

fn expired(stored: &Stored, now: u64) -> bool {
    expired_at(stored.expires_at, now)
}

fn expired_at(expires_at: Option<u64>, now: u64) -> bool {
    expires_at.is_some_and(|expires_at| expires_at <= now)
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
        .map_err(|error| match &error {
            McpError::Http(
                McpHttpError::Transport
                | McpHttpError::Timeout
                | McpHttpError::Http(429 | 500..=599),
            ) => CredentialError::OrganizationUnavailable(error.to_string()),
            _ => CredentialError::OrganizationUnknown(error.to_string()),
        })?
        .ok_or(CredentialError::OrganizationRequired)
}

/// The record in this slot and where it was found: the keychain first,
/// then the credential file, which also serves a host whose keychain came back.
async fn read(
    stores: &Stores,
    origin: &Origin,
    slot: Slot,
    read: Read,
) -> Result<Option<(Stored, Source)>, CredentialError> {
    let unreachable = match stores.kept(origin, read).await {
        Kept::Records(records) => match records.slot(slot) {
            Some(stored) => return Ok(Some((stored.clone(), Source::Keychain))),
            None => None,
        },
        Kept::Corrupt => return Err(CredentialError::Corrupt),
        Kept::Failed(KeychainFailure::Unreachable(detail)) => Some(detail),
        Kept::Failed(KeychainFailure::Refused(detail)) => {
            return Err(CredentialError::Keychain(detail));
        }
    };
    let stored = fallback::read(stores, &slot.key(origin), unreachable)?;
    Ok(stored.map(|stored| (stored, Source::File)))
}

/// Fails when no sign-in could be kept, so a sign-in can stop before the
/// person approves a token the CLI could not keep.
pub async fn probe(origin: &Origin) -> Result<(), CredentialError> {
    let stores = Stores::platform();
    match stores.kept(origin, Read::Once).await {
        // A new sign-in replaces a record that cannot be read.
        Kept::Records(_) | Kept::Corrupt => Ok(()),
        Kept::Failed(KeychainFailure::Unreachable(detail)) => fallback::prepare(stores, detail),
        Kept::Failed(KeychainFailure::Refused(detail)) => Err(CredentialError::Keychain(detail)),
    }
}

/// Keeps a Proofline token as the only sign-in for `origin`, in the keychain,
/// or in the credential file when the keychain cannot be reached. Returns
/// where it went. Both Clerk credentials go: one left behind would be selected
/// before this token.
pub async fn store(origin: &Origin, credential: &Credential) -> Result<Source, CredentialError> {
    replace_with_scoped(Stores::platform(), origin, credential).await
}

/// Keeps a Clerk credential for exactly `resource` at `origin`, where [`store`]
/// would keep a sign-in, with what renews it and the organization's name when
/// the sign-in learned it. It replaces only that resource's credential.
pub async fn store_clerk(
    origin: &Origin,
    resource: Resource,
    credential: &Credential,
    renewal: Option<&Renewal>,
    organization_name: Option<&str>,
) -> Result<Source, CredentialError> {
    let stored = Stored {
        renewal: renewal.map(StoredRenewal::from),
        organization_name: organization_name.map(str::to_owned),
        ..Stored::from(credential)
    };
    store_stored(Stores::platform(), origin, Slot::Clerk(resource), &stored).await
}

#[cfg(test)]
async fn store_slot(
    stores: &Stores,
    origin: &Origin,
    slot: Slot,
    credential: &Credential,
) -> Result<Source, CredentialError> {
    store_stored(stores, origin, slot, &Stored::from(credential)).await
}

async fn store_stored(
    stores: &Stores,
    origin: &Origin,
    slot: Slot,
    stored: &Stored,
) -> Result<Source, CredentialError> {
    let record = stored.clone();
    let changed = stores
        .change(origin, move |records| {
            *records.slot_mut(slot) = Some(record);
        })
        .await;
    match changed {
        Ok(()) => Ok(Source::Keychain),
        Err(KeychainFailure::Unreachable(detail)) => {
            fallback::write(stores, &slot.key(origin), stored.clone(), detail)
                .map(|()| Source::File)
        }
        Err(KeychainFailure::Refused(detail)) => Err(CredentialError::Keychain(detail)),
    }
}

/// Keeps a renewed credential only when the store it came from still holds
/// `before`. A `logout` or a newer sign-in that landed while the refresh was
/// in flight stays intact and is returned as `Superseded`.
async fn store_renewed(
    stores: &Stores,
    origin: &Origin,
    slot: Slot,
    before: &Stored,
    next: &Stored,
    source: Source,
) -> Result<RenewedWrite, CredentialError> {
    match source {
        Source::Keychain => match stores
            .replace_if_unchanged(origin, slot, before.clone(), next.clone())
            .await
        {
            Ok(KeychainSwap::Written) => Ok(RenewedWrite::Written(Source::Keychain)),
            Ok(KeychainSwap::Changed(Some(current))) => {
                Ok(RenewedWrite::Superseded(Some((current, Source::Keychain))))
            }
            Ok(KeychainSwap::Changed(None)) => {
                let file = fallback::read(stores, &slot.key(origin), None)?
                    .map(|stored| (stored, Source::File));
                Ok(RenewedWrite::Superseded(file))
            }
            Ok(KeychainSwap::Corrupt) => Err(CredentialError::Corrupt),
            Err(KeychainFailure::Unreachable(detail) | KeychainFailure::Refused(detail)) => {
                Err(CredentialError::Keychain(detail))
            }
        },
        Source::File => {
            let unreachable = match stores.kept(origin, Read::Again).await {
                Kept::Records(records) => {
                    if let Some(current) = records.slot(slot) {
                        return Ok(RenewedWrite::Superseded(Some((
                            current.clone(),
                            Source::Keychain,
                        ))));
                    }
                    None
                }
                Kept::Corrupt => return Err(CredentialError::Corrupt),
                Kept::Failed(KeychainFailure::Unreachable(detail)) => Some(detail),
                Kept::Failed(KeychainFailure::Refused(detail)) => {
                    return Err(CredentialError::Keychain(detail));
                }
            };
            fallback::write_if_unchanged(
                stores,
                &slot.key(origin),
                before,
                next.clone(),
                unreachable,
            )
        }
        Source::Environment => Ok(RenewedWrite::Superseded(None)),
    }
}

/// Which kinds of sign-in [`remove`] found for one origin. Each is ended
/// remotely by a different console control, so `logout` names each one.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Removed {
    /// The Proofline-issued token of the device or scoped sign-in.
    pub proofline: bool,
    /// A Clerk API or MCP credential.
    pub clerk: bool,
}

impl Removed {
    const fn found(&mut self, slot: Slot) {
        match slot {
            Slot::Device => self.proofline = true,
            Slot::Clerk(_) => self.clerk = true,
        }
    }
}

/// Removes every credential stored for `origin`, the device sign-in and both
/// Clerk credentials, from the keychain and the credential file. Returns
/// which existed. Other origins keep theirs.
pub async fn remove(origin: &Origin) -> Result<Removed, CredentialError> {
    remove_in(Stores::platform(), origin).await
}

/// Removes only the Clerk credential for exactly `resource` at `origin`, which
/// a sign-in that exchanged its Clerk token for a scoped one must not keep.
pub async fn remove_clerk(origin: &Origin, resource: Resource) -> Result<bool, CredentialError> {
    let removed = remove_slots(Stores::platform(), origin, &[Slot::Clerk(resource)]).await?;
    Ok(removed.clerk)
}

async fn replace_with_scoped(
    stores: &Stores,
    origin: &Origin,
    credential: &Credential,
) -> Result<Source, CredentialError> {
    let stored = Stored::from(credential);
    let device = stored.clone();
    let changed = stores
        .change(origin, move |records| {
            *records = Records {
                device: Some(device),
                ..Records::default()
            };
        })
        .await;
    match changed {
        Ok(()) => {
            fallback::remove(stores, &Slot::keys(origin), None)?;
            Ok(Source::Keychain)
        }
        Err(KeychainFailure::Unreachable(detail)) => {
            #[cfg(unix)]
            {
                (stores.file)()?
                    .write_scoped(origin, stored)
                    .map_err(|error| fallback::unusable(&detail, &error))?;
                Ok(Source::File)
            }
            #[cfg(not(unix))]
            {
                drop(stored);
                Err(CredentialError::Keychain(detail))
            }
        }
        Err(KeychainFailure::Refused(detail)) => Err(CredentialError::Keychain(detail)),
    }
}

async fn remove_in(stores: &Stores, origin: &Origin) -> Result<Removed, CredentialError> {
    remove_slots(stores, origin, &Slot::ALL).await
}

fn delete_keys(store: &CredentialStore, keys: &[String]) -> keyring_core::Result<bool> {
    let mut existed = false;
    for key in keys {
        match store.build(SERVICE, key, None)?.delete_credential() {
            Ok(()) => existed = true,
            Err(Error::NoEntry) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(existed)
}

/// Removes the sign-ins in `slots` from the origin's keychain record and from
/// the credential file, and reports which kinds either held.
async fn remove_slots(
    stores: &Stores,
    origin: &Origin,
    slots: &[Slot],
) -> Result<Removed, CredentialError> {
    let taken = slots.to_vec();
    let changed = stores
        .change(origin, move |records| {
            let mut removed = Removed::default();
            for slot in taken {
                if records.slot_mut(slot).take().is_some() {
                    removed.found(slot);
                }
            }
            removed
        })
        .await;
    let (mut removed, unreachable) = match changed {
        Ok(removed) => (removed, None),
        Err(KeychainFailure::Unreachable(detail)) => (Removed::default(), Some(detail)),
        Err(KeychainFailure::Refused(detail)) => return Err(CredentialError::Keychain(detail)),
    };
    for slot in slots {
        if fallback::remove(stores, &[slot.key(origin)], unreachable.clone())? {
            removed.found(*slot);
        }
    }
    Ok(removed)
}

/// The credential file where the platform has one. Each call names the
/// keychain's failure, if any, so a platform without the file reports it.
#[cfg(unix)]
mod fallback {
    use super::file::FileSwap;
    use super::{CredentialError, RenewedWrite, Source, Stored, Stores};

    /// With a working keychain, a host with no configuration directory simply
    /// has no file.
    pub(super) fn read(
        stores: &Stores,
        key: &str,
        keychain: Option<String>,
    ) -> Result<Option<Stored>, CredentialError> {
        match (stores.file)() {
            Ok(file) => file.read(key),
            Err(_) if keychain.is_none() => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub(super) fn prepare(stores: &Stores, keychain: String) -> Result<(), CredentialError> {
        (stores.file)()
            .and_then(|file| file.prepare())
            .map_err(|error| unusable(&keychain, &error))
    }

    pub(super) fn write(
        stores: &Stores,
        key: &str,
        stored: Stored,
        keychain: String,
    ) -> Result<(), CredentialError> {
        (stores.file)()
            .and_then(|file| file.write(key, stored))
            .map_err(|error| unusable(&keychain, &error))
    }

    pub(super) fn write_if_unchanged(
        stores: &Stores,
        key: &str,
        before: &Stored,
        next: Stored,
        keychain: Option<String>,
    ) -> Result<RenewedWrite, CredentialError> {
        let result = (stores.file)().and_then(|file| file.write_if_unchanged(key, before, next));
        match (result, keychain) {
            (Ok(FileSwap::Written), _) => Ok(RenewedWrite::Written(Source::File)),
            (Ok(FileSwap::Changed(current)), _) => Ok(RenewedWrite::Superseded(
                current.map(|stored| (stored, Source::File)),
            )),
            (Err(error), Some(keychain)) => Err(unusable(&keychain, &error)),
            (Err(error), None) => Err(error),
        }
    }

    pub(super) fn remove(
        stores: &Stores,
        keys: &[String],
        keychain: Option<String>,
    ) -> Result<bool, CredentialError> {
        match (stores.file)() {
            Ok(file) => file.remove(keys),
            Err(_) if keychain.is_none() => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Neither store can keep a sign-in: name both failures.
    pub(super) fn unusable(keychain: &str, file: &CredentialError) -> CredentialError {
        CredentialError::Keychain(format!("{keychain}; {file}"))
    }
}

/// Windows Credential Manager is part of every session, so the keychain's
/// failure stands.
#[cfg(not(unix))]
mod fallback {
    use super::{CredentialError, RenewedWrite, Stored, Stores};

    pub(super) fn read(
        _stores: &Stores,
        _key: &str,
        keychain: Option<String>,
    ) -> Result<Option<Stored>, CredentialError> {
        keychain.map_or(Ok(None), |detail| Err(CredentialError::Keychain(detail)))
    }

    pub(super) fn prepare(_stores: &Stores, keychain: String) -> Result<(), CredentialError> {
        Err(CredentialError::Keychain(keychain))
    }

    pub(super) fn write(
        _stores: &Stores,
        _key: &str,
        _stored: Stored,
        keychain: String,
    ) -> Result<(), CredentialError> {
        Err(CredentialError::Keychain(keychain))
    }

    pub(super) fn write_if_unchanged(
        _stores: &Stores,
        _key: &str,
        _before: &Stored,
        _next: Stored,
        keychain: Option<String>,
    ) -> Result<RenewedWrite, CredentialError> {
        keychain.map_or(Ok(RenewedWrite::Superseded(None)), |detail| {
            Err(CredentialError::Keychain(detail))
        })
    }

    pub(super) fn remove(
        _stores: &Stores,
        _keys: &[String],
        keychain: Option<String>,
    ) -> Result<bool, CredentialError> {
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
            organization_name: None,
            renewal: None,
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

/// Round trips through a keychain fixture and a temporary credential file.
#[cfg(all(test, unix))]
mod resource_tests {
    use std::any::Any;
    use std::os::unix::fs::PermissionsExt as _;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use keyring_core::api::{CredentialApi, CredentialStoreApi};
    use keyring_core::{Entry, mock};

    use super::file::CredentialFile;
    use super::*;

    const ORGANIZATION: Uuid = Uuid::from_u128(1);
    /// A device sign-in as releases before Clerk credentials wrote it, under
    /// an entry of its own.
    const LEGACY: &str = r#"{"token":"legacy-token","organization_id":"00000000-0000-0000-0000-000000000001","scope":"reviews:read findings:read","expires_at":1700000000}"#;
    /// What `logout` finds after a device or scoped sign-in alone.
    const PROOFLINE: Removed = Removed {
        proofline: true,
        clerk: false,
    };

    #[derive(Clone, Copy, Debug)]
    enum Keychain {
        Answers,
        /// No session bus, as in a container: the file takes over.
        Unreachable,
        Locked,
    }

    /// A keychain that counts each read of an entry's secret, found or not.
    /// macOS can ask the person to approve every one that finds an entry.
    struct Counting {
        inner: Arc<CredentialStore>,
        reads: Arc<AtomicUsize>,
        refuse_legacy: Arc<AtomicBool>,
    }

    impl CredentialStoreApi for Counting {
        fn vendor(&self) -> String {
            self.inner.vendor()
        }

        fn id(&self) -> String {
            self.inner.id()
        }

        fn build(
            &self,
            service: &str,
            user: &str,
            modifiers: Option<&HashMap<&str, &str>>,
        ) -> keyring_core::Result<Entry> {
            let entry = self.inner.build(service, user, modifiers)?;
            Ok(Entry::new_with_credential(Arc::new(Counted {
                entry,
                reads: Arc::clone(&self.reads),
                refuse_legacy: user
                    .ends_with("#sign-ins")
                    .then(|| Arc::clone(&self.refuse_legacy)),
            })))
        }

        fn as_any(&self) -> &dyn Any {
            self
        }
    }

    struct Counted {
        entry: Entry,
        reads: Arc<AtomicUsize>,
        refuse_legacy: Option<Arc<AtomicBool>>,
    }

    impl CredentialApi for Counted {
        fn set_secret(&self, secret: &[u8]) -> keyring_core::Result<()> {
            self.entry.set_secret(secret)
        }

        fn get_secret(&self) -> keyring_core::Result<Vec<u8>> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            if self
                .refuse_legacy
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::SeqCst))
            {
                return Err(Error::NoStorageAccess(Box::new(std::io::Error::other(
                    "legacy item approval refused",
                ))));
            }
            self.entry.get_secret()
        }

        fn delete_credential(&self) -> keyring_core::Result<()> {
            self.entry.delete_credential()
        }

        fn get_credential(
            &self,
        ) -> keyring_core::Result<Option<Arc<keyring_core::api::Credential>>> {
            Ok(None)
        }

        fn get_specifiers(&self) -> Option<(String, String)> {
            self.entry.get_specifiers()
        }

        fn as_any(&self) -> &dyn Any {
            self
        }
    }

    struct Fixture {
        root: tempfile::TempDir,
        keychain: Arc<CredentialStore>,
        reads: Arc<AtomicUsize>,
        refuse_legacy: Arc<AtomicBool>,
    }

    impl Fixture {
        fn new() -> Self {
            let reads = Arc::new(AtomicUsize::new(0));
            let refuse_legacy = Arc::new(AtomicBool::new(false));
            let keychain: Arc<CredentialStore> = Arc::new(Counting {
                inner: mock::Store::new().unwrap(),
                reads: Arc::clone(&reads),
                refuse_legacy: Arc::clone(&refuse_legacy),
            });
            Self {
                root: tempfile::tempdir().unwrap(),
                keychain,
                reads,
                refuse_legacy,
            }
        }

        /// The keychain reads since the last call.
        fn reads(&self) -> usize {
            self.reads.swap(0, Ordering::SeqCst)
        }

        /// The keychain entry under `key`, with no read counted.
        fn entry(&self, key: &str) -> Option<String> {
            let found = self
                .keychain
                .build(SERVICE, key, None)
                .unwrap()
                .get_password();
            self.reads.fetch_sub(1, Ordering::SeqCst);
            match found {
                Ok(raw) => Some(raw),
                Err(Error::NoEntry) => None,
                Err(error) => panic!("{error}"),
            }
        }

        /// Files `raw` where releases before the origin's record kept `slot`.
        fn earlier_release(&self, origin: &Origin, slot: Slot, raw: &str) {
            let entry = self.keychain.build(SERVICE, &slot.key(origin), None);
            entry.unwrap().set_password(raw).unwrap();
        }

        fn file(&self) -> CredentialFile {
            CredentialFile::in_directory(self.root.path().join("proofline"))
        }

        /// The stores of a new process: each remembers its own keychain read.
        fn stores(&self, keychain: Keychain) -> Stores {
            let failure = || -> keyring_core::error::PlatformError {
                Box::new(std::io::Error::other("keychain fixture"))
            };
            let store = Arc::clone(&self.keychain);
            let directory = self.root.path().join("proofline");
            Stores {
                layout: || Ok(Layout::Legacy),
                keychain: Arc::new(move || match keychain {
                    Keychain::Answers => Ok(Arc::clone(&store)),
                    Keychain::Unreachable => Err(Error::PlatformFailure(failure())),
                    Keychain::Locked => Err(Error::NoStorageAccess(failure())),
                }),
                file: Box::new(move || Ok(CredentialFile::in_directory(directory.clone()))),
                kept: tokio::sync::Mutex::default(),
            }
        }
    }

    fn origin(host: &str) -> Origin {
        Origin::parse(&format!("https://{host}")).unwrap()
    }

    fn credential(token: &str, scope: &str, expires_at: u64) -> Credential {
        Credential {
            token: SecretString::from(token.to_owned()),
            organization_id: ORGANIZATION,
            scope: Some(scope.to_owned()),
            expires_at: Some(expires_at),
            source: Source::Environment,
        }
    }

    async fn clerk(
        stores: &Stores,
        origin: &Origin,
        resource: Resource,
        organization: Option<Uuid>,
    ) -> Result<Credential, CredentialError> {
        load_slot(stores, origin, Slot::Clerk(resource), None, organization).await
    }

    async fn device(stores: &Stores, origin: &Origin) -> Result<Credential, CredentialError> {
        load_slot(stores, origin, Slot::Device, None, None).await
    }

    #[tokio::test]
    async fn each_resource_round_trips_alone_through_the_keychain_and_the_file() {
        for (keychain, source) in [
            (Keychain::Answers, Source::Keychain),
            (Keychain::Unreachable, Source::File),
        ] {
            let fixture = Fixture::new();
            let stores = fixture.stores(keychain);
            let origin = origin("a.example");
            let later = device::now() + 3600;
            let api = credential("api-token", "reviews:read", later);
            let mcp = credential("mcp-token", "findings:read", later + 1);
            for (resource, credential) in [(Resource::Api, &api), (Resource::Mcp, &mcp)] {
                let kept = store_slot(&stores, &origin, Slot::Clerk(resource), credential).await;
                assert_eq!(kept.unwrap(), source, "{keychain:?}");
            }

            // Same origin and organization, and still each resource's own.
            for (resource, expected) in [(Resource::Api, &api), (Resource::Mcp, &mcp)] {
                let read = clerk(&stores, &origin, resource, Some(ORGANIZATION))
                    .await
                    .unwrap();
                assert_eq!(read.token.expose_secret(), expected.token.expose_secret());
                assert_eq!(read.organization_id, ORGANIZATION);
                assert_eq!(read.scope, expected.scope);
                assert_eq!(read.expires_at, expected.expires_at);
                assert_eq!(read.source, source);
            }
            // Neither is a device sign-in.
            assert!(matches!(
                device(&stores, &origin).await,
                Err(CredentialError::Missing(_))
            ));

            let path = fixture.file().path();
            if source == Source::File {
                let mode = std::fs::metadata(&path).unwrap().permissions().mode();
                assert_eq!(mode & 0o777, 0o600);
            } else {
                assert!(!path.exists());
            }
        }
    }

    #[tokio::test]
    async fn only_a_current_setup_grant_for_the_organization_serves_a_setup_read() {
        const OTHER: Uuid = Uuid::from_u128(2);
        let fixture = Fixture::new();
        let stores = fixture.stores(Keychain::Unreachable);
        let origin = origin("a.example");
        let now = device::now();
        assert!(setup_grant(&stores, &origin, None).await.unwrap().is_none());
        for (scope, expires_at, org, selected) in [
            ("reviews:read setup:write", now + 3600, None, true),
            (
                "reviews:read setup:write",
                now + 3600,
                Some(ORGANIZATION),
                true,
            ),
            ("reviews:read setup:write", now + 3600, Some(OTHER), false),
            ("reviews:read setup:write", now, Some(ORGANIZATION), false),
            ("reviews:read setup:writer", now + 3600, None, false),
        ] {
            let grant = credential("setup-grant", scope, expires_at);
            store_slot(&stores, &origin, Slot::Device, &grant)
                .await
                .unwrap();
            let found = setup_grant(&stores, &origin, org).await.unwrap();
            assert_eq!(
                found.map(|found| found.token.expose_secret().to_owned()),
                selected.then(|| "setup-grant".to_owned()),
                "{scope} {org:?}"
            );
        }
        // A Clerk record is never a setup grant.
        let stores = Fixture::new().stores(Keychain::Unreachable);
        let clerk = credential("api-token", "setup:write", now + 3600);
        for resource in [Resource::Api, Resource::Mcp] {
            store_slot(&stores, &origin, Slot::Clerk(resource), &clerk)
                .await
                .unwrap();
        }
        assert!(setup_grant(&stores, &origin, None).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn an_unusable_credential_never_selects_another_resources() {
        for keychain in [Keychain::Answers, Keychain::Unreachable] {
            let fixture = Fixture::new();
            let stores = fixture.stores(keychain);
            let origin = origin("a.example");
            let now = device::now();
            let usable = credential("api-token", "reviews:read", now + 3600);
            store_slot(&stores, &origin, Slot::Clerk(Resource::Api), &usable)
                .await
                .unwrap();
            store_slot(&stores, &origin, Slot::Device, &usable)
                .await
                .unwrap();

            // Missing, beside a usable API credential and a device sign-in.
            assert!(matches!(
                clerk(&stores, &origin, Resource::Mcp, Some(ORGANIZATION)).await,
                Err(CredentialError::Missing(_))
            ));

            let stale = credential("mcp-token", "findings:read", now - 1);
            store_slot(&stores, &origin, Slot::Clerk(Resource::Mcp), &stale)
                .await
                .unwrap();
            assert!(matches!(
                clerk(&stores, &origin, Resource::Mcp, Some(ORGANIZATION)).await,
                Err(CredentialError::Expired { .. })
            ));
            let token = load_slot_token(&stores, &origin, Slot::Clerk(Resource::Mcp), None, None);
            assert!(matches!(token.await, Err(CredentialError::Expired { .. })));

            let mut elsewhere = credential("mcp-token", "findings:read", now + 3600);
            elsewhere.organization_id = Uuid::from_u128(2);
            store_slot(&stores, &origin, Slot::Clerk(Resource::Mcp), &elsewhere)
                .await
                .unwrap();
            assert!(matches!(
                clerk(&stores, &origin, Resource::Mcp, Some(ORGANIZATION)).await,
                Err(CredentialError::OtherOrganization(id)) if id == elsewhere.organization_id
            ));

            // The API credential was not replaced along the way.
            let api = clerk(&stores, &origin, Resource::Api, Some(ORGANIZATION)).await;
            assert_eq!(api.unwrap().token.expose_secret(), "api-token");
        }
    }

    #[tokio::test]
    async fn recovered_keychain_clears_superseded_sign_ins_before_serving_the_origin() {
        let fixture = Fixture::new();
        let recovered = fixture.stores(Keychain::Answers);
        let offline = fixture.stores(Keychain::Unreachable);
        let (here, elsewhere) = (origin("a.example"), origin("b.example"));
        let previous = credential("previous", "", device::now() + 3600);
        for origin in [&here, &elsewhere] {
            for slot in Slot::ALL {
                store_slot(&recovered, origin, slot, &previous)
                    .await
                    .unwrap();
            }
        }
        // The server judges a Proofline token's expiry. Even an expired one
        // must never let a command retry with an earlier full-access bearer.
        let scoped = credential("scoped", "reviews:read", 1);
        assert_eq!(
            replace_with_scoped(&offline, &here, &scoped).await.unwrap(),
            Source::File
        );
        let recovered = fixture.stores(Keychain::Answers);
        for resource in [Resource::Api, Resource::Mcp] {
            assert!(matches!(
                clerk(&recovered, &here, resource, None).await,
                Err(CredentialError::Missing(_))
            ));
            assert_eq!(
                clerk(&recovered, &elsewhere, resource, None)
                    .await
                    .unwrap()
                    .token
                    .expose_secret(),
                "previous"
            );
        }
        assert_eq!(
            device(&recovered, &here)
                .await
                .unwrap()
                .token
                .expose_secret(),
            "scoped"
        );
        let fresh = credential("fresh", "", device::now() + 3600);
        store_slot(&recovered, &here, Slot::Clerk(Resource::Api), &fresh)
            .await
            .unwrap();
        assert_eq!(
            clerk(&recovered, &here, Resource::Api, None)
                .await
                .unwrap()
                .token
                .expose_secret(),
            "fresh"
        );
        assert!(matches!(
            clerk(&recovered, &here, Resource::Mcp, None).await,
            Err(CredentialError::Missing(_))
        ));
    }

    #[tokio::test]
    async fn recovery_cannot_restore_an_old_credential_when_the_scoped_file_is_unusable() {
        for missing in [false, true] {
            let fixture = Fixture::new();
            let origin = origin("a.example");
            let recovered = fixture.stores(Keychain::Answers);
            let previous = credential("previous", "", device::now() + 3600);
            for slot in Slot::ALL {
                store_slot(&recovered, &origin, slot, &previous)
                    .await
                    .unwrap();
            }
            replace_with_scoped(
                &fixture.stores(Keychain::Unreachable),
                &origin,
                &credential("scoped", "reviews:read", 1),
            )
            .await
            .unwrap();
            let path = fixture.file().path();
            if missing {
                std::fs::remove_file(path).unwrap();
            } else {
                std::fs::write(path, b"{").unwrap();
            }
            let recovered = fixture.stores(Keychain::Answers);
            for slot in Slot::ALL {
                assert!(matches!(
                    load_slot(&recovered, &origin, slot, None, None).await,
                    Err(CredentialError::Corrupt | CredentialError::Missing(_))
                ));
            }
        }
    }

    #[tokio::test]
    async fn only_an_unscoped_clerk_record_keeps_a_refresh_token() {
        let fixture = Fixture::new();
        let stores = fixture.stores(Keychain::Unreachable);
        let origin = origin("a.example");
        let renewal = StoredRenewal {
            refresh_token: "fixture-refresh-token".to_owned(),
            // No issuer answers here, so an attempted renewal would fail.
            issuer: "https://clerk.invalid".to_owned(),
            client_id: "cli".to_owned(),
        };
        let renewable = Stored {
            renewal: Some(renewal.clone()),
            ..Stored::from(&credential("clerk", "", device::now() + 3600))
        };
        store_stored(&stores, &origin, Slot::Clerk(Resource::Api), &renewable)
            .await
            .unwrap();
        // The device slot never renews, even a record that names a renewal.
        let device_record = Stored {
            renewal: Some(renewal),
            ..Stored::from(&credential("device", "reviews:read", 1))
        };
        store_stored(&stores, &origin, Slot::Device, &device_record)
            .await
            .unwrap();
        let read = device(&stores, &origin).await.unwrap();
        assert_eq!(read.token.expose_secret(), "device");

        // A scoped sign-in drops every Clerk record and keeps no refresh token.
        replace_with_scoped(&stores, &origin, &credential("scoped", "reviews:read", 1))
            .await
            .unwrap();
        let file = std::fs::read_to_string(fixture.file().path()).unwrap();
        assert!(!file.contains("fixture-refresh-token"), "{file}");
        assert!(!file.contains("renewal"), "{file}");
    }

    #[tokio::test]
    async fn a_clerk_record_keeps_its_organization_name_and_a_device_record_has_none() {
        let fixture = Fixture::new();
        let stores = fixture.stores(Keychain::Answers);
        let origin = origin("a.example");
        let named = Stored {
            organization_name: Some("Acme".to_owned()),
            ..Stored::from(&credential("clerk", "", device::now() + 3600))
        };
        fixture.earlier_release(&origin, Slot::Device, LEGACY);
        store_stored(&stores, &origin, Slot::Clerk(Resource::Api), &named)
            .await
            .unwrap();

        let (_, name) = load_named(&stores, &origin, Slot::Clerk(Resource::Api), None, None)
            .await
            .unwrap();
        assert_eq!(name.as_deref(), Some("Acme"));
        // A record written before names were kept reads with none.
        let (read, name) = load_named(&stores, &origin, Slot::Device, None, None)
            .await
            .unwrap();
        assert_eq!(read.token.expose_secret(), "legacy-token");
        assert_eq!(name, None);
    }

    #[tokio::test]
    async fn a_legacy_device_sign_in_still_reads_and_clears() {
        let fixture = Fixture::new();
        let stores = fixture.stores(Keychain::Answers);
        let origin = origin("a.example");
        fixture.earlier_release(&origin, Slot::Device, LEGACY);

        // The server judges a device sign-in's expiry, so a past one still reads.
        let read = device(&stores, &origin).await.unwrap();
        assert_eq!(read.token.expose_secret(), "legacy-token");
        assert_eq!(read.organization_id, ORGANIZATION);
        assert_eq!(read.scope.as_deref(), Some("reviews:read findings:read"));
        assert_eq!(read.expires_at, Some(1_700_000_000));
        assert_eq!(read.source, Source::Keychain);
        // The first read moved it into the origin's record.
        assert!(fixture.entry(&Slot::Device.key(&origin)).is_none());
        assert!(fixture.entry(&Records::key(&origin)).is_some());
        assert!(matches!(
            load_slot(
                &stores,
                &origin,
                Slot::Device,
                None,
                Some(Uuid::from_u128(2))
            )
            .await,
            Err(CredentialError::OtherOrganization(ORGANIZATION))
        ));
        // It is no Clerk credential for either resource.
        for resource in [Resource::Api, Resource::Mcp] {
            assert!(matches!(
                clerk(&stores, &origin, resource, None).await,
                Err(CredentialError::Missing(_))
            ));
        }

        assert_eq!(remove_in(&stores, &origin).await.unwrap(), PROOFLINE);
        assert!(matches!(
            device(&stores, &origin).await,
            Err(CredentialError::Missing(_))
        ));
        assert!(fixture.entry(&Records::key(&origin)).is_none());
    }

    /// Everything one process asks about an origin's sign-ins: what `status`,
    /// an API command, a native MCP command and the bridge select.
    async fn every_lookup(stores: &Stores, origin: &Origin) -> (Option<String>, Option<String>) {
        let token = |credential: Credential| credential.token.expose_secret().to_owned();
        let mut selected = (None, None);
        for _ in 0..2 {
            let api = api_in(stores, origin, None, None).await;
            let mcp = stored_mcp(stores, origin, None, "proofline ").await;
            selected = (
                api.ok().map(|api| token(api.credential)),
                mcp.ok().map(|(credential, _)| token(credential)),
            );
        }
        selected
    }

    #[tokio::test]
    async fn one_process_reads_the_keychain_once_for_each_sign_in_path() {
        let origin = origin("a.example");
        let later = device::now() + 3600;
        let some = |token: &str| Some(token.to_owned());
        // The device sign-in, the Clerk API credential alone, and both Clerk
        // credentials: the three selections `api_in` and `stored_mcp` make.
        let paths: [(&[(Slot, &str)], _); 3] = [
            (
                &[(Slot::Device, "device")],
                (some("device"), some("device")),
            ),
            (&[(Slot::Clerk(Resource::Api), "api")], (some("api"), None)),
            (
                &[
                    (Slot::Clerk(Resource::Api), "api"),
                    (Slot::Clerk(Resource::Mcp), "mcp"),
                ],
                (some("api"), some("mcp")),
            ),
        ];
        for (sign_ins, expected) in paths {
            // Signed in by this release.
            let fixture = Fixture::new();
            let login = fixture.stores(Keychain::Answers);
            for (slot, token) in sign_ins {
                let credential = credential(token, "reviews:read", later);
                store_slot(&login, &origin, *slot, &credential)
                    .await
                    .unwrap();
            }
            fixture.reads();
            let process = fixture.stores(Keychain::Answers);
            assert_eq!(every_lookup(&process, &origin).await, expected);
            assert_eq!(fixture.reads(), 1, "{expected:?}");

            // Signed in by an earlier release, one entry for each sign-in.
            let fixture = Fixture::new();
            for (slot, token) in sign_ins {
                let stored = Stored::from(&credential(token, "reviews:read", later));
                let raw = serde_json::to_string(&stored).unwrap();
                fixture.earlier_release(&origin, *slot, &raw);
            }
            let first = fixture.stores(Keychain::Answers);
            assert_eq!(every_lookup(&first, &origin).await, expected);
            for slot in Slot::ALL {
                assert!(fixture.entry(&slot.key(&origin)).is_none());
            }
            fixture.reads();
            let next = fixture.stores(Keychain::Answers);
            assert_eq!(every_lookup(&next, &origin).await, expected);
            assert_eq!(fixture.reads(), 1, "{expected:?}");

            // Logout leaves no entry behind, old or new, even one that an
            // earlier release still running filed after the move.
            fixture.earlier_release(&origin, Slot::Clerk(Resource::Mcp), "{}");
            let removed = remove_in(&next, &origin).await.unwrap();
            assert!(removed.proofline || removed.clerk);
            for key in Records::keychain_keys(&origin) {
                assert!(fixture.entry(&key).is_none(), "{key}");
            }
        }
    }

    #[tokio::test]
    async fn the_signed_layout_moves_an_approved_record_but_never_a_refused_one() {
        let fixture = Fixture::new();
        let origin = origin("signed.example");
        let old_key = Records::key(&origin);
        let new_key = Layout::DeveloperId.account(&origin);
        let new_process = || Stores {
            layout: || Ok(Layout::DeveloperId),
            ..fixture.stores(Keychain::Answers)
        };
        let mut credentials = serde_json::Map::new();
        let later = device::now() + 3600;
        for (slot, token) in [
            ("device", "device"),
            ("clerk_api", "api"),
            ("clerk_mcp", "mcp"),
        ] {
            let stored = Stored::from(&credential(token, "reviews:read", later));
            credentials.insert(slot.to_owned(), serde_json::to_value(stored).unwrap());
        }
        credentials.insert("unknown".to_owned(), serde_json::Value::Bool(true));
        let original = serde_json::to_string(&credentials).unwrap();
        fixture
            .keychain
            .build(SERVICE, &old_key, None)
            .unwrap()
            .set_password(&original)
            .unwrap();

        fixture.refuse_legacy.store(true, Ordering::SeqCst);
        let refused = new_process();
        assert!(matches!(
            refused.kept(&origin, Read::Once).await,
            Kept::Failed(KeychainFailure::Refused(_))
        ));
        assert!(matches!(
            refused.kept(&origin, Read::Once).await,
            Kept::Failed(KeychainFailure::Refused(_))
        ));
        assert_eq!(fixture.reads(), 2); // missing destination, then one refusal
        assert!(fixture.entry(&new_key).is_none());
        fixture.refuse_legacy.store(false, Ordering::SeqCst);
        assert_eq!(fixture.entry(&old_key).as_deref(), Some(original.as_str()));

        let approved = new_process();
        assert!(matches!(
            approved.kept(&origin, Read::Once).await,
            Kept::Records(_)
        ));
        assert_eq!(fixture.entry(&new_key).as_deref(), Some(original.as_str()));
        assert!(fixture.entry(&old_key).is_none());

        // The next bridges need neither a legacy read nor a second read.
        fixture.reads();
        let (one, two) = (new_process(), new_process());
        let expected = (Some("api".to_owned()), Some("mcp".to_owned()));
        assert_eq!(
            tokio::join!(every_lookup(&one, &origin), every_lookup(&two, &origin)),
            (expected.clone(), expected)
        );
        assert_eq!(fixture.reads(), 2);
        assert!(remove_in(&one, &origin).await.unwrap().proofline);
        assert!(fixture.entry(&new_key).is_none());
    }

    #[tokio::test]
    async fn a_remembered_clerk_credential_is_read_again_once_it_expires() {
        let fixture = Fixture::new();
        let origin = origin("a.example");
        let slot = Slot::Clerk(Resource::Mcp);
        let bridge = fixture.stores(Keychain::Answers);
        let stale = credential("stale", "", device::now() - 1);
        store_slot(&bridge, &origin, slot, &stale).await.unwrap();
        // Another bridge renewed the record; this one must find that token
        // rather than renew from what it remembers.
        let other = fixture.stores(Keychain::Answers);
        let fresh = credential("fresh", "", device::now() + 3600);
        store_slot(&other, &origin, slot, &fresh).await.unwrap();
        fixture.reads();
        let read = clerk(&bridge, &origin, Resource::Mcp, None).await.unwrap();
        assert_eq!(read.token.expose_secret(), "fresh");
        clerk(&bridge, &origin, Resource::Mcp, None).await.unwrap();
        assert_eq!(fixture.reads(), 1);

        // A process that starts with an expired record has just read it.
        store_slot(&other, &origin, slot, &stale).await.unwrap();
        fixture.reads();
        let started = fixture.stores(Keychain::Answers);
        assert!(matches!(
            clerk(&started, &origin, Resource::Mcp, None).await,
            Err(CredentialError::Expired { .. })
        ));
        assert_eq!(fixture.reads(), 1);
    }

    #[tokio::test]
    async fn a_change_keeps_what_another_process_stored_or_removed_meanwhile() {
        let fixture = Fixture::new();
        let origin = origin("a.example");
        let later = device::now() + 3600;
        let bridge = fixture.stores(Keychain::Answers);
        let api = credential("api", "", later);
        store_slot(&bridge, &origin, Slot::Clerk(Resource::Api), &api)
            .await
            .unwrap();

        // Another process signs in to MCP; this one then replaces its own.
        let other = fixture.stores(Keychain::Answers);
        let mcp = credential("mcp", "", later);
        store_slot(&other, &origin, Slot::Clerk(Resource::Mcp), &mcp)
            .await
            .unwrap();
        let renewed = credential("api-renewed", "", later);
        store_slot(&bridge, &origin, Slot::Clerk(Resource::Api), &renewed)
            .await
            .unwrap();
        let read = fixture.stores(Keychain::Answers);
        let kept = clerk(&read, &origin, Resource::Mcp, None).await.unwrap();
        assert_eq!(kept.token.expose_secret(), "mcp");

        // Another process signs out; a later write restores only its own.
        remove_in(&other, &origin).await.unwrap();
        store_slot(&bridge, &origin, Slot::Clerk(Resource::Api), &renewed)
            .await
            .unwrap();
        let read = fixture.stores(Keychain::Answers);
        assert!(matches!(
            clerk(&read, &origin, Resource::Mcp, None).await,
            Err(CredentialError::Missing(_))
        ));
    }

    #[tokio::test]
    async fn a_legacy_credential_file_still_reads_and_clears() {
        let fixture = Fixture::new();
        let stores = fixture.stores(Keychain::Unreachable);
        let origin = origin("a.example");
        let file = fixture.file();
        file.prepare().unwrap();
        let raw = format!(r#"{{"https://a.example":{LEGACY}}}"#);
        std::fs::write(file.path(), raw).unwrap();
        std::fs::set_permissions(file.path(), std::fs::Permissions::from_mode(0o600)).unwrap();

        let read = device(&stores, &origin).await.unwrap();
        assert_eq!(read.token.expose_secret(), "legacy-token");
        assert_eq!(read.source, Source::File);

        assert_eq!(remove_in(&stores, &origin).await.unwrap(), PROOFLINE);
        assert!(!file.path().exists());
    }

    #[tokio::test]
    async fn logout_clears_every_credential_of_one_origin_only() {
        for keychain in [Keychain::Answers, Keychain::Unreachable] {
            let fixture = Fixture::new();
            let stores = fixture.stores(keychain);
            let (signed_out, kept) = (origin("a.example"), origin("b.example"));
            let credential = credential("token", "reviews:read", device::now() + 3600);
            let slots = [
                Slot::Device,
                Slot::Clerk(Resource::Api),
                Slot::Clerk(Resource::Mcp),
            ];
            for origin in [&signed_out, &kept] {
                for slot in slots {
                    store_slot(&stores, origin, slot, &credential)
                        .await
                        .unwrap();
                }
            }

            let both = Removed {
                proofline: true,
                clerk: true,
            };
            assert_eq!(remove_in(&stores, &signed_out).await.unwrap(), both);
            for slot in slots {
                assert!(matches!(
                    load_slot(&stores, &signed_out, slot, None, None).await,
                    Err(CredentialError::Missing(_))
                ));
                assert!(load_slot(&stores, &kept, slot, None, None).await.is_ok());
            }
            let none = Removed::default();
            assert_eq!(remove_in(&stores, &signed_out).await.unwrap(), none);
        }
    }

    #[tokio::test]
    async fn logout_clears_a_single_clerk_credential() {
        let fixture = Fixture::new();
        let stores = fixture.stores(Keychain::Answers);
        let origin = origin("a.example");
        let credential = credential("mcp-token", "findings:read", device::now() + 3600);
        store_slot(&stores, &origin, Slot::Clerk(Resource::Mcp), &credential)
            .await
            .unwrap();

        let clerk_only = Removed {
            proofline: false,
            clerk: true,
        };
        assert_eq!(remove_in(&stores, &origin).await.unwrap(), clerk_only);
        assert!(matches!(
            clerk(&stores, &origin, Resource::Mcp, None).await,
            Err(CredentialError::Missing(_))
        ));
    }

    #[tokio::test]
    async fn the_keychain_comes_first_and_a_locked_one_is_refused() {
        let fixture = Fixture::new();
        let origin = origin("a.example");
        let later = device::now() + 3600;
        let slot = Slot::Clerk(Resource::Mcp);
        let in_file = credential("file-token", "findings:read", later);
        let unreachable = fixture.stores(Keychain::Unreachable);
        let kept = store_slot(&unreachable, &origin, slot, &in_file).await;
        assert_eq!(kept.unwrap(), Source::File);

        // The keychain came back with no entry: the file still serves.
        let answers = fixture.stores(Keychain::Answers);
        let read = clerk(&answers, &origin, Resource::Mcp, None).await.unwrap();
        assert_eq!(read.source, Source::File);

        let in_keychain = credential("keychain-token", "findings:read", later);
        store_slot(&answers, &origin, slot, &in_keychain)
            .await
            .unwrap();
        let read = clerk(&answers, &origin, Resource::Mcp, None).await.unwrap();
        assert_eq!(read.token.expose_secret(), "keychain-token");
        assert_eq!(read.source, Source::Keychain);

        // A locked keychain is reported, and the file is neither read nor written.
        let locked = fixture.stores(Keychain::Locked);
        assert!(matches!(
            clerk(&locked, &origin, Resource::Mcp, None).await,
            Err(CredentialError::Keychain(_))
        ));
        let api = Slot::Clerk(Resource::Api);
        assert!(matches!(
            store_slot(&locked, &origin, api, &in_keychain).await,
            Err(CredentialError::Keychain(_))
        ));
        assert!(matches!(
            remove_in(&locked, &origin).await,
            Err(CredentialError::Keychain(_))
        ));
        assert!(matches!(
            clerk(&unreachable, &origin, Resource::Api, None).await,
            Err(CredentialError::Missing(_))
        ));
    }

    #[tokio::test]
    async fn the_environment_token_wins_over_a_stored_clerk_credential() {
        let fixture = Fixture::new();
        let stores = fixture.stores(Keychain::Answers);
        let origin = origin("a.example");
        let slot = Slot::Clerk(Resource::Api);
        let stored = credential("api-token", "reviews:read", device::now() + 3600);
        store_slot(&stores, &origin, slot, &stored).await.unwrap();

        let environment = || Some(SecretString::from("environment-token".to_owned()));
        let other = Uuid::from_u128(2);
        let read = load_slot(&stores, &origin, slot, environment(), Some(other))
            .await
            .unwrap();
        assert_eq!(read.token.expose_secret(), "environment-token");
        assert_eq!(read.organization_id, other);
        assert_eq!(read.source, Source::Environment);
        let token = load_slot_token(&stores, &origin, slot, environment(), None)
            .await
            .unwrap();
        assert_eq!(token.expose_secret(), "environment-token");
    }

    fn renewable_stored(
        token: &str,
        organization_id: Uuid,
        expires_at: u64,
        refresh_token: &str,
    ) -> Stored {
        Stored {
            token: token.to_owned(),
            organization_id,
            scope: None,
            expires_at: Some(expires_at),
            organization_name: Some("Acme".to_owned()),
            renewal: Some(StoredRenewal {
                refresh_token: refresh_token.to_owned(),
                issuer: "https://clerk.invalid".to_owned(),
                client_id: "cli".to_owned(),
            }),
        }
    }

    #[tokio::test]
    async fn a_renewal_saves_only_when_the_slot_still_holds_what_it_renewed() {
        let origin = origin("a.example");
        let slot = Slot::Clerk(Resource::Api);
        let other_org = Uuid::from_u128(2);
        let later = device::now() + 3600;
        let before = renewable_stored("old", ORGANIZATION, 1, "old-refresh");
        let next = renewable_stored("renewed", ORGANIZATION, later, "renewed-refresh");

        for (keychain, source) in [
            (Keychain::Answers, Source::Keychain),
            (Keychain::Unreachable, Source::File),
        ] {
            // Unchanged slot updates the renewed record and keeps sibling slots.
            let fixture = Fixture::new();
            let stores = fixture.stores(keychain);
            let mcp = credential("mcp-token", "findings:read", later);
            store_stored(&stores, &origin, slot, &before).await.unwrap();
            store_slot(&stores, &origin, Slot::Clerk(Resource::Mcp), &mcp)
                .await
                .unwrap();

            let outcome = store_renewed(&stores, &origin, slot, &before, &next, source)
                .await
                .unwrap();
            assert!(
                matches!(outcome, RenewedWrite::Written(written) if written == source),
                "{keychain:?}"
            );
            let saved = read(&stores, &origin, slot, Read::Again)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(saved.0.token, "renewed");
            assert_eq!(saved.1, source);
            let sibling = clerk(&stores, &origin, Resource::Mcp, None).await.unwrap();
            assert_eq!(sibling.token.expose_secret(), "mcp-token");

            // Concurrent logout keeps the slot removed.
            let fixture = Fixture::new();
            let stores = fixture.stores(keychain);
            store_stored(&stores, &origin, slot, &before).await.unwrap();
            let other = fixture.stores(keychain);
            remove_in(&other, &origin).await.unwrap();

            let outcome = store_renewed(&stores, &origin, slot, &before, &next, source)
                .await
                .unwrap();
            assert!(matches!(outcome, RenewedWrite::Superseded(None)));
            assert!(matches!(
                adopt_current(&before, None),
                Err(Unrenewed::Refused)
            ));
            if source == Source::File {
                assert!(!fixture.file().path().exists());
            } else {
                assert!(fixture.entry(&Records::key(&origin)).is_none());
            }

            // Concurrent newer sign-in for the same organization stays and is adopted.
            let fixture = Fixture::new();
            let stores = fixture.stores(keychain);
            store_stored(&stores, &origin, slot, &before).await.unwrap();
            let newer = renewable_stored("newer", ORGANIZATION, later, "newer-refresh");
            let other = fixture.stores(keychain);
            store_stored(&other, &origin, slot, &newer).await.unwrap();

            let outcome = store_renewed(&stores, &origin, slot, &before, &next, source)
                .await
                .unwrap();
            let RenewedWrite::Superseded(current) = outcome else {
                panic!("expected Superseded for {keychain:?}");
            };
            let Ok((adopted, adopted_source)) = adopt_current(&before, current) else {
                panic!("expected newer same-org sign-in to be adopted");
            };
            assert_eq!(adopted.token, "newer");
            assert_eq!(adopted_source, source);
            let saved = read(&other, &origin, slot, Read::Again)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(saved.0.token, "newer");

            // Concurrent newer sign-in for another organization stays and is refused.
            let fixture = Fixture::new();
            let stores = fixture.stores(keychain);
            store_stored(&stores, &origin, slot, &before).await.unwrap();
            let elsewhere = renewable_stored("other", other_org, later, "other-refresh");
            let other = fixture.stores(keychain);
            store_stored(&other, &origin, slot, &elsewhere)
                .await
                .unwrap();

            let outcome = store_renewed(&stores, &origin, slot, &before, &next, source)
                .await
                .unwrap();
            let RenewedWrite::Superseded(current) = outcome else {
                panic!("expected Superseded for {keychain:?}");
            };
            assert!(matches!(
                adopt_current(&before, current),
                Err(Unrenewed::Store(CredentialError::OtherOrganization(id))) if id == other_org
            ));
            let saved = read(&other, &origin, slot, Read::Again)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(saved.0.token, "other");
            assert_eq!(saved.0.organization_id, other_org);

            // Concurrent scoped sign-in keeps the Clerk slot removed and device token intact.
            let fixture = Fixture::new();
            let stores = fixture.stores(keychain);
            store_stored(&stores, &origin, slot, &before).await.unwrap();
            let scoped = credential("scoped", "reviews:read", later);
            let other = fixture.stores(keychain);
            replace_with_scoped(&other, &origin, &scoped).await.unwrap();

            let outcome = store_renewed(&stores, &origin, slot, &before, &next, source)
                .await
                .unwrap();
            assert!(matches!(outcome, RenewedWrite::Superseded(None)));
            assert!(
                read(&other, &origin, slot, Read::Again)
                    .await
                    .unwrap()
                    .is_none()
            );
            assert_eq!(
                device(&other, &origin).await.unwrap().token.expose_secret(),
                "scoped"
            );
        }
    }

    #[tokio::test]
    async fn a_renewal_respects_store_transitions_and_leaves_corrupt_or_locked_stores_untouched() {
        let origin = origin("a.example");
        let slot = Slot::Clerk(Resource::Api);
        let later = device::now() + 3600;
        let before = renewable_stored("old", ORGANIZATION, 1, "old-refresh");
        let next = renewable_stored("renewed", ORGANIZATION, later, "renewed-refresh");

        // File renewal when keychain recovers empty still updates the file, and leaves it empty after logout.
        let fixture = Fixture::new();
        let offline = fixture.stores(Keychain::Unreachable);
        store_stored(&offline, &origin, slot, &before)
            .await
            .unwrap();
        let recovered = fixture.stores(Keychain::Answers);
        let outcome = store_renewed(&recovered, &origin, slot, &before, &next, Source::File)
            .await
            .unwrap();
        assert!(matches!(outcome, RenewedWrite::Written(Source::File)));
        assert!(fixture.file().read(&slot.key(&origin)).unwrap().as_ref() == Some(&next));

        let fixture = Fixture::new();
        let offline = fixture.stores(Keychain::Unreachable);
        store_stored(&offline, &origin, slot, &before)
            .await
            .unwrap();
        let recovered = fixture.stores(Keychain::Answers);
        remove_in(&recovered, &origin).await.unwrap();
        let outcome = store_renewed(&recovered, &origin, slot, &before, &next, Source::File)
            .await
            .unwrap();
        assert!(matches!(outcome, RenewedWrite::Superseded(None)));
        assert!(!fixture.file().path().exists());

        // File renewal when keychain recovers with a newer sign-in leaves both stores untouched.
        let fixture = Fixture::new();
        let offline = fixture.stores(Keychain::Unreachable);
        store_stored(&offline, &origin, slot, &before)
            .await
            .unwrap();
        let recovered = fixture.stores(Keychain::Answers);
        let kc_newer = renewable_stored("kc-newer", ORGANIZATION, later, "kc-refresh");
        store_stored(&recovered, &origin, slot, &kc_newer)
            .await
            .unwrap();
        let outcome = store_renewed(&recovered, &origin, slot, &before, &next, Source::File)
            .await
            .unwrap();
        let RenewedWrite::Superseded(current) = outcome else {
            panic!("expected Superseded");
        };
        let Ok((adopted, source)) = adopt_current(&before, current) else {
            panic!("expected newer keychain sign-in to be adopted");
        };
        assert_eq!(adopted.token, "kc-newer");
        assert_eq!(source, Source::Keychain);
        assert!(fixture.file().read(&slot.key(&origin)).unwrap().as_ref() == Some(&before));
        assert!(
            read(&recovered, &origin, slot, Read::Again)
                .await
                .unwrap()
                .map(|(stored, _)| stored)
                .as_ref()
                == Some(&kc_newer)
        );

        // Keychain renewal when keychain becomes locked or unreachable touches neither store.
        for keychain in [Keychain::Locked, Keychain::Unreachable] {
            let fixture = Fixture::new();
            let answers = fixture.stores(Keychain::Answers);
            store_stored(&answers, &origin, slot, &before)
                .await
                .unwrap();
            let degraded = fixture.stores(keychain);
            assert!(matches!(
                store_renewed(&degraded, &origin, slot, &before, &next, Source::Keychain).await,
                Err(CredentialError::Keychain(_))
            ));
            assert!(!fixture.file().path().exists());
            assert!(
                read(&answers, &origin, slot, Read::Again)
                    .await
                    .unwrap()
                    .map(|(stored, _)| stored)
                    .as_ref()
                    == Some(&before)
            );
        }

        // File renewal when keychain becomes locked leaves the file untouched.
        let fixture = Fixture::new();
        let offline = fixture.stores(Keychain::Unreachable);
        store_stored(&offline, &origin, slot, &before)
            .await
            .unwrap();
        let locked = fixture.stores(Keychain::Locked);
        assert!(matches!(
            store_renewed(&locked, &origin, slot, &before, &next, Source::File).await,
            Err(CredentialError::Keychain(_))
        ));
        assert!(fixture.file().read(&slot.key(&origin)).unwrap().as_ref() == Some(&before));

        // Keychain renewal when the keychain record becomes corrupt leaves it untouched.
        let fixture = Fixture::new();
        let answers = fixture.stores(Keychain::Answers);
        let key = Records::key(&origin);
        fixture
            .keychain
            .build(SERVICE, &key, None)
            .unwrap()
            .set_password("{")
            .unwrap();
        assert!(matches!(
            store_renewed(&answers, &origin, slot, &before, &next, Source::Keychain).await,
            Err(CredentialError::Corrupt)
        ));
        assert_eq!(fixture.entry(&key).as_deref(), Some("{"));
    }
}
