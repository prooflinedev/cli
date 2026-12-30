//! The credential file for hosts whose keychain cannot be reached, such as a
//! container or CI runner without a Secret Service bus. It is
//! `$XDG_CONFIG_HOME/proofline/credentials.json`, or
//! `~/.config/proofline/credentials.json`, and maps each console origin to its
//! sign-in, and each of the origin's Clerk credentials to its own key. The directory is kept at mode `0700` and the file is written at
//! `0600`. A file that another user owns, or that group or others can reach, is
//! refused unread, so a token planted or exposed by someone else is never used.

use std::collections::BTreeMap;
use std::fs::{DirBuilder, File, Metadata, Permissions};
use std::io::{ErrorKind, Read as _, Write as _};
use std::os::unix::fs::{
    DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
};
use std::path::{Path, PathBuf};

use keyring_core::{CredentialStore, Error};
use sha2::{Digest as _, Sha256};

use super::{CredentialError, Layout, Origin, Resource, Slot, Stored, delete_keys};

const NAME: &str = "credentials.json";
/// A sign-in is a few hundred bytes; this bounds a file that is not ours.
const LIMIT: u64 = 1 << 20;

type Entries = BTreeMap<String, Stored>;

pub(super) enum FileSwap {
    Written,
    Changed(Option<Stored>),
}

#[derive(Debug)]
pub(super) struct CredentialFile {
    directory: PathBuf,
}

impl CredentialFile {
    /// The file under the user's configuration directory.
    pub(super) fn for_user() -> Result<Self, CredentialError> {
        let root = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|root| root.is_absolute())
            .or_else(|| {
                std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .filter(|home| home.is_absolute())
                    .map(|home| home.join(".config"))
            })
            .ok_or_else(|| {
                CredentialError::File(
                    "no configuration directory: set HOME or XDG_CONFIG_HOME".to_owned(),
                )
            })?;
        Ok(Self::in_directory(root.join("proofline")))
    }

    pub(super) const fn in_directory(directory: PathBuf) -> Self {
        Self { directory }
    }

    pub(super) fn path(&self) -> PathBuf {
        self.directory.join(NAME)
    }

    pub(super) fn read(&self, key: &str) -> Result<Option<Stored>, CredentialError> {
        Ok(self.entries()?.and_then(|mut entries| entries.remove(key)))
    }

    /// Creates the directory and checks any existing file, so `login` can stop
    /// before a person approves a token this file could not keep.
    pub(super) fn prepare(&self) -> Result<(), CredentialError> {
        self.private_directory()?;
        self.entries().map(drop)
    }

    pub(super) fn write(&self, key: &str, stored: Stored) -> Result<(), CredentialError> {
        self.private_directory()?;
        let _lock = self.lock_directory()?;
        let mut entries = self.for_write()?;
        entries.insert(key.to_owned(), stored);
        self.replace(&entries)
    }

    /// Replaces `key` with `next` only when the credential file still holds
    /// `before`, checked under the directory lock. Missing directories, missing
    /// files, and changed entries are left untouched.
    pub(super) fn write_if_unchanged(
        &self,
        key: &str,
        before: &Stored,
        next: Stored,
    ) -> Result<FileSwap, CredentialError> {
        let directory = match File::open(&self.directory) {
            Ok(directory) => directory,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                return Ok(FileSwap::Changed(None));
            }
            Err(error) => return Err(self.io_error(&error)),
        };
        let metadata = directory
            .metadata()
            .map_err(|error| self.io_error(&error))?;
        self.check_directory_owner(&metadata)?;
        directory.lock().map_err(|error| self.io_error(&error))?;
        let Some(mut entries) = self.entries()? else {
            return Ok(FileSwap::Changed(None));
        };
        if entries.get(key) != Some(before) {
            return Ok(FileSwap::Changed(entries.remove(key)));
        }
        if directory
            .metadata()
            .map_err(|error| self.io_error(&error))?
            .mode()
            & 0o077
            != 0
        {
            directory
                .set_permissions(Permissions::from_mode(0o700))
                .map_err(|error| self.io_error(&error))?;
        }
        entries.insert(key.to_owned(), next);
        self.replace(&entries)?;
        Ok(FileSwap::Written)
    }

    /// Keep a receipt separate from the token so a missing or damaged token
    /// file cannot make a recovered keychain authoritative again.
    pub(super) fn write_scoped(
        &self,
        origin: &Origin,
        stored: Stored,
    ) -> Result<(), CredentialError> {
        self.private_directory()?;
        let _lock = self.lock_directory()?;
        let mut entries = self.for_write()?;
        for resource in [Resource::Api, Resource::Mcp] {
            entries.remove(&Slot::Clerk(resource).key(origin));
        }
        entries.insert(Slot::Device.key(origin), stored);
        File::options()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(self.pending_cleanup(origin))
            .map_err(|error| self.io_error(&error))?;
        self.replace(&entries)
    }

    fn pending_cleanup(&self, origin: &Origin) -> PathBuf {
        let hash = hex::encode(Sha256::digest(origin.as_key().as_bytes()));
        self.directory.join(format!("pending-keychain-{hash}"))
    }

    fn lock_directory(&self) -> Result<File, CredentialError> {
        let directory = File::open(&self.directory).map_err(|error| self.io_error(&error))?;
        directory.lock().map_err(|error| self.io_error(&error))?;
        Ok(directory)
    }

    /// Two commands can see the same receipt. Recheck under the directory
    /// lock so the second cannot delete a fresh login after the first recovered.
    pub(super) fn with_keychain<T>(
        &self,
        origin: &Origin,
        store: &CredentialStore,
        layout: Layout,
        call: impl FnOnce(&CredentialStore, Layout) -> keyring_core::Result<T>,
    ) -> keyring_core::Result<T> {
        let marker = self.pending_cleanup(origin);
        let refused = |error| Error::NoStorageAccess(Box::new(error));
        if layout == Layout::DeveloperId {
            // Serialize migration with signed readers, writes and logout across
            // processes. A second bridge must see the new item before it tries
            // the old one.
            self.private_directory()
                .map_err(|error| Error::NoStorageAccess(Box::new(error)))?;
        } else if !marker.try_exists().map_err(refused)? {
            return call(store, layout);
        }
        let directory = self
            .lock_directory()
            .map_err(|error| Error::NoStorageAccess(Box::new(error)))?;
        let metadata = directory.metadata().map_err(refused)?;
        owner_only(&self.directory, &metadata)
            .map_err(|error| Error::NoStorageAccess(Box::new(error)))?;
        if marker.try_exists().map_err(refused)? {
            // A source build must not consume the receipt and leave behind
            // the signed item that the offline sign-in superseded.
            #[cfg(target_os = "macos")]
            let cleanup = Layout::DeveloperId;
            #[cfg(not(target_os = "macos"))]
            let cleanup = layout;
            delete_keys(store, &cleanup.accounts(origin))?;
            std::fs::remove_file(marker).map_err(refused)?;
        }
        call(store, layout)
    }

    fn for_write(&self) -> Result<Entries, CredentialError> {
        // An unparsable file holds no usable sign-in, so a new one replaces it.
        match self.entries() {
            Ok(entries) => Ok(entries.unwrap_or_default()),
            Err(CredentialError::Corrupt) => Ok(Entries::new()),
            Err(error) => Err(error),
        }
    }

    /// Removes the entries for `keys`, and the file once it holds no entry.
    /// Returns whether any of them existed.
    pub(super) fn remove(&self, keys: &[String]) -> Result<bool, CredentialError> {
        if !self
            .directory
            .try_exists()
            .map_err(|error| self.io_error(&error))?
        {
            return Ok(false);
        }
        let _lock = self.lock_directory()?;
        let Some(mut entries) = self.entries()? else {
            return Ok(false);
        };
        let before = entries.len();
        entries.retain(|key, _| !keys.contains(key));
        if entries.len() == before {
            return Ok(false);
        }
        if entries.is_empty() {
            match std::fs::remove_file(self.path()) {
                Ok(()) => {}
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => return Err(self.io_error(&error)),
            }
        } else {
            self.replace(&entries)?;
        }
        Ok(true)
    }

    /// The parsed file, or `None` when there is none. Ownership and mode are
    /// read from the open handle, so the checked file is the one read.
    fn entries(&self) -> Result<Option<Entries>, CredentialError> {
        let path = self.path();
        let file = match File::open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            // Another user's `0600` file cannot be opened; name its owner.
            Err(error) => {
                if let Ok(metadata) = std::fs::metadata(&path) {
                    owner_only(&path, &metadata)?;
                }
                return Err(self.io_error(&error));
            }
        };
        let metadata = file.metadata().map_err(|error| self.io_error(&error))?;
        owner_only(&path, &metadata)?;
        let mut bytes = Vec::new();
        file.take(LIMIT + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| self.io_error(&error))?;
        if bytes.len() as u64 > LIMIT {
            return Err(CredentialError::Corrupt);
        }
        // A parse error can quote the file's text, so it is never shown.
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|_| CredentialError::Corrupt)
    }

    fn check_directory_owner(&self, metadata: &Metadata) -> Result<(), CredentialError> {
        if metadata.uid() != rustix::process::geteuid().as_raw() {
            return Err(CredentialError::FileUnsafe(format!(
                "{} belongs to another user; set XDG_CONFIG_HOME to a directory of your own",
                self.directory.display()
            )));
        }
        Ok(())
    }

    /// Creates the directory at `0700`, or narrows ours to it.
    fn private_directory(&self) -> Result<(), CredentialError> {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.directory)
            .map_err(|error| self.io_error(&error))?;
        let metadata = std::fs::metadata(&self.directory).map_err(|error| self.io_error(&error))?;
        self.check_directory_owner(&metadata)?;
        if metadata.mode() & 0o077 != 0 {
            std::fs::set_permissions(&self.directory, Permissions::from_mode(0o700))
                .map_err(|error| self.io_error(&error))?;
        }
        Ok(())
    }

    /// Writes a new `0600` file beside the old one and renames it over it, so a
    /// reader sees either the old entries or the new ones.
    fn replace(&self, entries: &Entries) -> Result<(), CredentialError> {
        let raw = serde_json::to_vec(entries).map_err(|_| CredentialError::Corrupt)?;
        let mut file = tempfile::Builder::new()
            .prefix(".credentials")
            .permissions(Permissions::from_mode(0o600))
            .tempfile_in(&self.directory)
            .map_err(|error| self.io_error(&error))?;
        file.write_all(&raw)
            .and_then(|()| file.as_file().sync_all())
            .map_err(|error| self.io_error(&error))?;
        file.persist(self.path())
            .map_err(|error| self.io_error(&error.error))?;
        Ok(())
    }

    fn io_error(&self, error: &std::io::Error) -> CredentialError {
        CredentialError::File(format!("{}: {error}", self.directory.display()))
    }
}

/// Refuses a file another user owns or that group or others can reach.
fn owner_only(path: &Path, metadata: &Metadata) -> Result<(), CredentialError> {
    if metadata.uid() != rustix::process::geteuid().as_raw() {
        return Err(CredentialError::FileUnsafe(format!(
            "{} belongs to another user; remove it and run `proofline login` again",
            path.display()
        )));
    }
    if metadata.mode() & 0o077 != 0 {
        return Err(CredentialError::FileUnsafe(format!(
            "{} can be read by group or others; run `chmod 600 {}`, or remove it and run `proofline login` again",
            path.display(),
            path.display()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().mode() & 0o777
    }

    fn stored(organization: u128) -> Stored {
        Stored {
            token: format!("token-{organization}"),
            organization_id: Uuid::from_u128(organization),
            scope: Some("reviews:read".to_owned()),
            expires_at: Some(1),
            organization_name: None,
            renewal: None,
        }
    }

    fn file() -> (tempfile::TempDir, CredentialFile) {
        let root = tempfile::tempdir().unwrap();
        let file = CredentialFile::in_directory(root.path().join("proofline"));
        (root, file)
    }

    /// A marker left by an earlier release must keep its name.
    #[test]
    fn names_the_pending_cleanup_marker_by_the_sha256_of_the_origin() {
        let (_root, file) = file();
        let origin = Origin::parse("https://a.example").unwrap();
        assert_eq!(
            file.pending_cleanup(&origin),
            file.directory.join(
                "pending-keychain-38612c965a9c4c35d713439919804ad960eb54d0ad41b4362ffd85343d4bbb4f"
            )
        );
    }

    #[test]
    fn writes_an_owner_only_file_in_an_owner_only_directory() {
        let (_root, file) = file();
        file.write("https://a.example", stored(1)).unwrap();

        let directory = std::fs::metadata(&file.directory).unwrap();
        assert_eq!(directory.mode() & 0o777, 0o700);
        let written = std::fs::metadata(file.path()).unwrap();
        assert_eq!(written.mode() & 0o777, 0o600);
        let read = file.read("https://a.example").unwrap().unwrap();
        assert_eq!(read.organization_id, Uuid::from_u128(1));
        assert_eq!(read.token, "token-1");
        assert!(file.read("https://b.example").unwrap().is_none());
    }

    #[test]
    fn narrows_an_existing_directory_to_its_owner() {
        let (_root, file) = file();
        DirBuilder::new()
            .mode(0o755)
            .create(&file.directory)
            .unwrap();
        std::fs::set_permissions(&file.directory, Permissions::from_mode(0o755)).unwrap();

        file.write("https://a.example", stored(1)).unwrap();
        assert_eq!(mode(&file.directory), 0o700);
    }

    #[test]
    fn refuses_a_file_group_or_others_can_read_without_showing_the_token() {
        let (_root, file) = file();
        file.write("https://a.example", stored(1)).unwrap();
        std::fs::set_permissions(file.path(), Permissions::from_mode(0o644)).unwrap();

        let error = file.read("https://a.example").err().unwrap();
        let message = error.to_string();
        assert!(matches!(error, CredentialError::FileUnsafe(_)));
        assert!(message.contains("chmod 600"), "{message}");
        assert!(!message.contains("token-1"), "{message}");
        assert!(matches!(
            file.prepare(),
            Err(CredentialError::FileUnsafe(_))
        ));
        assert!(matches!(
            file.write("https://b.example", stored(2)),
            Err(CredentialError::FileUnsafe(_))
        ));
    }

    /// Only root can give a file away; elsewhere the test has nothing to check.
    #[test]
    fn refuses_a_file_another_user_owns() {
        if rustix::process::geteuid().as_raw() != 0 {
            return;
        }
        let (_root, file) = file();
        file.write("https://a.example", stored(1)).unwrap();
        std::os::unix::fs::chown(file.path(), Some(65_534), None).unwrap();

        let error = file.read("https://a.example").err().unwrap();
        assert!(
            error.to_string().contains("belongs to another user"),
            "{error}"
        );
    }

    #[test]
    fn remove_drops_only_that_origin_and_then_the_file() {
        let (_root, file) = file();
        file.write("https://a.example", stored(1)).unwrap();
        file.write("https://b.example", stored(2)).unwrap();

        let a = ["https://a.example".to_owned()];
        let b = ["https://b.example".to_owned()];
        assert!(file.remove(&a).unwrap());
        assert!(!file.remove(&a).unwrap());
        assert!(file.read("https://a.example").unwrap().is_none());
        assert!(file.read("https://b.example").unwrap().is_some());
        assert_eq!(mode(&file.path()), 0o600);

        assert!(file.remove(&b).unwrap());
        assert!(!file.path().exists());
        assert!(!file.remove(&b).unwrap());
    }

    #[test]
    fn an_unparsable_file_is_corrupt_and_a_new_sign_in_replaces_it() {
        let (_root, file) = file();
        file.prepare().unwrap();
        std::fs::write(file.path(), b"{\"token\": \"secret\"").unwrap();
        std::fs::set_permissions(file.path(), Permissions::from_mode(0o600)).unwrap();

        assert!(matches!(
            file.read("https://a.example"),
            Err(CredentialError::Corrupt)
        ));
        file.write("https://a.example", stored(1)).unwrap();
        assert!(file.read("https://a.example").unwrap().is_some());
    }

    #[test]
    fn write_if_unchanged_skips_missing_directory_and_missing_file() {
        let (_root, file) = file();
        assert!(matches!(
            file.write_if_unchanged("https://a.example", &stored(1), stored(2)),
            Ok(FileSwap::Changed(None))
        ));
        assert!(!file.directory.exists());

        file.prepare().unwrap();
        assert!(matches!(
            file.write_if_unchanged("https://a.example", &stored(1), stored(2)),
            Ok(FileSwap::Changed(None))
        ));
        assert!(!file.path().exists());
    }

    #[test]
    fn write_if_unchanged_replaces_only_matching_entry_and_keeps_others() {
        let (_root, file) = file();
        let before = stored(1);
        let next = stored(2);
        let newer = stored(3);
        let other = stored(4);

        file.write("https://a.example", before.clone()).unwrap();
        file.write("https://b.example", other.clone()).unwrap();

        assert!(matches!(
            file.write_if_unchanged("https://a.example", &before, next.clone()),
            Ok(FileSwap::Written)
        ));
        assert!(file.read("https://a.example").unwrap().as_ref() == Some(&next));
        assert!(file.read("https://b.example").unwrap().as_ref() == Some(&other));
        assert_eq!(mode(&file.directory), 0o700);
        assert_eq!(mode(&file.path()), 0o600);

        file.write("https://a.example", newer.clone()).unwrap();
        assert!(matches!(
            file.write_if_unchanged("https://a.example", &before, next.clone()),
            Ok(FileSwap::Changed(Some(current))) if current == newer
        ));
        assert!(file.read("https://a.example").unwrap().as_ref() == Some(&newer));
        assert!(file.read("https://b.example").unwrap().as_ref() == Some(&other));

        let a = ["https://a.example".to_owned()];
        assert!(file.remove(&a).unwrap());
        assert!(matches!(
            file.write_if_unchanged("https://a.example", &before, next),
            Ok(FileSwap::Changed(None))
        ));
        assert!(file.read("https://a.example").unwrap().is_none());
        assert!(file.read("https://b.example").unwrap().as_ref() == Some(&other));
    }

    #[test]
    fn write_if_unchanged_refuses_corrupt_and_unsafe_files_untouched() {
        let (_root, file) = file();
        file.prepare().unwrap();
        let raw = br#"{"token": "secret""#;
        std::fs::write(file.path(), raw).unwrap();
        std::fs::set_permissions(file.path(), Permissions::from_mode(0o600)).unwrap();

        assert!(matches!(
            file.write_if_unchanged("https://a.example", &stored(1), stored(2)),
            Err(CredentialError::Corrupt)
        ));
        assert_eq!(std::fs::read(file.path()).unwrap(), raw);

        file.write("https://a.example", stored(1)).unwrap();
        std::fs::set_permissions(file.path(), Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            file.write_if_unchanged("https://a.example", &stored(1), stored(2)),
            Err(CredentialError::FileUnsafe(_))
        ));
        assert_eq!(mode(&file.path()), 0o644);
    }

    #[test]
    fn write_if_unchanged_narrows_loose_directory_only_on_write() {
        let (_root, file) = file();
        DirBuilder::new()
            .mode(0o755)
            .create(&file.directory)
            .unwrap();
        std::fs::set_permissions(&file.directory, Permissions::from_mode(0o755)).unwrap();

        assert!(matches!(
            file.write_if_unchanged("https://a.example", &stored(1), stored(2)),
            Ok(FileSwap::Changed(None))
        ));
        assert_eq!(mode(&file.directory), 0o755);

        file.write("https://a.example", stored(1)).unwrap();
        std::fs::set_permissions(&file.directory, Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            file.write_if_unchanged("https://a.example", &stored(1), stored(2)),
            Ok(FileSwap::Written)
        ));
        assert_eq!(mode(&file.directory), 0o700);
    }
}
