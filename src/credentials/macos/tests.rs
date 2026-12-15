//! Native ACL fixture. The script runs separately signed copies of this test
//! against an explicit disposable keychain. No test changes the default.

use std::any::Any;
use std::collections::HashMap;
use std::sync::Arc;

use apple_native_keyring_store::keychain::decode_error;
use keyring_core::api::{Credential, CredentialApi, CredentialStoreApi};
use keyring_core::{Entry, Error};
use security_framework::item::{ItemClass, ItemSearchOptions};
use security_framework::os::macos::keychain::SecKeychain;

use super::super::{KeychainFailure, Layout, Origin, Records, SERVICE};
use super::{keychain_unreachable, satisfies};

struct FixtureStore(SecKeychain);

#[test]
fn macos_denials_do_not_allow_file_fallback() {
    let classify = |code| {
        keychain_unreachable(&decode_error(security_framework::base::Error::from_code(
            code,
        )))
    };
    assert_eq!(classify(-128), Some(false)); // user canceled
    assert_eq!(classify(-25_293), Some(false)); // authorization failed
    assert_eq!(classify(-25_308), Some(false)); // interaction not allowed
    assert_eq!(classify(-25_307), Some(true)); // no default keychain
}

impl CredentialStoreApi for FixtureStore {
    fn vendor(&self) -> String {
        "disposable macOS keychain".to_owned()
    }

    fn id(&self) -> String {
        self.vendor()
    }

    fn build(
        &self,
        service: &str,
        user: &str,
        _: Option<&HashMap<&str, &str>>,
    ) -> keyring_core::Result<Entry> {
        Ok(Entry::new_with_credential(Arc::new(FixtureEntry {
            keychain: self.0.clone(),
            service: service.to_owned(),
            account: user.to_owned(),
        })))
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct FixtureEntry {
    keychain: SecKeychain,
    service: String,
    account: String,
}

impl CredentialApi for FixtureEntry {
    fn set_secret(&self, secret: &[u8]) -> keyring_core::Result<()> {
        self.keychain
            .set_generic_password(&self.service, &self.account, secret)
            .map_err(decode_error)
    }

    fn get_secret(&self) -> keyring_core::Result<Vec<u8>> {
        self.keychain
            .find_generic_password(&self.service, &self.account)
            .map(|(data, _)| data.to_owned())
            .map_err(decode_error)
    }

    fn delete_credential(&self) -> keyring_core::Result<()> {
        ItemSearchOptions::new()
            .keychains(std::slice::from_ref(&self.keychain))
            .class(ItemClass::generic_password())
            .service(&self.service)
            .account(&self.account)
            .delete()
            .map_err(decode_error)
    }

    fn get_credential(&self) -> keyring_core::Result<Option<Arc<Credential>>> {
        self.get_secret().map(|_| None)
    }

    fn get_specifiers(&self) -> Option<(String, String)> {
        Some((self.service.clone(), self.account.clone()))
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

#[test]
fn disposable_keychain_acl() {
    let Some(path) = std::env::var_os("PROOFLINE_FIXTURE_KEYCHAIN") else {
        return; // Invoked with a signed test executable by the fixture script.
    };
    let _no_ui = SecKeychain::disable_user_interaction().unwrap();
    let store = FixtureStore(SecKeychain::open(path).unwrap());
    let origin = Origin::parse("https://keychain-fixture.invalid").unwrap();
    let read = || Records::fetch(&store, &origin, Layout::DeveloperId);
    let signed = || {
        store
            .build(SERVICE, &Layout::DeveloperId.account(&origin), None)
            .unwrap()
    };
    let legacy = || store.build(SERVICE, &Records::key(&origin), None).unwrap();
    let refuses = |error| matches!(KeychainFailure::from(error), KeychainFailure::Refused(_));
    assert!(!satisfies(
        &include_str!("../../../scripts/developer-id.requirement")
            .trim()
            .replace("@TEAM_ID@", "TESTTEAM01")
    ));
    match std::env::var("PROOFLINE_FIXTURE_CASE").unwrap().as_str() {
        "refuse" => {
            assert!(read().is_err_and(refuses));
            assert!(matches!(signed().get_password(), Err(Error::NoEntry)));
        }
        "migrate" => {
            assert!(
                read().is_ok_and(|record| record.is_some_and(|record| record.device.is_some()))
            );
            assert!(matches!(legacy().get_password(), Err(Error::NoEntry)));
            assert!(signed().get_password().is_ok());
        }
        "unrelated" => assert!(read().is_err_and(refuses)),
        _ => panic!("unknown native keychain fixture case"),
    }
}
