use std::io;
use std::sync::LazyLock;

use keyring_core::Error;
use security_framework::os::macos::code_signing::{Flags, SecCode, SecRequirement};

use super::Layout;

/// The protected release build supplies the team. A source build without it
/// keeps the old layout. A release signed by anything else refuses access.
pub(super) fn layout() -> keyring_core::Result<Layout> {
    static VALID: LazyLock<bool> = LazyLock::new(|| {
        let Some(team) = option_env!("PROOFLINE_MACOS_TEAM_ID") else {
            return false;
        };
        team.len() == 10
            && team
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
            && satisfies(
                &include_str!("../../scripts/developer-id.requirement")
                    .trim()
                    .replace("@TEAM_ID@", team),
            )
    });
    if option_env!("PROOFLINE_MACOS_TEAM_ID").is_none() {
        Ok(Layout::Legacy)
    } else if *VALID {
        Ok(Layout::DeveloperId)
    } else {
        Err(Error::NoStorageAccess(Box::new(io::Error::other(
            "this release does not have the Proofline Developer ID signature",
        ))))
    }
}

fn satisfies(requirement: &str) -> bool {
    requirement
        .parse::<SecRequirement>()
        .and_then(|requirement| {
            SecCode::for_self(Flags::NONE)?.check_validity(Flags::NONE, &requirement)
        })
        .is_ok()
}

/// The native adapter classifies several refusal codes as generic platform
/// failures. Only an absent or unavailable keychain permits file fallback.
pub(super) fn keychain_unreachable(error: &Error) -> Option<bool> {
    let (Error::NoStorageAccess(cause) | Error::PlatformFailure(cause)) = error else {
        return None;
    };
    let native = cause.downcast_ref::<security_framework::base::Error>()?;
    // errSecNotAvailable, errSecNoSuchKeychain, errSecNoDefaultKeychain.
    Some(matches!(native.code(), -25_291 | -25_294 | -25_307))
}

#[cfg(test)]
mod tests;
