//! Extra root certificates the CLI trusts beside its bundled public roots.
//!
//! Corporate roots come from the standard CA bundle environment variables
//! and the optional `--ca-cert` file. The CLI retains the platform and
//! bundled roots and verifies both certificates and hostnames.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use reqwest::{Certificate, ClientBuilder};

pub(crate) const CA_BUNDLE_VARIABLES: [&str; 3] =
    ["SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS"];

static EXTRA_ROOTS: OnceLock<Vec<Certificate>> = OnceLock::new();

#[derive(Debug, thiserror::Error)]
pub enum CaCertError {
    #[error("could not read the CA certificate file {path}: {reason}")]
    Unreadable { path: String, reason: String },
    #[error("the CA certificate file {path} is not PEM: {reason}")]
    Invalid { path: String, reason: String },
    #[error("the CA certificate file {path} contains no PEM certificate")]
    Empty { path: String },
}

/// Reads every certificate in the PEM file at `path`.
pub fn read(path: &Path) -> Result<Vec<Certificate>, CaCertError> {
    let shown = path.display().to_string();
    let pem = std::fs::read(path).map_err(|error| CaCertError::Unreadable {
        path: shown.clone(),
        reason: error.to_string(),
    })?;
    let roots = Certificate::from_pem_bundle(&pem).map_err(|error| CaCertError::Invalid {
        path: shown.clone(),
        reason: error.to_string(),
    })?;
    if roots.is_empty() {
        return Err(CaCertError::Empty { path: shown });
    }
    Ok(roots)
}

/// Loads the configured bundles before creating any HTTP clients. Several
/// tools may point at the same corporate bundle.
pub fn trust(explicit: Option<&Path>) -> Result<(), CaCertError> {
    let standard = CA_BUNDLE_VARIABLES
        .into_iter()
        .filter_map(std::env::var_os)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from);
    let paths: BTreeSet<_> = explicit
        .into_iter()
        .map(Path::to_owned)
        .chain(standard)
        .collect();
    let mut roots = Vec::new();
    for path in paths {
        roots.extend(read(&path)?);
    }
    if !roots.is_empty() {
        let _ = EXTRA_ROOTS.set(roots);
    }
    Ok(())
}

/// Adds the trusted extra roots, if any, to `builder`.
pub fn apply(builder: ClientBuilder) -> ClientBuilder {
    builder.tls_certs_merge(EXTRA_ROOTS.get().into_iter().flatten().cloned())
}

#[cfg(test)]
mod tests {
    use super::{CaCertError, read};

    const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/ca-cert.pem");

    #[test]
    fn reads_a_pem_root() {
        assert_eq!(read(FIXTURE.as_ref()).unwrap().len(), 1);
    }

    #[test]
    fn a_built_client_accepts_the_root() {
        let builder = crate::api::client_builder().tls_certs_merge(read(FIXTURE.as_ref()).unwrap());
        assert!(builder.build().is_ok());
    }

    #[test]
    fn refuses_a_missing_file() {
        let directory = tempfile::tempdir().unwrap();
        let error = read(&directory.path().join("absent.pem")).unwrap_err();
        assert!(matches!(error, CaCertError::Unreadable { .. }), "{error}");
        assert!(error.to_string().contains("absent.pem"), "{error}");
    }

    #[test]
    fn refuses_a_file_without_certificates() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("empty.pem");
        std::fs::write(&path, "not a certificate\n").unwrap();
        let error = read(&path).unwrap_err();
        assert!(matches!(error, CaCertError::Empty { .. }), "{error}");
    }
}
