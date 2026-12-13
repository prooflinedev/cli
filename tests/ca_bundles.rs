use std::path::Path;
use std::process::Command;

#[test]
fn configured_ca_bundles_are_checked_alongside_the_explicit_root() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ca-cert.pem");
    let temp = tempfile::tempdir().unwrap();
    let variables = ["SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS"];
    for invalid in variables {
        let missing = temp.path().join(invalid);
        let mut command = Command::new(env!("CARGO_BIN_EXE_proofline"));
        command.env("PROOFLINE_NO_UPDATE_CHECK", "1");
        for name in variables {
            command.env(name, &fixture);
        }
        let result = command
            .env(invalid, &missing)
            .arg("--ca-cert")
            .arg(&fixture)
            .args(["completions", "bash"])
            .output()
            .unwrap();
        assert!(!result.status.success(), "ignored {invalid}");
        assert!(
            String::from_utf8_lossy(&result.stderr).contains(invalid),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
}
