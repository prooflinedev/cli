//! The retired `proofline mcp` stdio bridge refuses to start and names the
//! hosted MCP endpoint of the selected deployment.

use std::path::Path;
use std::process::{Command, Stdio};

fn retired(args: &[&str]) -> (Option<i32>, String, String) {
    let home = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_proofline"))
        .args(args)
        .env("HOME", home.path())
        .env_remove("PROOFLINE_BASE_URL")
        .env_remove("PROOFLINE_TOKEN")
        .env_remove("PROOFLINE_CA_CERT")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    (
        output.status.code(),
        String::from_utf8(output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

#[test]
fn the_retired_bridge_exits_nonzero_with_the_hosted_endpoint_and_the_install_command() {
    let (code, stdout, stderr) = retired(&["mcp"]);
    assert_ne!(code, Some(0), "{stderr}");
    assert!(code.is_some(), "{stderr}");
    assert!(stdout.is_empty(), "{stdout}");
    assert!(stderr.contains("`proofline mcp` is retired"), "{stderr}");
    assert!(
        stderr.contains("hosted MCP server at https://proofline.sh/mcp"),
        "{stderr}"
    );
    assert!(stderr.contains("agent install CLIENT`"), "{stderr}");
    assert!(!stderr.contains("--base-url"), "{stderr}");
}

#[test]
fn the_retired_bridge_names_a_custom_deployment_and_its_base_url() {
    let (code, _, stderr) = retired(&["--base-url", "https://staging.example:8443", "mcp"]);
    assert_ne!(code, Some(0), "{stderr}");
    assert!(
        stderr.contains("hosted MCP server at https://staging.example:8443/mcp"),
        "{stderr}"
    );
    assert!(
        stderr.contains("--base-url https://staging.example:8443 agent install CLIENT`"),
        "{stderr}"
    );
    assert!(!stderr.contains("proofline.sh"), "{stderr}");
}

#[test]
fn the_retired_bridge_is_absent_from_top_level_help() {
    let output = Command::new(env!("CARGO_BIN_EXE_proofline"))
        .arg("--help")
        .output()
        .unwrap();
    let help = String::from_utf8(output.stdout).unwrap();
    assert!(
        !help
            .lines()
            .any(|line| line.trim_start().starts_with("mcp ")),
        "{help}"
    );
}

#[test]
fn the_claude_code_plugin_connects_to_the_hosted_server_of_the_selected_deployment() {
    // The plugin is a sibling of the CLI in the monorepo, outside the CLI's
    // public export. The export also leaves out the distribution inventory,
    // so its presence marks the checkout where the plugin must exist.
    let clients = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    if !clients.join("distribution/cli.files").is_file() {
        return;
    }
    let manifest: serde_json::Value = serde_json::from_slice(
        &std::fs::read(clients.join("agent-plugins/claude-code/.mcp.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        manifest,
        serde_json::json!({"mcpServers": {"proofline": {
            "type": "http",
            "url": "${PROOFLINE_BASE_URL:-https://proofline.sh}/mcp"
        }}})
    );
}
