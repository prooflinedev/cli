use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs;

use tempfile::TempDir;

use super::{Status, inspect, target_with};
use crate::agent::Client;
use crate::agent::config::inspect_registration;

#[test]
fn json_registration_valid_and_missing_shapes() {
    let clients = [
        Client::ClaudeCode,
        Client::Cursor,
        Client::Gemini,
        Client::Kiro,
    ];
    for client in clients {
        // Valid registrations
        let valid_cases = [
            br#"{"mcpServers":{"proofline":{"command":"proofline","args":["mcp"]}}}"#.as_slice(),
            br#"{"mcpServers":{"proofline":{"command":"/usr/local/bin/custom-launcher"}}}"#.as_slice(),
            br#"{"mcpServers":{"proofline":{"command":"proofline","args":[],"env":{"KEY":"VAL"}}}}"#.as_slice(),
        ];
        for case in valid_cases {
            assert_eq!(
                inspect_registration(client, case),
                Status::Valid,
                "expected valid for {case:?}"
            );
        }

        // Missing registrations
        let missing_cases = [
            b"{}".as_slice(),
            br#"{"other":123}"#.as_slice(),
            br#"{"mcpServers":{}}"#.as_slice(),
            br#"{"mcpServers":{"other":{"command":"other"}}}"#.as_slice(),
        ];
        for case in missing_cases {
            assert!(
                matches!(inspect_registration(client, case), Status::Missing(_)),
                "expected missing for {case:?}"
            );
        }
    }
}

#[test]
fn json_registration_malformed_shapes() {
    let client = Client::ClaudeCode;

    // Syntax errors
    assert!(matches!(
        inspect_registration(client, b"not json"),
        Status::Invalid(_)
    ));
    assert!(matches!(
        inspect_registration(client, br#"{"mcpServers":"#),
        Status::Invalid(_)
    ));
    assert!(matches!(
        inspect_registration(client, b"\xff\xfe"),
        Status::Invalid(_)
    ));

    // Wrong top-level shape
    assert!(matches!(
        inspect_registration(client, b"[]"),
        Status::Invalid(_)
    ));
    assert!(matches!(
        inspect_registration(client, b"42"),
        Status::Invalid(_)
    ));
    assert!(matches!(
        inspect_registration(client, b"\"string\""),
        Status::Invalid(_)
    ));
    assert!(matches!(
        inspect_registration(client, b"null"),
        Status::Invalid(_)
    ));

    // Wrong mcpServers shape
    assert!(matches!(
        inspect_registration(client, br#"{"mcpServers":null}"#),
        Status::Invalid(_)
    ));
    assert!(matches!(
        inspect_registration(client, br#"{"mcpServers":[]}"#),
        Status::Invalid(_)
    ));
    assert!(matches!(
        inspect_registration(client, br#"{"mcpServers":42}"#),
        Status::Invalid(_)
    ));

    // Wrong proofline entry shape
    assert!(matches!(
        inspect_registration(client, br#"{"mcpServers":{"proofline":null}}"#),
        Status::Invalid(_)
    ));
    assert!(matches!(
        inspect_registration(client, br#"{"mcpServers":{"proofline":42}}"#),
        Status::Invalid(_)
    ));
    assert!(matches!(
        inspect_registration(client, br#"{"mcpServers":{"proofline":[]}}"#),
        Status::Invalid(_)
    ));

    // Missing / invalid command
    assert!(matches!(
        inspect_registration(client, br#"{"mcpServers":{"proofline":{}}}"#),
        Status::Invalid(_)
    ));
    assert!(matches!(
        inspect_registration(client, br#"{"mcpServers":{"proofline":{"command":""}}}"#),
        Status::Invalid(_)
    ));
    assert!(matches!(
        inspect_registration(client, br#"{"mcpServers":{"proofline":{"command":"   "}}}"#),
        Status::Invalid(_)
    ));
    assert!(matches!(
        inspect_registration(client, br#"{"mcpServers":{"proofline":{"command":123}}}"#),
        Status::Invalid(_)
    ));
    assert_eq!(
        inspect_registration(
            client,
            br#"{"mcpServers":{"proofline":{"command":"proof\u0000line"}}}"#
        ),
        Status::Invalid("command field contains an invalid NUL character.")
    );

    // Duplicate keys in JSON
    assert!(matches!(
        inspect_registration(
            client,
            br#"{"mcpServers":{"proofline":{"command":"old"},"proofline":{"command":"proofline"}}}"#
        ),
        Status::Invalid(_)
    ));

    // Invalid transport type on Claude Code / Cursor
    assert!(matches!(
        inspect_registration(
            Client::ClaudeCode,
            br#"{"mcpServers":{"proofline":{"type":123,"command":"proofline"}}}"#
        ),
        Status::Invalid(_)
    ));
    assert!(matches!(
        inspect_registration(
            Client::Cursor,
            br#"{"mcpServers":{"proofline":{"type":"http","command":"proofline"}}}"#
        ),
        Status::Invalid(_)
    ));

    // Invalid args
    assert!(matches!(
        inspect_registration(
            client,
            br#"{"mcpServers":{"proofline":{"command":"proofline","args":"mcp"}}}"#
        ),
        Status::Invalid(_)
    ));
    assert!(matches!(
        inspect_registration(
            client,
            br#"{"mcpServers":{"proofline":{"command":"proofline","args":[42]}}}"#
        ),
        Status::Invalid(_)
    ));
    assert_eq!(
        inspect_registration(
            client,
            br#"{"mcpServers":{"proofline":{"command":"proofline","args":["mcp\u0000"]}}}"#
        ),
        Status::Invalid("args elements must not contain NUL characters.")
    );

    // Invalid env container
    assert!(matches!(
        inspect_registration(
            client,
            br#"{"mcpServers":{"proofline":{"command":"proofline","env":[]}}}"#
        ),
        Status::Invalid(_)
    ));
    assert!(matches!(
        inspect_registration(
            client,
            br#"{"mcpServers":{"proofline":{"command":"proofline","env":"not-obj"}}}"#
        ),
        Status::Invalid(_)
    ));

    // Invalid env entries (non-string value, empty key, NUL in key, '=' in key, NUL in value)
    assert!(matches!(
        inspect_registration(
            client,
            br#"{"mcpServers":{"proofline":{"command":"proofline","env":{"PORT":1234}}}}"#
        ),
        Status::Invalid(_)
    ));
    assert!(matches!(
        inspect_registration(
            client,
            br#"{"mcpServers":{"proofline":{"command":"proofline","env":{"":"val"}}}}"#
        ),
        Status::Invalid(_)
    ));
    assert!(matches!(
        inspect_registration(
            client,
            br#"{"mcpServers":{"proofline":{"command":"proofline","env":{"KEY\u0000A":"val"}}}}"#
        ),
        Status::Invalid(_)
    ));
    assert!(matches!(
        inspect_registration(
            client,
            br#"{"mcpServers":{"proofline":{"command":"proofline","env":{"KEY=A":"val"}}}}"#
        ),
        Status::Invalid(_)
    ));
    assert!(matches!(
        inspect_registration(
            client,
            br#"{"mcpServers":{"proofline":{"command":"proofline","env":{"KEY":"val\u0000bad"}}}}"#
        ),
        Status::Invalid(_)
    ));
}

#[test]
fn toml_registration_valid_and_missing_shapes() {
    let client = Client::Codex;

    // Valid table
    let valid_table = "[mcp_servers.proofline]\ncommand = 'proofline'\nargs = ['mcp']\n";
    assert_eq!(
        inspect_registration(client, valid_table.as_bytes()),
        Status::Valid
    );

    // Valid inline table
    let valid_inline = "mcp_servers = { proofline = { command = 'proofline', args = ['mcp'] } }\n";
    assert_eq!(
        inspect_registration(client, valid_inline.as_bytes()),
        Status::Valid
    );

    // Valid with only command
    let valid_cmd_only = "[mcp_servers.proofline]\ncommand = 'proofline'\n";
    assert_eq!(
        inspect_registration(client, valid_cmd_only.as_bytes()),
        Status::Valid
    );

    // Valid with env table
    let valid_env = "[mcp_servers.proofline]\ncommand = 'proofline'\n[mcp_servers.proofline.env]\nPROOFLINE_BASE_URL = 'https://proofline.sh'\n";
    assert_eq!(
        inspect_registration(client, valid_env.as_bytes()),
        Status::Valid
    );

    // Valid with env inline table
    let valid_env_inline = "[mcp_servers.proofline]\ncommand = 'proofline'\nenv = { PROOFLINE_BASE_URL = 'https://proofline.sh' }\n";
    assert_eq!(
        inspect_registration(client, valid_env_inline.as_bytes()),
        Status::Valid
    );

    // Missing mcp_servers
    assert!(matches!(
        inspect_registration(client, b""),
        Status::Missing(_)
    ));
    assert!(matches!(
        inspect_registration(client, b"[other]\nkey = 'val'\n"),
        Status::Missing(_)
    ));

    // Missing proofline within mcp_servers
    let missing_proofline = "[mcp_servers.other]\ncommand = 'other'\n";
    assert!(matches!(
        inspect_registration(client, missing_proofline.as_bytes()),
        Status::Missing(_)
    ));
}

#[test]
fn toml_registration_malformed_shapes() {
    let client = Client::Codex;

    // Syntax errors
    assert!(matches!(
        inspect_registration(client, b"[mcp_servers.proofline"),
        Status::Invalid(_)
    ));
    assert!(matches!(
        inspect_registration(client, b"\xff\xfe"),
        Status::Invalid(_)
    ));

    // Wrong mcp_servers shape
    assert!(matches!(
        inspect_registration(client, b"mcp_servers = 'not a table'\n"),
        Status::Invalid(_)
    ));
    assert!(matches!(
        inspect_registration(client, b"mcp_servers = [1, 2, 3]\n"),
        Status::Invalid(_)
    ));

    // Wrong proofline shape
    assert!(matches!(
        inspect_registration(client, b"mcp_servers = { proofline = 42 }\n"),
        Status::Invalid(_)
    ));
    assert!(matches!(
        inspect_registration(client, b"mcp_servers = { proofline = 'string' }\n"),
        Status::Invalid(_)
    ));

    // Missing / invalid command
    assert!(matches!(
        inspect_registration(client, b"[mcp_servers.proofline]\nargs = ['mcp']\n"),
        Status::Invalid(_)
    ));
    assert!(matches!(
        inspect_registration(client, b"[mcp_servers.proofline]\ncommand = ''\n"),
        Status::Invalid(_)
    ));
    assert!(matches!(
        inspect_registration(client, b"[mcp_servers.proofline]\ncommand = '   '\n"),
        Status::Invalid(_)
    ));
    assert!(matches!(
        inspect_registration(client, b"[mcp_servers.proofline]\ncommand = 42\n"),
        Status::Invalid(_)
    ));
    assert_eq!(
        inspect_registration(
            client,
            b"[mcp_servers.proofline]\ncommand = \"proof\\u0000line\"\n"
        ),
        Status::Invalid("command field contains an invalid NUL character.")
    );

    // Invalid args
    assert!(matches!(
        inspect_registration(
            client,
            b"[mcp_servers.proofline]\ncommand = 'proofline'\nargs = 'mcp'\n"
        ),
        Status::Invalid(_)
    ));
    assert!(matches!(
        inspect_registration(
            client,
            b"[mcp_servers.proofline]\ncommand = 'proofline'\nargs = ['--base-url', 42]\n"
        ),
        Status::Invalid(_)
    ));
    assert_eq!(
        inspect_registration(
            client,
            b"[mcp_servers.proofline]\ncommand = 'proofline'\nargs = [\"--base-url\", \"mcp\\u0000\"]\n"
        ),
        Status::Invalid("args elements must not contain NUL characters.")
    );

    // Invalid env container
    assert!(matches!(
        inspect_registration(
            client,
            b"[mcp_servers.proofline]\ncommand = 'proofline'\nenv = 'invalid'\n"
        ),
        Status::Invalid(_)
    ));

    // Invalid env entries in TOML table
    assert!(matches!(
        inspect_registration(
            client,
            b"[mcp_servers.proofline]\ncommand = 'proofline'\n[mcp_servers.proofline.env]\nPORT = 1234\n"
        ),
        Status::Invalid(_)
    ));
    assert!(matches!(
        inspect_registration(
            client,
            b"[mcp_servers.proofline]\ncommand = 'proofline'\n[mcp_servers.proofline.env]\n\"\" = 'val'\n"
        ),
        Status::Invalid(_)
    ));
    assert!(matches!(
        inspect_registration(
            client,
            b"[mcp_servers.proofline]\ncommand = 'proofline'\n[mcp_servers.proofline.env]\n\"KEY\\u0000A\" = 'val'\n"
        ),
        Status::Invalid(_)
    ));
    assert!(matches!(
        inspect_registration(
            client,
            b"[mcp_servers.proofline]\ncommand = 'proofline'\n[mcp_servers.proofline.env]\n\"KEY=A\" = 'val'\n"
        ),
        Status::Invalid(_)
    ));
    assert!(matches!(
        inspect_registration(
            client,
            b"[mcp_servers.proofline]\ncommand = 'proofline'\n[mcp_servers.proofline.env]\nKEY = \"val\\u0000bad\"\n"
        ),
        Status::Invalid(_)
    ));

    // Invalid env entries in TOML inline table
    assert!(matches!(
        inspect_registration(
            client,
            b"[mcp_servers.proofline]\ncommand = 'proofline'\nenv = { PORT = 1234 }\n"
        ),
        Status::Invalid(_)
    ));
    assert!(matches!(
        inspect_registration(
            client,
            b"[mcp_servers.proofline]\ncommand = 'proofline'\nenv = { \"\" = 'val' }\n"
        ),
        Status::Invalid(_)
    ));
    assert!(matches!(
        inspect_registration(
            client,
            b"[mcp_servers.proofline]\ncommand = 'proofline'\nenv = { \"KEY=A\" = 'val' }\n"
        ),
        Status::Invalid(_)
    ));
    assert!(matches!(
        inspect_registration(
            client,
            b"[mcp_servers.proofline]\ncommand = 'proofline'\nenv = { KEY = \"val\\u0000bad\" }\n"
        ),
        Status::Invalid(_)
    ));

    // Duplicate keys within proofline registration
    assert!(matches!(
        inspect_registration(
            client,
            b"[mcp_servers.proofline]\ncommand = 'proofline'\ncommand = 'other'\n"
        ),
        Status::Invalid(_)
    ));
}

#[test]
fn toml_registration_handles_nested_configuration_safely() {
    let client = Client::Codex;
    // Deeply nested keys and dotted tables in unrelated sections do not prevent safe inspection
    let mut raw = String::new();
    for i in 0..50 {
        let _ = write!(raw, "[section_{i}]\nkey_{i} = 'value_{i}'\n");
    }
    let dotted = (0..60)
        .map(|i| format!("n{i}"))
        .collect::<Vec<_>>()
        .join(".");
    let _ = writeln!(raw, "[{dotted}]\nkey = 'value'");
    raw.push_str("[mcp_servers.proofline]\ncommand = 'proofline'\nargs = ['mcp']\n");
    assert_eq!(inspect_registration(client, raw.as_bytes()), Status::Valid);
}

#[test]
fn target_resolution_and_custom_homes() {
    let dir = TempDir::new().unwrap();
    let abs_custom = dir.path().to_owned();

    // CLAUDE_CONFIG_DIR returns Unverified
    assert!(matches!(
        target_with(Client::ClaudeCode, true, None, Some(&abs_custom)),
        Err("CLAUDE_CONFIG_DIR selects custom configuration; inspect it manually.")
    ));

    // Absolute CODEX_HOME returns that path
    assert_eq!(
        target_with(
            Client::Codex,
            false,
            Some(abs_custom.as_os_str()),
            Some(&abs_custom)
        )
        .unwrap(),
        abs_custom.join("config.toml")
    );

    // Relative CODEX_HOME returns Unverified
    assert!(matches!(
        target_with(
            Client::Codex,
            false,
            Some(OsStr::new("relative/path")),
            Some(&abs_custom)
        ),
        Err("The configuration path is relative; the agent's working directory is unknown.")
    ));

    // Missing home returns error
    assert!(matches!(
        target_with(Client::Cursor, false, None, None),
        Err(
            "Could not resolve an absolute user home directory; check the client configuration manually."
        )
    ));
}

#[test]
fn inspect_file_read_scenarios() {
    let dir = TempDir::new().unwrap();
    let config_path = dir.path().join(".claude.json");

    // Missing file returns Missing
    assert!(matches!(
        inspect(Client::ClaudeCode, &config_path),
        Status::Missing(_)
    ));

    // Existing valid file returns Valid
    fs::write(
        &config_path,
        br#"{"mcpServers":{"proofline":{"command":"proofline","args":["mcp"]}}}"#,
    )
    .unwrap();
    assert_eq!(inspect(Client::ClaudeCode, &config_path), Status::Valid);

    // Existing file missing proofline returns Missing
    fs::write(&config_path, b"{}").unwrap();
    assert!(matches!(
        inspect(Client::ClaudeCode, &config_path),
        Status::Missing(_)
    ));

    // Directory in place of file returns Unverified
    fs::remove_file(&config_path).unwrap();
    fs::create_dir_all(&config_path).unwrap();
    assert!(matches!(
        inspect(Client::ClaudeCode, &config_path),
        Status::Unverified(_)
    ));

    // Broken symlink in place of file returns Unverified
    #[cfg(unix)]
    {
        let symlink_path = dir.path().join("broken_link.json");
        std::os::unix::fs::symlink(dir.path().join("does_not_exist"), &symlink_path).unwrap();
        assert!(matches!(
            inspect(Client::ClaudeCode, &symlink_path),
            Status::Unverified(_)
        ));

        let broken_parent = dir.path().join("broken_parent");
        std::os::unix::fs::symlink(dir.path().join("missing_dir"), &broken_parent).unwrap();
        assert!(matches!(
            inspect(Client::Cursor, &broken_parent.join("mcp.json")),
            Status::Unverified(_)
        ));

        let real_dir = dir.path().join("real_dir");
        fs::create_dir_all(&real_dir).unwrap();
        let valid_parent = dir.path().join("valid_parent");
        std::os::unix::fs::symlink(&real_dir, &valid_parent).unwrap();
        assert!(matches!(
            inspect(Client::Cursor, &valid_parent.join("mcp.json")),
            Status::Missing(_)
        ));
    }
}
