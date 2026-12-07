//! `proofline config overrides`: list repositories overriding organization settings.

use clap::Args;
use secrecy::SecretString;
use serde::Deserialize;
use uuid::Uuid;

use crate::{
    Verdict,
    api::Api,
    model::{RepositoryOverrideGroup, RepositoryOverrideItem},
    origin::Origin,
    tools,
};

/// Mode-specific view of `RepositoryConfigurationOverrides` so additive fields
/// on repository items cannot be misclassified as summary groups.
#[derive(Debug, Deserialize)]
struct OverridesPage<I> {
    items: Vec<I>,
    #[serde(default)]
    next_cursor: Option<String>,
}

#[derive(Debug, Args)]
pub(crate) struct OverridesArgs {
    /// List repositories overriding this organization setting key and whether
    /// each override comes from the API or `.proofline.yaml`.
    #[arg(long, value_name = "KEY")]
    pub(crate) key: Option<String>,
    /// Candidate repositories to check on this page, from 1 to 25. The service
    /// defaults to 25.
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u16).range(1..=25))]
    pub(crate) limit: Option<u16>,
    /// The preceding page's `next_cursor` for the same organization and `--key`.
    #[arg(long, value_name = "CURSOR")]
    pub(crate) cursor: Option<String>,
}

fn validate(args: &OverridesArgs) -> anyhow::Result<(Option<&str>, Option<&str>)> {
    let key = args
        .key
        .as_deref()
        .map(|key| super::query_value(key, "supply a setting key for --key"))
        .transpose()?;
    let cursor = super::page_cursor(args.cursor.as_deref())?;
    Ok((key, cursor))
}

pub(crate) async fn run(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    args: &OverridesArgs,
) -> anyhow::Result<Verdict> {
    let (key, cursor) = validate(args)?;
    let limit = args.limit.map(|limit| limit.to_string());
    let query: Vec<(&str, &str)> = [
        ("key", key),
        ("limit", limit.as_deref()),
        ("cursor", cursor),
    ]
    .into_iter()
    .filter_map(|(name, value)| Some((name, value?)))
    .collect();
    let raw = if key.is_some() {
        let (raw, page) = super::organization_get::<OverridesPage<RepositoryOverrideItem>>(
            origin,
            token,
            org,
            "config overrides",
            Api::url_list_repository_configuration_overrides,
            &query,
        )
        .await?;
        let _ = page.next_cursor.as_deref();
        super::warn_unknown_override_sources(page.items.iter().map(|item| item.source.as_str()));
        raw
    } else {
        let (raw, page) = super::organization_get::<OverridesPage<RepositoryOverrideGroup>>(
            origin,
            token,
            org,
            "config overrides",
            Api::url_list_repository_configuration_overrides,
            &query,
        )
        .await?;
        let _ = page.next_cursor.as_deref();
        super::warn_unknown_override_sources(
            page.items
                .iter()
                .flat_map(|group| &group.repositories)
                .map(|item| item.source.as_str()),
        );
        raw
    };
    tools::json(&raw)
}

#[cfg(test)]
mod tests {
    use clap::Parser;
    use serde_json::json;
    use uuid::Uuid;

    use super::{OverridesArgs, OverridesPage, validate};
    use crate::config::Command;
    use crate::model::{RepositoryOverrideGroup, RepositoryOverrideItem};

    #[derive(Debug, Parser)]
    struct Config {
        #[command(subcommand)]
        command: Command,
    }

    fn parse(args: &[&str]) -> Result<OverridesArgs, clap::Error> {
        let parsed = Config::try_parse_from([&["config", "overrides"], args].concat())?;
        let Command::Overrides(overrides) = parsed.command else {
            unreachable!("expected `config overrides`");
        };
        Ok(overrides)
    }

    #[test]
    fn clap_parses_defaults_filters_and_limit_bounds() {
        let defaults = parse(&[]).unwrap();
        assert_eq!(defaults.key, None);
        assert_eq!(defaults.limit, None);
        assert_eq!(defaults.cursor, None);

        let filtered = parse(&["--key", "strictness", "--limit", "25", "--cursor", "abc"]).unwrap();
        assert_eq!(filtered.key.as_deref(), Some("strictness"));
        assert_eq!(filtered.limit, Some(25));
        assert_eq!(filtered.cursor.as_deref(), Some("abc"));

        assert_eq!(parse(&["--limit", "1"]).unwrap().limit, Some(1));
        for invalid in ["0", "26", "-1", "abc"] {
            assert!(parse(&["--limit", invalid]).is_err(), "{invalid}");
        }
    }

    #[test]
    fn local_validation_trims_key_preserves_cursor_and_rejects_blank_inputs() {
        assert_eq!(
            validate(&OverridesArgs {
                key: Some(" strictness ".to_owned()),
                limit: Some(10),
                cursor: Some(" c1 ".to_owned()),
            })
            .unwrap(),
            (Some("strictness"), Some(" c1 "))
        );
        for key in ["", "   ", "\t", "strict\nness", "strict\0ness"] {
            let err = validate(&OverridesArgs {
                key: Some(key.to_owned()),
                limit: None,
                cursor: None,
            })
            .unwrap_err();
            assert!(
                err.to_string().contains("supply a setting key for --key"),
                "{key:?}: {err}"
            );
        }
        for cursor in ["", "   ", "\t\n"] {
            let err = validate(&OverridesArgs {
                key: None,
                limit: None,
                cursor: Some(cursor.to_owned()),
            })
            .unwrap_err();
            assert!(
                err.to_string()
                    .contains("supply a continuation cursor for --cursor"),
                "{cursor:?}: {err}"
            );
        }
    }

    #[test]
    fn unknown_override_sources_deduplicates_unrecognized_values() {
        assert!(crate::config::unknown_override_sources(["api", "file"]).is_empty());
        assert_eq!(
            crate::config::unknown_override_sources([
                "api",
                "enterprise",
                "file",
                "enterprise",
                "org_policy",
            ]),
            vec!["enterprise", "org_policy"]
        );
    }

    #[test]
    fn mode_specific_decoding_allows_additive_fields_and_rejects_wrong_mode() {
        let repo_with_additive_group_fields = json!({
            "items": [
                {
                    "repository_id": Uuid::nil(),
                    "full_name": "acme/api",
                    "source": "api",
                    "key": "extra",
                    "count": 1,
                    "repositories": []
                }
            ],
            "next_cursor": "c2"
        });
        let decoded_repos: OverridesPage<RepositoryOverrideItem> =
            serde_json::from_value(repo_with_additive_group_fields).unwrap();
        assert_eq!(decoded_repos.items.len(), 1);
        assert_eq!(decoded_repos.next_cursor.as_deref(), Some("c2"));

        let group_page = json!({
            "items": [
                {
                    "key": "strictness",
                    "count": 1,
                    "repositories": [
                        {
                            "repository_id": Uuid::nil(),
                            "full_name": "acme/api",
                            "source": "api"
                        }
                    ]
                }
            ],
            "next_cursor": null
        });
        assert!(
            serde_json::from_value::<OverridesPage<RepositoryOverrideGroup>>(group_page.clone())
                .is_ok()
        );
        assert!(
            serde_json::from_value::<OverridesPage<RepositoryOverrideItem>>(group_page).is_err()
        );

        let repo_page = json!({
            "items": [
                {
                    "repository_id": Uuid::nil(),
                    "full_name": "acme/api",
                    "source": "api"
                }
            ]
        });
        assert!(
            serde_json::from_value::<OverridesPage<RepositoryOverrideGroup>>(repo_page).is_err()
        );

        let empty = json!({"items": [], "next_cursor": "c3"});
        assert!(
            serde_json::from_value::<OverridesPage<RepositoryOverrideGroup>>(empty.clone())
                .unwrap()
                .items
                .is_empty()
        );
        assert!(
            serde_json::from_value::<OverridesPage<RepositoryOverrideItem>>(empty)
                .unwrap()
                .items
                .is_empty()
        );
    }
}
