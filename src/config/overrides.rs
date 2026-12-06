//! `proofline config overrides`: list repositories overriding organization settings.

use clap::Args;
use secrecy::SecretString;
use serde::Deserialize as _;
use uuid::Uuid;

use crate::{
    Verdict,
    api::Api,
    model::{RepositoryConfigurationOverrides, RepositoryOverrideItems},
    origin::Origin,
    tools,
};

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
    let cursor = args
        .cursor
        .as_deref()
        .map(|cursor| super::query_value(cursor, "supply a continuation cursor for --cursor"))
        .transpose()?;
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
    let (http, raw) = super::organization_get(
        origin,
        token,
        org,
        "config overrides",
        Api::url_list_repository_configuration_overrides,
        &query,
    )
    .await?;
    let typed = RepositoryConfigurationOverrides::deserialize(&raw)
        .map_err(|error| http.protocol(error.to_string()))?;
    if !typed.items.matches_mode(key.is_some()) {
        return Err(http
            .protocol("the override list does not match the requested mode")
            .into());
    }
    match &typed.items {
        RepositoryOverrideItems::Groups(groups) => super::warn_unknown_override_sources(
            groups
                .iter()
                .flat_map(|group| &group.repositories)
                .map(|item| item.source.as_str()),
        ),
        RepositoryOverrideItems::Repositories(repositories) => {
            super::warn_unknown_override_sources(
                repositories.iter().map(|item| item.source.as_str()),
            );
        }
    }
    tools::json(&raw)
}

#[cfg(test)]
mod tests {
    use clap::Parser;
    use serde_json::json;
    use uuid::Uuid;

    use super::{OverridesArgs, validate};
    use crate::config::Command;
    use crate::model::{
        RepositoryConfigurationOverrides, RepositoryOverrideGroup, RepositoryOverrideItem,
        RepositoryOverrideItems,
    };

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
    fn local_validation_trims_and_rejects_blank_or_control_inputs() {
        assert_eq!(
            validate(&OverridesArgs {
                key: Some(" strictness ".to_owned()),
                limit: Some(10),
                cursor: Some(" c1\n".to_owned()),
            })
            .unwrap(),
            (Some("strictness"), Some("c1"))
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
        for cursor in ["", "   ", "\t\n", "c1\n2", "c1\0"] {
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
    fn matches_mode_accepts_matching_shapes_and_empty_pages_only() {
        let item = RepositoryOverrideItem {
            repository_id: Uuid::nil(),
            full_name: "acme/api".to_owned(),
            source: "api".to_owned(),
            file_source: None,
        };
        let groups = RepositoryOverrideItems::Groups(vec![RepositoryOverrideGroup {
            key: "strictness".to_owned(),
            count: 1,
            repositories: vec![item.clone()],
        }]);
        assert!(groups.matches_mode(false));
        assert!(!groups.matches_mode(true));

        let repositories = RepositoryOverrideItems::Repositories(vec![item]);
        assert!(repositories.matches_mode(true));
        assert!(!repositories.matches_mode(false));

        let empty: RepositoryConfigurationOverrides =
            serde_json::from_value(json!({"items": [], "next_cursor": "c2"})).unwrap();
        assert_eq!(empty.items, RepositoryOverrideItems::Groups(Vec::new()));
        assert!(empty.items.matches_mode(false));
        assert!(empty.items.matches_mode(true));

        let empty_repositories = RepositoryOverrideItems::Repositories(Vec::new());
        assert!(empty_repositories.matches_mode(false));
        assert!(empty_repositories.matches_mode(true));
    }
}
