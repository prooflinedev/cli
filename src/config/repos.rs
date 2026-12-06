//! `proofline config repos`: list repositories and their review settings.

use clap::Args;
use secrecy::SecretString;
use serde::Deserialize as _;
use uuid::Uuid;

use crate::{Verdict, api::Api, model::RepositoryListPage, origin::Origin, tools};

#[derive(Debug, Args)]
pub(crate) struct ReposArgs {
    /// Include repositories with this effective review-enabled value.
    #[arg(long, value_name = "true|false")]
    pub(crate) reviewed: Option<bool>,
    /// Case-insensitive literal substring of the repository's full name.
    #[arg(long, value_name = "TEXT")]
    pub(crate) search: Option<String>,
    /// Maximum repositories to return, from 1 to 100. The service defaults to 50.
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u16).range(1..=100))]
    pub(crate) limit: Option<u16>,
    /// The preceding page's `next_cursor` for the same filters.
    #[arg(long, value_name = "CURSOR")]
    pub(crate) cursor: Option<String>,
}

fn validate(args: &ReposArgs) -> anyhow::Result<(Option<&str>, Option<&str>)> {
    let search = args
        .search
        .as_deref()
        .map(|search| super::query_value(search, "supply search text for --search"))
        .transpose()?;
    let cursor = args
        .cursor
        .as_deref()
        .map(|cursor| super::query_value(cursor, "supply a continuation cursor for --cursor"))
        .transpose()?;
    Ok((search, cursor))
}

pub(crate) async fn run(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    args: &ReposArgs,
) -> anyhow::Result<Verdict> {
    let (search, cursor) = validate(args)?;
    let reviewed = args
        .reviewed
        .map(|enabled| if enabled { "true" } else { "false" });
    let limit = args.limit.map(|limit| limit.to_string());
    let query: Vec<(&str, &str)> = [
        ("reviewed", reviewed),
        ("search", search),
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
        "config repos",
        Api::url_list_organization_configuration_repositories,
        &query,
    )
    .await?;
    let page =
        RepositoryListPage::deserialize(&raw).map_err(|error| http.protocol(error.to_string()))?;
    super::warn_unknown_override_sources(
        page.items
            .iter()
            .flat_map(|item| item.overrides.values())
            .map(String::as_str),
    );
    tools::json(&raw)
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::{ReposArgs, validate};
    use crate::config::Command;

    #[derive(Debug, Parser)]
    struct Config {
        #[command(subcommand)]
        command: Command,
    }

    fn parse(args: &[&str]) -> Result<ReposArgs, clap::Error> {
        let parsed = Config::try_parse_from([&["config", "repos"], args].concat())?;
        let Command::Repos(repos) = parsed.command else {
            unreachable!("expected `config repos`");
        };
        Ok(repos)
    }

    #[test]
    fn clap_parses_defaults_filters_and_rejects_invalid_flags() {
        let defaults = parse(&[]).unwrap();
        assert_eq!(defaults.reviewed, None);
        assert_eq!(defaults.search, None);
        assert_eq!(defaults.limit, None);
        assert_eq!(defaults.cursor, None);

        assert_eq!(parse(&["--reviewed", "true"]).unwrap().reviewed, Some(true));
        assert_eq!(
            parse(&["--reviewed", "false"]).unwrap().reviewed,
            Some(false)
        );
        assert_eq!(parse(&["--limit", "1"]).unwrap().limit, Some(1));

        let filtered = parse(&[
            "--reviewed",
            "true",
            "--search",
            "api",
            "--limit",
            "100",
            "--cursor",
            "next",
        ])
        .unwrap();
        assert_eq!(filtered.reviewed, Some(true));
        assert_eq!(filtered.search.as_deref(), Some("api"));
        assert_eq!(filtered.limit, Some(100));
        assert_eq!(filtered.cursor.as_deref(), Some("next"));

        for invalid in [
            &["--reviewed"][..],
            &["--reviewed", "maybe"],
            &["--limit", "0"],
            &["--limit", "101"],
            &["--limit", "-1"],
        ] {
            assert!(parse(invalid).is_err(), "{invalid:?}");
        }
    }

    #[test]
    fn local_validation_trims_and_rejects_blank_or_control_inputs() {
        assert_eq!(
            validate(&ReposArgs {
                reviewed: Some(false),
                search: Some(" web ".to_owned()),
                limit: Some(50),
                cursor: Some(" c1\n".to_owned()),
            })
            .unwrap(),
            (Some("web"), Some("c1"))
        );
        for search in ["", "   ", "\t\n", "ac\nme", "ac\0me"] {
            let err = validate(&ReposArgs {
                reviewed: None,
                search: Some(search.to_owned()),
                limit: None,
                cursor: None,
            })
            .unwrap_err();
            assert!(
                err.to_string().contains("supply search text for --search"),
                "{search:?}: {err}"
            );
        }
        for cursor in ["", "   ", "\t\n", "c1\n2", "c1\0"] {
            let err = validate(&ReposArgs {
                reviewed: None,
                search: None,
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
}
