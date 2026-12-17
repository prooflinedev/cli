//! An organization named on the command line with `--organization`, as
//! `github/LOGIN` or `gitlab/GROUP_PATH`. The name selects an organization and
//! proves nothing: the server says which organization a grant is for, and
//! identity stays the server's `(provider, host, object ID)` (invariant 2).
//! The CLI sends the name to the server unchanged and parses it only to
//! confirm a stored grant, so the server owns refusing other forms.

use serde_json::Value;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Provider {
    GitHub,
    GitLab,
}

impl Provider {
    fn as_str(self) -> &'static str {
        match self {
            Self::GitHub => "github",
            Self::GitLab => "gitlab",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OrganizationName {
    provider: Provider,
    name: String,
}

/// One organization as `list_organizations` reports it: its recorded source
/// provider and its label, the GitHub login or GitLab group path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ListedOrganization {
    provider: String,
    label: String,
}

impl ListedOrganization {
    /// The entry for `organization` in a `list_organizations` result's data.
    /// A server older than source reporting omits `source`; every
    /// organization it serves is on GitHub.
    pub(crate) fn find(data: &Value, organization: Uuid) -> Option<Self> {
        let listed = data
            .get("organizations")?
            .as_array()?
            .iter()
            .find(|listed| {
                listed
                    .get("organization_id")
                    .and_then(Value::as_str)
                    .and_then(|id| Uuid::parse_str(id).ok())
                    == Some(organization)
            })?;
        let provider = match listed.get("source") {
            None | Some(Value::Null) => "github",
            Some(source) => source.get("provider")?.as_str()?,
        };
        Some(Self {
            provider: provider.to_owned(),
            label: listed.get("github_login")?.as_str()?.to_owned(),
        })
    }
}

impl OrganizationName {
    /// `text` as `github/LOGIN` or `gitlab/GROUP_PATH`, with the provider in
    /// any case. A GitHub login is one segment; a GitLab group path keeps
    /// its subgroups. The server checks the characters each provider allows.
    pub(crate) fn parse(text: &str) -> Option<Self> {
        let (provider, name) = text.trim().split_once('/')?;
        let provider = if provider.eq_ignore_ascii_case("github") {
            Provider::GitHub
        } else if provider.eq_ignore_ascii_case("gitlab") {
            Provider::GitLab
        } else {
            return None;
        };
        let valid = match provider {
            Provider::GitHub => !name.is_empty() && !name.contains('/'),
            Provider::GitLab => name.split('/').all(|segment| !segment.is_empty()),
        };
        valid.then(|| Self {
            provider,
            name: name.to_owned(),
        })
    }

    /// Whether this names `listed`: the same recorded provider, and a label
    /// equal as that provider compares it. GitHub logins and GitLab group
    /// paths are ASCII and both ignore case. The host is not compared: the
    /// name carries none, so a self-managed GitLab group matches on the host
    /// the server recorded for it, never an assumed `gitlab.com`.
    pub(crate) fn names(&self, listed: &ListedOrganization) -> bool {
        listed.provider == self.provider.as_str() && listed.label.eq_ignore_ascii_case(&self.name)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const ORG: Uuid = Uuid::from_u128(7);

    fn name(text: &str) -> OrganizationName {
        OrganizationName::parse(text).unwrap()
    }

    /// The listing's entry for `ORG`, beside another organization.
    fn listed(entry: Value) -> Option<ListedOrganization> {
        let mut entry = entry;
        entry["organization_id"] = json!(ORG);
        let data = json!({"organizations": [
            {"organization_id": Uuid::from_u128(8), "github_login": "other",
             "source": {"provider": "github", "host": "github.com"}},
            entry,
        ]});
        ListedOrganization::find(&data, ORG)
    }

    fn source(provider: &str, host: &str) -> Value {
        json!({"provider": provider, "host": host})
    }

    #[test]
    fn a_github_name_matches_only_its_github_login() {
        let named = name("GitHub/Northstar");
        for entry in [
            json!({"github_login": "northstar", "source": source("github", "github.com")}),
            json!({"github_login": "northstar", "source": source("github", "ghe.acme.example")}),
            // A server older than source reporting serves only GitHub.
            json!({"github_login": "northstar"}),
        ] {
            assert!(named.names(&listed(entry.clone()).unwrap()), "{entry}");
        }
        for entry in [
            json!({"github_login": "northstar-labs", "source": source("github", "github.com")}),
            json!({"github_login": "northstar", "source": source("gitlab", "gitlab.com")}),
        ] {
            assert!(!named.names(&listed(entry.clone()).unwrap()), "{entry}");
        }
    }

    #[test]
    fn a_gitlab_name_matches_its_group_path_on_gitlab_com_or_a_self_managed_host() {
        let named = name("gitlab/Platform/Web");
        for host in ["gitlab.com", "git.acme.example:8443"] {
            let entry = json!({"github_login": "platform/web", "source": source("gitlab", host)});
            assert!(named.names(&listed(entry).unwrap()), "{host}");
        }
        for entry in [
            json!({"github_login": "platform", "source": source("gitlab", "gitlab.com")}),
            json!({"github_login": "platform/web/api", "source": source("gitlab", "gitlab.com")}),
            json!({"github_login": "platform/web", "source": source("github", "github.com")}),
            json!({"github_login": "platform/web"}),
        ] {
            assert!(!named.names(&listed(entry.clone()).unwrap()), "{entry}");
        }
    }

    #[test]
    fn an_unlisted_or_unlabelled_organization_is_not_found() {
        let data = json!({"organizations": [
            {"organization_id": Uuid::from_u128(8), "github_login": "northstar"},
        ]});
        assert_eq!(ListedOrganization::find(&data, ORG), None);
        assert_eq!(listed(json!({"github_login": null})), None);
        assert_eq!(listed(json!({"github_login": "acme", "source": {}})), None);
    }

    #[test]
    fn other_forms_name_no_organization() {
        for text in [
            "northstar",
            "bitbucket/northstar",
            "github/",
            "github/acme/web",
            "gitlab/",
            "gitlab/platform//web",
            "gitlab/platform/",
        ] {
            assert_eq!(OrganizationName::parse(text), None, "{text}");
        }
    }
}
