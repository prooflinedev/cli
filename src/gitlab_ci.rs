//! The credential of a GitLab CI job. A job that declares an `id_tokens`
//! entry named `PROOFLINE_ID_TOKEN` whose `aud` is this origin's `/ci` gets a
//! token GitLab signed for the job. Proofline exchanges it for a one-hour
//! token that reads the job's project's reviews, so the pipeline stores no
//! Proofline secret. GitLab signs one token for the job's whole run, so a
//! renewal exchanges the same token again. A merge request pipeline can also
//! ask, once, for a review of its head.

use anyhow::bail;
use base64::Engine as _;
use secrecy::{ExposeSecret as _, SecretString};
use serde::Deserialize;
use uuid::Uuid;

use crate::api::{ApiError, Http};
use crate::github_actions::{self, Job, Lease};
use crate::origin::Origin;

/// The variable the job's `id_tokens` entry must be named.
pub const ID_TOKEN: &str = "PROOFLINE_ID_TOKEN";

/// The ID token GitLab signed for this job and this origin's CI routes.
#[derive(Debug, Clone)]
pub struct Issuer {
    token: SecretString,
}

/// Whether GitLab CI is running this process.
fn in_job() -> bool {
    variable("GITLAB_CI").as_deref() == Some("true")
}

/// A job variable, or `None` when it is unset or blank.
pub(crate) fn variable(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

#[derive(Deserialize)]
struct Claims {
    aud: Audience,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

/// Whether the unverified claims of `token` name `audience`. Proofline
/// verifies the token; this only tells a job which `id_tokens` entry to fix.
fn signed_for(token: &str, audience: &str) -> bool {
    let Some(payload) = token.split('.').nth(1) else {
        return false;
    };
    let Ok(payload) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload) else {
        return false;
    };
    match serde_json::from_slice::<Claims>(&payload) {
        Ok(Claims {
            aud: Audience::One(named),
        }) => named == audience,
        Ok(Claims {
            aud: Audience::Many(named),
        }) => named.iter().any(|named| named == audience),
        Err(_) => false,
    }
}

/// Why a GitLab CI job's ID token cannot authenticate to an origin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// The job declares no non-empty `PROOFLINE_ID_TOKEN`.
    Missing,
    /// The token's claims do not name the origin's CI audience.
    OtherAudience,
}

/// The `id_tokens` entry a job declares to get a token for `origin`.
pub(crate) fn id_tokens_entry(origin: &Origin) -> String {
    format!(
        "id_tokens: {{ {ID_TOKEN}: {{ aud: {} }} }}",
        origin.join(["ci"])
    )
}

impl Issuer {
    /// The job's ID token for `origin`, or `None` outside GitLab CI. A job
    /// without the token, or with one for another audience, is refused with
    /// the `id_tokens` entry to add. The token is never part of the message.
    pub fn from_environment(origin: &Origin) -> anyhow::Result<Option<Self>> {
        Self::from_job(origin, variable)
    }

    /// [`Self::from_environment`] over the job variables `variable` reads.
    pub(crate) fn from_job(
        origin: &Origin,
        variable: impl Fn(&str) -> Option<String>,
    ) -> anyhow::Result<Option<Self>> {
        let entry = format!(
            "add {} to the job, or set PROOFLINE_TOKEN",
            id_tokens_entry(origin)
        );
        match Self::from_variables(origin, variable) {
            None => Ok(None),
            Some(Ok(issuer)) => Ok(Some(issuer)),
            Some(Err(Refusal::Missing)) => bail!("this GitLab CI job has no {ID_TOKEN}; {entry}"),
            Some(Err(Refusal::OtherAudience)) => bail!(
                "{ID_TOKEN} is not signed for {}; {entry}",
                origin.join(["ci"])
            ),
        }
    }

    /// The job's ID token for `origin` from the job variables `variable`
    /// reads, or `None` when they do not describe a GitLab CI job.
    pub(crate) fn from_variables(
        origin: &Origin,
        variable: impl Fn(&str) -> Option<String>,
    ) -> Option<Result<Self, Refusal>> {
        if variable("GITLAB_CI").as_deref() != Some("true") {
            return None;
        }
        let Some(token) = variable(ID_TOKEN) else {
            return Some(Err(Refusal::Missing));
        };
        Some(Self::new(token.trim(), origin).ok_or(Refusal::OtherAudience))
    }

    /// The signed ID token, which a CI route accepts as its bearer.
    pub(crate) const fn id_token(&self) -> &SecretString {
        &self.token
    }

    /// `token` when its claims name `origin`'s CI audience.
    pub(crate) fn new(token: &str, origin: &Origin) -> Option<Self> {
        signed_for(token, origin.join(["ci"]).as_str()).then(|| Self {
            token: SecretString::from(token.to_owned()),
        })
    }
}

/// The commit a GitLab CI job tests, or `None` outside one: the merge
/// request's source head in a merge request pipeline, where a merged-results
/// pipeline's `CI_COMMIT_SHA` is a commit Proofline never reviewed, and
/// `CI_COMMIT_SHA` in any other.
pub fn commit_under_test() -> Option<String> {
    if !in_job() {
        return None;
    }
    variable("CI_MERGE_REQUEST_SOURCE_BRANCH_SHA").or_else(|| variable("CI_COMMIT_SHA"))
}

/// Whether the job runs in a merge request pipeline, which names the merge
/// request's IID. Only such a job may ask for a review.
pub fn merge_request_pipeline() -> bool {
    in_job() && variable("CI_MERGE_REQUEST_IID").is_some()
}

/// Exchanges the job's ID token for a read credential.
pub(crate) async fn exchange(http: &Http, issuer: &Issuer) -> Result<(Uuid, Lease), ApiError> {
    let url = http
        .origin()
        .join(["api", "v1", "ci", "gitlab", "credentials"]);
    github_actions::exchange_at(http, url, &issuer.token).await
}

/// Exchanges the job's ID token and returns the review API in the
/// organization the project belongs to, renewing its credential as it nears
/// expiry. `organization`, when given, must be that one.
pub async fn api(
    http: Http,
    issuer: &Issuer,
    organization: Option<Uuid>,
) -> anyhow::Result<crate::api::Api> {
    let exchanged = exchange(&http, issuer).await?;
    github_actions::renewing(http, Job::GitLab(issuer.clone()), organization, exchanged)
}

/// Asks once for a review of the merge request the signed pipeline tests and
/// returns the review that owns its head, new or existing. The signed token
/// is the whole request: Proofline reads the merge request from the pipeline.
pub(crate) async fn request_review(http: &Http, issuer: &Issuer) -> anyhow::Result<Uuid> {
    let url = http.origin().join(["api", "v1", "ci", "gitlab", "review"]);
    let (reply, _) = http
        .send(http.post(url).bearer_auth(issuer.token.expose_secret()))
        .await?;
    if !reply.status.is_success() {
        return Err(http.problem(&reply).into());
    }
    let requested: github_actions::Requested = serde_json::from_slice(&reply.body)
        .map_err(|_| http.protocol("the review request response is malformed"))?;
    Ok(requested.review_id)
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;

    use super::{Issuer, Refusal, signed_for};
    use crate::origin::Origin;

    fn token(claims: &str) -> String {
        let encode = |part: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(part);
        format!("{}.{}.signature", encode("{}"), encode(claims))
    }

    #[test]
    fn only_a_token_naming_the_audience_is_signed_for_it() {
        const CI: &str = "https://app.proofline.sh/ci";
        for (claims, expected) in [
            (r#"{"aud":"https://app.proofline.sh/ci"}"#, true),
            (
                r#"{"aud":["https://gitlab.com","https://app.proofline.sh/ci"]}"#,
                true,
            ),
            (r#"{"aud":"https://gitlab.com"}"#, false),
            (r#"{"aud":"https://app.proofline.sh/ci/"}"#, false),
            (r#"{"aud":[]}"#, false),
            (r#"{"sub":"project_path:acme/app"}"#, false),
        ] {
            assert_eq!(signed_for(&token(claims), CI), expected, "{claims}");
        }
        assert!(!signed_for("not-a-token", CI));
        assert!(!signed_for("a.!!!.c", CI));
    }

    #[test]
    fn only_a_gitlab_job_with_a_token_for_the_origin_has_an_issuer() {
        let origin = Origin::parse("https://proofline.acme.example").unwrap();
        let signed = token(r#"{"aud":"https://proofline.acme.example/ci"}"#);
        let other = token(r#"{"aud":"https://app.proofline.sh/ci"}"#);
        let job = |gitlab_ci: &'static str, id_token: Option<String>| {
            move |name: &str| match name {
                "GITLAB_CI" => Some(gitlab_ci.to_owned()),
                super::ID_TOKEN => id_token.clone(),
                _ => None,
            }
        };
        assert!(Issuer::from_variables(&origin, |_| None).is_none());
        assert!(Issuer::from_variables(&origin, job("false", Some(signed.clone()))).is_none());
        assert!(matches!(
            Issuer::from_variables(&origin, job("true", Some(format!(" {signed}\n")))),
            Some(Ok(_))
        ));
        assert!(matches!(
            Issuer::from_variables(&origin, job("true", None)),
            Some(Err(Refusal::Missing))
        ));
        assert!(matches!(
            Issuer::from_variables(&origin, job("true", Some(other))),
            Some(Err(Refusal::OtherAudience))
        ));
    }
}
