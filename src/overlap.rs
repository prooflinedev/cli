//! `proofline reviews overlap`: open pull requests that make the same change.
//!
//! Each open pull request is compared at the head commit of its latest
//! review, against its merge-base with the remote's default branch in the
//! local checkout. Titles and the code each diff adds are weighted by TF-IDF
//! and grouped by average-linkage cosine similarity, so a group names
//! pull requests a maintainer would merge only one of.

use std::collections::HashMap;
use std::path::Path;

use serde::Deserialize;
use serde_json::json;

use crate::Verdict;
use crate::api::Api;
use crate::git;
use crate::text::one_line;

/// Pages of the review list read at most: 1,000 pull requests.
const MAX_PAGES: usize = 20;
/// Terms named for a group or a pair.
const SHARED_TERMS: usize = 5;

/// Keywords of common languages and English filler, which say nothing about
/// what a change does.
const STOP: &[&str] = &[
    "abstract",
    "and",
    "any",
    "are",
    "array",
    "assert",
    "async",
    "await",
    "boolean",
    "break",
    "but",
    "can",
    "case",
    "catch",
    "class",
    "const",
    "continue",
    "def",
    "default",
    "del",
    "delete",
    "deep",
    "describe",
    "does",
    "elif",
    "else",
    "equal",
    "export",
    "expect",
    "extends",
    "false",
    "finally",
    "for",
    "from",
    "function",
    "has",
    "have",
    "impl",
    "import",
    "in",
    "instanceof",
    "interface",
    "into",
    "is",
    "isinstance",
    "its",
    "let",
    "mut",
    "new",
    "none",
    "not",
    "null",
    "number",
    "object",
    "of",
    "or",
    "pass",
    "private",
    "protected",
    "pub",
    "public",
    "raise",
    "readonly",
    "return",
    "self",
    "should",
    "static",
    "strict",
    "string",
    "struct",
    "super",
    "that",
    "the",
    "then",
    "this",
    "throw",
    "true",
    "try",
    "type",
    "typeof",
    "undefined",
    "unknown",
    "use",
    "var",
    "void",
    "was",
    "when",
    "while",
    "will",
    "with",
    "yield",
];

#[derive(Debug, clap::Args)]
pub(crate) struct OverlapArgs {
    /// List only the open pull requests that overlap this one.
    #[arg(long, value_name = "NUMBER")]
    pub pr: Option<u64>,
    /// Similarity two pull requests need to group, between 0 and 1.
    #[arg(long, default_value_t = 0.3)]
    pub threshold: f64,
    /// The repository, and with `--remote` the Git remote that serves its pull
    /// request heads and whose default branch each change is compared with.
    #[command(flatten)]
    pub repository: crate::RepositoryArgs,
    /// Print the JSON document instead of the groups. Output that is not a
    /// terminal is always JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Deserialize)]
struct Page {
    items: Vec<Row>,
    next_cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Row {
    pull_request_number: Option<u64>,
    pull_request_title: Option<String>,
    pull_request_state: Option<String>,
    head_commit_sha: Option<String>,
    source_provider: Option<String>,
}

/// An open pull request at its latest reviewed head.
#[derive(Debug)]
struct Open {
    number: u64,
    title: String,
    head: String,
    provider: Option<String>,
}

/// The repository's open pull requests, those whose latest review names no
/// head commit to compare, and whether the list stopped before its last page.
#[derive(Debug, Default)]
struct Listing {
    open: Vec<Open>,
    unusable: Vec<serde_json::Value>,
    truncated: bool,
}

type Vector = HashMap<String, f64>;

pub(crate) async fn run(api: &Api, args: &OverlapArgs) -> anyhow::Result<Verdict> {
    if !(args.threshold > 0.0 && args.threshold < 1.0) {
        anyhow::bail!("--threshold takes a number between 0 and 1");
    }
    let dir = Path::new(".");
    let remote = &args.repository.remote;
    // Resolved once, so every change is compared with the same commit, and
    // before any request rather than skipping each pull request for it. The
    // remote's current default branch is asked for, since a tracking ref left
    // behind would add its newer commits to every pull request's diff; the
    // checkout's record of it stands in when the remote does not answer.
    let mut current = git::remote_head(dir, remote).await;
    if current.is_some() {
        git::fetch_refs(dir, remote, &["HEAD".to_owned()]).await?;
    }
    // A default branch rewritten between the two reads leaves that commit
    // out of the fetch; the checkout's record is then the base.
    if let Some(head) = &current
        && !git::has_commit(dir, head).await
    {
        current = None;
    }
    let default = match current {
        Some(head) => head,
        None => git::resolve(dir, &format!("refs/remotes/{remote}/HEAD"))
            .await
            .map_err(|error| match error {
                git::GitError::UnknownRevision(_) => anyhow::anyhow!(
                    "the default branch of Git remote {remote:?} is unknown: the remote did not answer and this checkout has no record of it; run `git remote set-head {remote} --auto`"
                ),
                error => error.into(),
            })?,
    };
    let (name, repository) =
        crate::resolve_repository(api, &args.repository, crate::RepositoryRead::History).await?;
    // In a fork's checkout, `origin` is the fork: its heads and default
    // branch are not the selected repository's.
    if let Ok(named) = git::remote_repository(remote).await
        && !named.full_name.eq_ignore_ascii_case(&name)
    {
        eprintln!(
            "Git remote {remote:?} names {}, not {name}; pull request heads and the default branch come from that remote. Pass --remote with the remote of {name}.",
            named.full_name
        );
    }
    let listing = open_pull_requests(api, repository).await?;
    if let Some(number) = args.pr
        && !listing.open.iter().any(|pr| pr.number == number)
    {
        if let Some(entry) = listing
            .unusable
            .iter()
            .find(|entry| entry["number"] == number)
        {
            anyhow::bail!("#{number} cannot be compared: {}", reason(entry));
        }
        if listing.truncated {
            anyhow::bail!(
                "#{number} is not among the {} most recently reviewed pull requests of {name}",
                MAX_PAGES * 50
            );
        }
        anyhow::bail!("#{number} is not an open pull request with a review in {name}");
    }

    let missing: Vec<String> = {
        let mut missing = Vec::new();
        for pr in &listing.open {
            if !git::has_commit(dir, &pr.head).await {
                missing.extend(head_ref(pr));
            }
        }
        missing
    };
    // A head that cannot be fetched is reported with the others skipped; the
    // rest are still compared.
    let fetch_error = git::fetch_refs(dir, remote, &missing)
        .await
        .err()
        .map(|error| error.to_string());

    let mut compared = Vec::new();
    let mut documents = Vec::new();
    let mut fingerprints = Vec::new();
    let mut skipped = listing.unusable;
    for pr in &listing.open {
        let changes = match diff(dir, &default, pr, fetch_error.as_deref()).await {
            Ok(changes) => changes,
            Err(reason) => {
                skipped.push(json!({"number": pr.number, "title": pr.title, "reason": reason}));
                continue;
            }
        };
        documents.push(terms(&pr.title, &changes));
        fingerprints.push(fingerprint(&changes));
        compared.push(pr);
    }
    skipped.sort_by_key(|entry| entry["number"].as_u64());
    let vectors = vectors(&documents);
    let similarity = |i: usize, j: usize| pair(&vectors, &fingerprints, i, j);
    let entry = |i: usize| json!({"number": compared[i].number, "title": compared[i].title});
    let truncated = listing.truncated;

    let document = if let Some(number) = args.pr {
        let Some(i) = compared.iter().position(|pr| pr.number == number) else {
            let entry = skipped.iter().find(|entry| entry["number"] == number);
            anyhow::bail!(
                "#{number} could not be compared: {}",
                entry.map(reason).unwrap_or_default()
            );
        };
        let mut hits: Vec<(usize, f64)> = (0..compared.len())
            .filter(|&j| j != i)
            .map(|j| (j, similarity(i, j)))
            .filter(|&(_, similarity)| similarity >= args.threshold)
            .collect();
        hits.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
        json!({
            "repository": name,
            "threshold": args.threshold,
            "pull_request": entry(i),
            "overlaps": hits.iter().map(|&(j, similarity)| json!({
                "number": compared[j].number,
                "title": compared[j].title,
                "similarity": (similarity * 100.0).round() / 100.0,
                "shared": shared(&vectors[i], &vectors[j]),
            })).collect::<Vec<_>>(),
            "skipped": skipped,
            "truncated": truncated,
        })
    } else {
        let matrix: Vec<Vec<f64>> = (0..compared.len())
            .map(|i| (0..compared.len()).map(|j| similarity(i, j)).collect())
            .collect();
        let groups = cluster(&matrix, args.threshold);
        json!({
            "repository": name,
            "threshold": args.threshold,
            "compared": compared.len(),
            "groups": groups.iter().map(|group| {
                let mut members = group.clone();
                members.sort_by_key(|&i| compared[i].number);
                json!({
                    "pull_requests": members.into_iter().map(entry).collect::<Vec<_>>(),
                    "shared": group_terms(&group.iter().map(|&i| &vectors[i]).collect::<Vec<_>>()),
                })
            }).collect::<Vec<_>>(),
            "skipped": skipped,
            "truncated": truncated,
        })
    };
    crate::tools::read(&document, args.json, |document| Ok(render(document)))
}

fn reason(entry: &serde_json::Value) -> &str {
    entry["reason"].as_str().unwrap_or_default()
}

/// The repository's open pull requests at the head of their latest review,
/// newest first. An open pull request whose latest review names no commit is
/// kept with the reason, so it is reported rather than left out.
async fn open_pull_requests(api: &Api, repository: uuid::Uuid) -> anyhow::Result<Listing> {
    let mut listing = Listing::default();
    let mut seen = std::collections::HashSet::new();
    let mut cursor: Option<String> = None;
    for _ in 0..MAX_PAGES {
        let page: Page = serde_json::from_value(
            api.pull_request_reviews_page(repository, cursor.as_deref())
                .await?,
        )?;
        for row in page.items {
            let Some(number) = row.pull_request_number else {
                continue;
            };
            if row.pull_request_state.as_deref() != Some("OPEN") || !seen.insert(number) {
                continue;
            }
            let title = row.pull_request_title.unwrap_or_default();
            match row.head_commit_sha.as_deref().map(git::commit_sha) {
                Some(Ok(head)) => listing.open.push(Open {
                    number,
                    title,
                    head,
                    provider: row.source_provider,
                }),
                Some(Err(_)) => listing.unusable.push(json!({
                    "number": number,
                    "title": title,
                    "reason": format!("its latest review's head {:?} is not a commit", row.head_commit_sha.unwrap_or_default()),
                })),
                None => listing.unusable.push(json!({
                    "number": number,
                    "title": title,
                    "reason": "its latest review records no head commit",
                })),
            }
        }
        match page.next_cursor {
            Some(next) if Some(&next) != cursor.as_ref() => cursor = Some(next),
            _ => return Ok(listing),
        }
    }
    listing.truncated = true;
    Ok(listing)
}

/// The ref a provider keeps each pull request's head under.
fn head_ref(pr: &Open) -> Option<String> {
    match pr.provider.as_deref() {
        Some("github") => Some(format!("refs/pull/{}/head", pr.number)),
        Some("gitlab") => Some(format!("refs/merge-requests/{}/head", pr.number)),
        _ => None,
    }
}

/// The pull request's change against its merge-base with `default`, the
/// remote's default branch, or why it cannot be compared.
async fn diff(
    dir: &Path,
    default: &str,
    pr: &Open,
    fetch_error: Option<&str>,
) -> Result<git::LocalChanges, String> {
    if !git::has_commit(dir, &pr.head).await {
        return Err(fetch_error.map_or_else(
            || format!("head commit {} is not in this checkout", pr.head),
            |error| format!("head commit {} could not be fetched: {error}", pr.head),
        ));
    }
    let base = git::merge_base_of(dir, &pr.head, default)
        .await
        .map_err(|error| error.to_string())?;
    git::range_changes_excluding(dir, &base, &pr.head, EXCLUDED)
        .await
        .map_err(|error| match error {
            git::GitError::TooLarge(mib) => format!(
                "its diff outside tests and generated files is {mib} MiB; this command reads up to 5 MiB"
            ),
            git::GitError::TooManyFiles(files) => format!(
                "its diff outside tests and generated files changes {files} files; this command reads up to 3,000"
            ),
            error => error.to_string(),
        })
}

/// Lowercased words of every identifier, and each multi-word identifier
/// joined, so `iter_items` and `iterItems` match.
pub(crate) fn words(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut identifier = String::new();
    for c in text.chars().chain([' ']) {
        if c.is_ascii_alphabetic() || c == '_' || (c.is_ascii_digit() && !identifier.is_empty()) {
            identifier.push(c);
        } else if !identifier.is_empty() {
            split(&identifier, &mut out);
            identifier.clear();
        }
    }
    out
}

fn split(identifier: &str, out: &mut Vec<String>) {
    let chars: Vec<char> = identifier.chars().collect();
    let mut parts = Vec::new();
    let mut part = String::new();
    for (i, &c) in chars.iter().enumerate() {
        let previous = i.checked_sub(1).map(|p| chars[p]);
        let next = chars.get(i + 1).copied();
        // `camelCase`, `HTTPServer` and `snake_case` each split into words.
        let boundary = c == '_'
            || (c.is_ascii_uppercase()
                && previous.is_some_and(|p| {
                    p.is_ascii_lowercase()
                        || p.is_ascii_digit()
                        || (p.is_ascii_uppercase() && next.is_some_and(|n| n.is_ascii_lowercase()))
                }));
        if boundary && !part.is_empty() {
            parts.push(std::mem::take(&mut part));
        }
        if c != '_' {
            part.push(c.to_ascii_lowercase());
        }
    }
    parts.push(part);
    let parts: Vec<String> = parts
        .into_iter()
        .filter(|word| word.len() > 2 && !STOP.contains(&word.as_str()))
        .map(|word| match word.strip_suffix('s') {
            Some(stem) if word.len() > 4 && !word.ends_with("ss") => stem.to_owned(),
            _ => word,
        })
        .collect();
    if parts.len() > 1 {
        let joined = parts.concat();
        out.extend(parts);
        out.push(joined);
    } else {
        out.extend(parts);
    }
}

/// Paths left out of every diff, as Git glob pathspecs: tests, lockfiles,
/// snapshots and build output say how a change is checked or built, not what
/// it changes. Git leaves them out before reading the patch, so they count
/// toward neither its size nor its file count.
const EXCLUDED: &[&str] = &[
    "**/test/**",
    "**/tests/**",
    "**/__tests__/**",
    "**/spec/**",
    "**/dist/**",
    "**/build/**",
    "**/vendor/**",
    "**/node_modules/**",
    "**/test_*",
    "**/test_*/**",
    "**/*.test.*",
    "**/*_test.*",
    "**/*-test.*",
    "**/*.spec.*",
    "**/*_spec.*",
    "**/*-spec.*",
    "**/*.min.*",
    "**/*.lock",
    "**/*-lock.json",
    "**/*-lock.yaml",
    "**/*.snap",
];

/// Weighted term counts: the title (×3), and from each changed file, its
/// path, the functions the diff touches (×2) and the lines it adds.
fn terms(title: &str, changes: &git::LocalChanges) -> HashMap<String, f64> {
    let mut counts = HashMap::new();
    let mut add = |text: &str, weight: f64| {
        for word in words(text) {
            *counts.entry(word).or_insert(0.0) += weight;
        }
    };
    add(title, 3.0);
    let mut paths = changes.paths.iter();
    for line in changes.patch.lines() {
        if line.starts_with("diff --git ") {
            if let Some(path) = paths
                .next()
                .and_then(|paths| paths.new.as_deref().or(paths.old.as_deref()))
            {
                add(path, 1.0);
            }
        } else if let Some(context) = line
            .strip_prefix("@@")
            .and_then(|hunk| hunk.split_once("@@"))
        {
            add(context.1, 2.0);
        } else if line.starts_with('+') && !line.starts_with("+++") {
            add(line, 1.0);
        }
    }
    counts
}

/// Unit TF-IDF vectors, with sublinear term frequency. The `N + 1` keeps a
/// term every pull request has above zero, so two open pull requests that
/// make the same change still match.
pub(crate) fn vectors(documents: &[HashMap<String, f64>]) -> Vec<Vector> {
    let mut frequency: HashMap<&str, f64> = HashMap::new();
    for document in documents {
        for word in document.keys() {
            *frequency.entry(word).or_insert(0.0) += 1.0;
        }
    }
    let total = documents.len() as f64 + 1.0;
    documents
        .iter()
        .map(|document| {
            let mut vector: Vector = document
                .iter()
                .map(|(word, &count)| {
                    let weight = (1.0 + count.ln()) * (total / frequency[word.as_str()]).ln();
                    (word.clone(), weight)
                })
                .collect();
            let norm = vector
                .values()
                .fold(0.0, |sum: f64, x| x.mul_add(*x, sum))
                .sqrt();
            if norm > 0.0 {
                for weight in vector.values_mut() {
                    *weight /= norm;
                }
            }
            vector
        })
        .collect()
}

/// What a change adds and removes in each file, without hunk positions or
/// blob IDs, so the same change made on different bases compares equal.
fn fingerprint(changes: &git::LocalChanges) -> String {
    let mut out = String::new();
    let mut paths = changes.paths.iter();
    for line in changes.patch.lines() {
        if line.starts_with("diff --git ") {
            let path = paths
                .next()
                .and_then(|paths| paths.new.as_deref().or(paths.old.as_deref()));
            out.push_str(path.unwrap_or_default());
            out.push('\n');
        } else if (line.starts_with('+') && !line.starts_with("+++"))
            || (line.starts_with('-') && !line.starts_with("---"))
        {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// How alike two compared pull requests are: identical changes are alike
/// whatever their titles say, and the rest are compared by their terms.
fn pair(vectors: &[Vector], fingerprints: &[String], i: usize, j: usize) -> f64 {
    if i != j && !fingerprints[i].is_empty() && fingerprints[i] == fingerprints[j] {
        1.0
    } else {
        cosine(&vectors[i], &vectors[j])
    }
}

pub(crate) fn cosine(a: &Vector, b: &Vector) -> f64 {
    let (small, large) = if a.len() < b.len() { (a, b) } else { (b, a) };
    small.iter().fold(0.0, |sum, (word, x)| {
        large.get(word).map_or(sum, |y| x.mul_add(*y, sum))
    })
}

/// The terms that add most to two vectors' similarity.
fn shared(a: &Vector, b: &Vector) -> Vec<String> {
    top(a
        .iter()
        .filter_map(|(word, x)| b.get(word).map(|y| (word, x * y))))
}

/// The terms at least two members of a group share, ranked by what they add
/// to the members' pairwise similarity.
fn group_terms(group: &[&Vector]) -> Vec<String> {
    let mut sums: HashMap<&String, (f64, f64, usize)> = HashMap::new();
    for vector in group {
        for (word, &x) in *vector {
            let (sum, squares, count) = sums.entry(word).or_insert((0.0, 0.0, 0));
            *sum += x;
            *squares = x.mul_add(x, *squares);
            *count += 1;
        }
    }
    top(sums
        .into_iter()
        .filter(|(_, (_, _, count))| *count > 1)
        .map(|(word, (sum, squares, _))| (word, sum.mul_add(sum, -squares) / 2.0)))
}

/// The highest-scoring terms, ties broken by the term so output is stable.
fn top<'a>(scores: impl Iterator<Item = (&'a String, f64)>) -> Vec<String> {
    let mut scores: Vec<_> = scores.collect();
    scores.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    scores
        .into_iter()
        .take(SHARED_TERMS)
        .map(|(word, _)| word.clone())
        .collect()
}

/// Average-linkage clustering: merge the two most similar groups while their
/// members average at least `threshold`. Groups of one are left out.
pub(crate) fn cluster(similarity: &[Vec<f64>], threshold: f64) -> Vec<Vec<usize>> {
    let mut groups: Vec<Vec<usize>> = (0..similarity.len()).map(|i| vec![i]).collect();
    loop {
        let mut best: Option<(usize, usize, f64)> = None;
        for a in 0..groups.len() {
            for b in a + 1..groups.len() {
                let total: f64 = groups[a]
                    .iter()
                    .flat_map(|&x| groups[b].iter().map(move |&y| similarity[x][y]))
                    .sum();
                let average = total / (groups[a].len() * groups[b].len()) as f64;
                if average >= threshold && best.is_none_or(|(_, _, score)| average > score) {
                    best = Some((a, b, average));
                }
            }
        }
        let Some((a, b, _)) = best else {
            groups.retain(|group| group.len() > 1);
            for group in &mut groups {
                group.sort_unstable();
            }
            groups.sort_by(|x, y| y.len().cmp(&x.len()).then(x[0].cmp(&y[0])));
            return groups;
        };
        let merged = groups.remove(b);
        groups[a].extend(merged);
    }
}

/// The terminal form of the document.
fn render(document: &serde_json::Value) -> Vec<String> {
    let number = |entry: &serde_json::Value| entry["number"].as_u64().unwrap_or_default();
    let title = |entry: &serde_json::Value| one_line(entry["title"].as_str().unwrap_or_default());
    let mut out = Vec::new();
    if let Some(pr) = document.get("pull_request") {
        let overlaps = document["overlaps"]
            .as_array()
            .map_or(&[][..], Vec::as_slice);
        if overlaps.is_empty() {
            out.push(format!(
                "#{} overlaps no open pull request at threshold {}.",
                number(pr),
                document["threshold"]
            ));
        } else {
            out.push(format!("#{} {}", number(pr), title(pr)));
            out.push(format!(
                "overlaps {} open pull request{}:",
                overlaps.len(),
                if overlaps.len() == 1 { "" } else { "s" }
            ));
            for hit in overlaps {
                out.push(format!("  #{} {}", number(hit), title(hit)));
                out.push(format!(
                    "      similarity {:.2}; shared: {}",
                    hit["similarity"].as_f64().unwrap_or_default(),
                    terms_line(&hit["shared"])
                ));
            }
        }
    } else {
        let groups = document["groups"].as_array().map_or(&[][..], Vec::as_slice);
        let covered: usize = groups
            .iter()
            .map(|group| group["pull_requests"].as_array().map_or(0, Vec::len))
            .sum();
        let groups_cover = if groups.len() == 1 {
            "1 overlap group covers".to_owned()
        } else {
            format!("{} overlap groups cover", groups.len())
        };
        out.push(format!(
            "{} open pull requests compared; {groups_cover} {covered} of them (threshold {}).",
            document["compared"], document["threshold"]
        ));
        for group in groups {
            let members = group["pull_requests"]
                .as_array()
                .map_or(&[][..], Vec::as_slice);
            out.push(String::new());
            out.push(format!(
                "{} pull requests; shared: {}",
                members.len(),
                terms_line(&group["shared"])
            ));
            for member in members {
                out.push(format!("  #{} {}", number(member), title(member)));
            }
        }
    }
    let skipped = document["skipped"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    if !skipped.is_empty() {
        out.push(String::new());
        for entry in skipped {
            out.push(format!(
                "Skipped #{}: {}",
                number(entry),
                one_line(entry["reason"].as_str().unwrap_or_default())
            ));
        }
    }
    if document["truncated"].as_bool() == Some(true) {
        out.push(format!(
            "Compared the {} most recently reviewed pull requests; older ones were not read.",
            MAX_PAGES * 50
        ));
    }
    out
}

fn terms_line(terms: &serde_json::Value) -> String {
    terms
        .as_array()
        .map(|terms| {
            terms
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(one_line)
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vector(entries: &[(&str, f64)]) -> Vector {
        entries
            .iter()
            .map(|&(word, weight)| (word.to_owned(), weight))
            .collect()
    }

    fn document(text: &str) -> HashMap<String, f64> {
        let mut counts = HashMap::new();
        for word in words(text) {
            *counts.entry(word).or_insert(0.0) += 1.0;
        }
        counts
    }

    #[test]
    fn identifiers_match_across_camel_case_and_snake_case() {
        assert!(words("iterPullRequestReviews").contains(&"iterpullrequestreview".to_owned()));
        assert!(words("iter_pull_request_reviews").contains(&"iterpullrequestreview".to_owned()));
        assert_eq!(words("HTTPServer"), ["http", "server", "httpserver"]);
        assert_eq!(words("const x = new Map()"), ["map"]);
        assert_eq!(words("2fa abc12 classes"), ["abc12", "classe"]);
    }

    #[tokio::test]
    async fn git_leaves_tests_lockfiles_and_build_output_out_of_the_diff() {
        let dir = tempfile::tempdir().unwrap();
        let git = |args: &[&str]| {
            let output = std::process::Command::new("git")
                .args([
                    "-c",
                    "user.name=t",
                    "-c",
                    "user.email=t@t.test",
                    "-c",
                    "commit.gpgsign=false",
                ])
                .args(args)
                .current_dir(dir.path())
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8(output.stdout).unwrap().trim().to_owned()
        };
        let write = |path: &str, text: &str| {
            let path = dir.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        };
        git(&["init", "--quiet"]);
        write("README.md", "app\n");
        git(&["add", "--all"]);
        git(&["commit", "--quiet", "-m", "base"]);
        let base = git(&["rev-parse", "HEAD"]);
        let kept = [
            "README.md",
            "docs/build.md",
            "src/contest/mod.rs",
            "src/lib.rs",
            "src/testing.rs",
        ];
        let left_out = [
            "Cargo.lock",
            "build/out.js",
            "dist/index.js",
            "node_modules/a/index.js",
            "package-lock.json",
            "pkg/foo_test.go",
            "pnpm-lock.yaml",
            "spec/a_spec.rb",
            "src/__tests__/a.ts",
            "test/a.js",
            "test_client.py",
            "test_utils/helper.py",
            "tests/http.rs",
            "ui/__snapshots__/x.snap",
            "vendor/lib/x.c",
            "web/app.min.js",
            "web/app.test.mjs",
        ];
        for path in kept.iter().chain(&left_out) {
            write(path, "changed\n");
        }
        // Alone, this lockfile would be over the 5 MiB patch limit.
        write("yarn.lock", &"x".repeat(6 << 20));
        git(&["add", "--all"]);
        git(&["commit", "--quiet", "-m", "head"]);
        let head = git(&["rev-parse", "HEAD"]);
        let changes = git::range_changes_excluding(dir.path(), &base, &head, EXCLUDED)
            .await
            .unwrap();
        let mut paths: Vec<String> = changes
            .paths
            .iter()
            .filter_map(|paths| paths.new.clone())
            .collect();
        paths.sort();
        assert_eq!(paths, kept);
    }

    #[test]
    fn the_same_change_groups_and_an_unrelated_one_does_not() {
        let documents = [
            document(
                "Let callers cancel waitForReview with an AbortSignal signal.throwIfAborted addEventListener abort",
            ),
            document(
                "Abort a review wait waitForReview options.abortSignal aborted addEventListener abort",
            ),
            document(
                "Bound coverage file reads by the upload budget encodedSize report RangeError",
            ),
            document("Retry uploads of coverage reports uploadReport attempt retries"),
        ];
        let vectors = vectors(&documents);
        let similarity: Vec<Vec<f64>> = vectors
            .iter()
            .map(|a| vectors.iter().map(|b| cosine(a, b)).collect())
            .collect();
        assert_eq!(cluster(&similarity, 0.3), [[0, 1]]);
        assert!(
            similarity[0][1] > 2.0 * similarity[0][2].max(similarity[2][3]),
            "{similarity:?}"
        );
    }

    #[test]
    fn two_open_pull_requests_that_make_the_same_change_still_match() {
        let same = document("Abort a review wait with an AbortSignal");
        let vectors = vectors(&[same.clone(), same]);
        assert!(cosine(&vectors[0], &vectors[1]) > 0.99);
    }

    #[test]
    fn the_same_change_on_different_bases_matches_whatever_the_titles() {
        let change = |hunk: &str, index: &str| git::LocalChanges {
            base_commit_sha: String::new(),
            patch: format!(
                "diff --git a/src/a.rs b/src/a.rs\nindex {index}\n--- a/src/a.rs\n+++ b/src/a.rs\n{hunk}\n-old();\n+cap(report);\n"
            ),
            paths: vec![git::PatchPaths {
                old: Some("src/a.rs".to_owned()),
                new: Some("src/a.rs".to_owned()),
            }],
        };
        let a = fingerprint(&change(
            "@@ -3,1 +3,1 @@ fn upload()",
            "1111111..2222222 100644",
        ));
        let b = fingerprint(&change(
            "@@ -9,1 +9,1 @@ fn upload()",
            "3333333..4444444 100644",
        ));
        assert_eq!(a, b);
        let other = vector(&[("other", 1.0)]);
        let titles = [vector(&[("bound", 1.0)]), vector(&[("cap", 1.0)]), other];
        let fingerprints = [a, b, "src/b.rs\n+else();\n".to_owned()];
        assert!((pair(&titles, &fingerprints, 0, 1) - 1.0).abs() < f64::EPSILON);
        assert!(pair(&titles, &fingerprints, 0, 2).abs() < f64::EPSILON);
        let empty = [String::new(), String::new(), String::new()];
        assert!(pair(&titles, &empty, 0, 1).abs() < f64::EPSILON);
    }

    #[test]
    fn group_terms_are_ones_at_least_two_members_share() {
        let a = vector(&[("only", 0.99), ("cursor", 0.1)]);
        let b = vector(&[("cursor", 0.1), ("page", 0.2)]);
        let c = vector(&[("page", 0.3)]);
        assert_eq!(group_terms(&[&a, &b, &c]), ["page", "cursor"]);
    }

    #[test]
    fn clusters_merge_by_average_similarity_and_sort_by_size() {
        let similarity = [
            vec![1.0, 0.9, 0.0, 0.0],
            vec![0.9, 1.0, 0.0, 0.0],
            vec![0.0, 0.0, 1.0, 0.0],
            vec![0.0, 0.0, 0.0, 1.0],
        ];
        assert_eq!(cluster(&similarity, 0.3), [[0, 1]]);
        assert!(cluster(&similarity, 0.95).is_empty());
    }

    #[test]
    fn terminal_text_is_one_line_per_title() {
        let lines = render(&json!({
            "repository": "acme/api", "threshold": 0.3, "compared": 2,
            "groups": [{"pull_requests": [
                {"number": 1, "title": "Abort\n\u{1b}[2J"}, {"number": 2, "title": "Cancel"}
            ], "shared": ["abort"]}],
            "skipped": [{"number": 3, "title": "x", "reason": "head commit a is not in this checkout"}],
            "truncated": false,
        }));
        assert!(
            lines
                .iter()
                .all(|line| !line.contains('\n') && !line.contains('\u{1b}')),
            "{lines:?}"
        );
        assert_eq!(
            lines[0],
            "2 open pull requests compared; 1 overlap group covers 2 of them (threshold 0.3)."
        );
        assert_eq!(
            lines.last().unwrap(),
            "Skipped #3: head commit a is not in this checkout"
        );
    }
}
