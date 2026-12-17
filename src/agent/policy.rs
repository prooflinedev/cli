//! The managed settings Claude Code applies on this device. An administrator
//! can deliver them through an MDM service or Group Policy as well as in
//! files, and Claude Code ranks the documents it finds:
//! <https://code.claude.com/docs/en/managed-settings#how-claude-code-combines-managed-sources>.
//! These are the rules of Claude Code 2.1.345 and later.

use std::io::{self, Read as _};
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use super::ServerRule;

const ALLOWED: &str = "allowedMcpServers";
const DENIED: &str = "deniedMcpServers";
/// Says whether ranked documents combine.
const BEHAVIOR: &str = "managedSourcesBehavior";
const LOCK: &str = "allowManagedMcpServersOnly";
const HELPER: &str = "policyHelper";
const PLUGINS_ONLY: &str = "strictPluginOnlyCustomization";
/// A document with only these keys sets no policy, so a lower one applies.
const CONTROL_KEYS: [&str; 2] = [BEHAVIOR, "wslInheritsWindowsSettings"];
/// No limit is documented for a settings document. This one keeps an endless
/// file from holding the check: four bytes for each of the 1,000,000
/// characters that Claude Code's policy template for Windows accepts.
const LARGEST: u64 = 4_000_000;

/// Precedes the path of an absent settings file where an administrator can
/// also deliver settings without one.
const NOT_DELIVERED: &str = if cfg!(target_os = "macos") {
    "No com.anthropic.claudecode profile is in /Library/Managed Preferences, and "
} else if cfg!(windows) {
    r"No policy applies from HKLM or HKCU SOFTWARE\Policies\ClaudeCode, and "
} else {
    ""
};

/// Claude Code enforces an allowlist that is not a list as an empty one, which
/// is for the administrator to fix.
pub(super) const NOT_A_LIST: &str = "allowedMcpServers is not a list of server rules, so Claude Code admits no server that users add";

// Why the documents on this device may not be the settings Claude Code
// applies, where its documentation does not settle the answer.
const HELPER_DECIDES: &str = "it names a policyHelper, whose output replaces the managed settings";
const UNRANKED: &str = "the user's profile and the device's both set policy, and Claude Code's documentation does not say how it combines them";
pub(super) const CLASHED: &str = "its files set allowedMcpServers or deniedMcpServers to a list in one and to a value that is not a list in another, and Claude Code's documentation does not say how it combines them";
#[cfg(any(target_os = "macos", test))]
const NESTED_TWICE: &str = "it sets a key under Settings and beside it to different values";
#[cfg(any(target_os = "macos", test))]
const NESTED_UNREAD: &str = "its Settings entry is not a dictionary";

/// One managed settings document.
struct Document {
    location: String,
    /// False for the one document a user can write. It never joins an
    /// administrator's.
    administrator: bool,
    settings: Map<String, Value>,
    /// Why Claude Code may apply other settings than these.
    doubt: Option<&'static str>,
    /// The server lists that two settings files set to a list and to a value
    /// that is not one.
    clashed: Vec<&'static str>,
}

/// A document that is not a JSON object or could not be read, which is for the
/// administrator to fix. The reason never quotes the document, since it may
/// hold other private settings.
#[derive(Debug, Clone)]
pub(super) struct Unreadable {
    pub(super) location: String,
    pub(super) reason: String,
}

impl Unreadable {
    fn malformed(location: &str) -> Self {
        Self {
            location: location.to_owned(),
            reason: "not a JSON object".to_owned(),
        }
    }
}

/// The server lists in force, each with the location of its document.
pub(super) struct Lists<'a> {
    /// The document that applies when no list decides.
    pub(super) location: &'a str,
    /// A document, and why the lists may not be the ones Claude Code applies.
    pub(super) doubt: Option<(&'a str, &'static str)>,
    /// A document that lets Claude Code start only the MCP servers that
    /// plugins or the organization provide.
    pub(super) plugins_only: Option<&'a str>,
    /// The allowlist in force, with no rules when its value is not a list,
    /// and whether two settings files set it differently.
    pub(super) allowed: Option<(&'a str, Option<Vec<ServerRule>>, bool)>,
    pub(super) denied: Vec<(&'a str, Vec<ServerRule>, bool)>,
}

/// The managed settings documents on one device, highest rank first.
pub(crate) struct ManagedSettings {
    file: PathBuf,
    documents: Result<Vec<Document>, Unreadable>,
}

impl ManagedSettings {
    pub(crate) fn on_this_device() -> Self {
        let file = super::managed_settings_path();
        Self {
            file: file.to_owned(),
            documents: on_device(file),
        }
    }

    /// Only the settings files, so a test never reads the host's own policy.
    #[cfg(test)]
    pub(crate) fn in_files(file: &Path) -> Self {
        Self {
            file: file.to_owned(),
            documents: files(file).map(|files| ranked(Vec::new(), files, Ok(None))),
        }
    }

    /// The start of "… is absent" when this device has no document.
    pub(super) fn missing(&self) -> String {
        format!("{NOT_DELIVERED}{}", self.file.display())
    }

    /// By default the highest-ranked document that sets policy supplies the
    /// allowlist, and the ones below it are ignored. Under `merge`, or when any
    /// document turns on `allowManagedMcpServersOnly`, the first document with
    /// an allowlist supplies it. A denylist counts in every document.
    pub(super) fn lists(&self) -> Result<Option<Lists<'_>>, Unreadable> {
        let documents = self.documents.as_ref().map_err(Clone::clone)?;
        let Some(applied) = documents
            .iter()
            .find(|document| document.sets_policy())
            .or_else(|| documents.first())
        else {
            return Ok(None);
        };
        let peers = || {
            documents
                .iter()
                .filter(|document| document.administrator == applied.administrator)
        };
        let merged = peers()
            .find(|document| document.sets_policy() || document.value(BEHAVIOR).is_some())
            .is_some_and(|document| document.value(BEHAVIOR) == Some(&Value::from("merge")));
        let locked = peers().any(Document::locks);
        let allowing = if merged || locked {
            peers().find(|document| document.value(ALLOWED).is_some())
        } else {
            Some(applied)
        };
        // Claude Code runs a helper only for the administrator source it
        // selects, and a helper is a program at a path.
        let helper = applied.administrator
            && applied
                .value(HELPER)
                .and_then(|helper| helper.get("path"))
                .is_some_and(Value::is_string);
        let doubt = peers()
            .find_map(|document| Some((document.location.as_str(), document.doubt?)))
            .or_else(|| helper.then_some((applied.location.as_str(), HELPER_DECIDES)));
        // A lock, so under `merge` the strictest value any document sets applies.
        let plugins_only = if merged {
            peers().find(|document| document.plugins_only())
        } else {
            Some(applied).filter(|document| document.plugins_only())
        };
        let mut denied = Vec::new();
        for document in peers() {
            // Claude Code drops a denylist that is not a list.
            if let Some(Some(rules)) = document.rules(DENIED) {
                denied.push((
                    document.location.as_str(),
                    rules,
                    document.clashed.contains(&DENIED),
                ));
            }
        }
        Ok(Some(Lists {
            location: &applied.location,
            doubt,
            plugins_only: plugins_only.map(|document| document.location.as_str()),
            allowed: allowing.and_then(|document| {
                Some((
                    document.location.as_str(),
                    document.rules(ALLOWED)?,
                    document.clashed.contains(&ALLOWED),
                ))
            }),
            denied,
        }))
    }
}

impl Document {
    fn parse(location: String, json: &[u8]) -> Result<Self, Unreadable> {
        match serde_json::from_slice(json) {
            Ok(settings) => Ok(Self {
                location,
                administrator: true,
                settings,
                doubt: None,
                clashed: Vec::new(),
            }),
            Err(_) => Err(Unreadable::malformed(&location)),
        }
    }

    /// A `null` leaves its key unset.
    fn value(&self, key: &str) -> Option<&Value> {
        self.settings.get(key).filter(|value| !value.is_null())
    }

    fn sets_policy(&self) -> bool {
        self.settings
            .iter()
            .any(|(key, value)| !value.is_null() && !CONTROL_KEYS.contains(&key.as_str()))
    }

    /// Claude Code reads a quoted Boolean as that Boolean, and a lock it
    /// cannot read as on.
    fn locks(&self) -> bool {
        self.value(LOCK)
            .is_some_and(|lock| !matches!(lock, Value::Bool(false)) && lock != "false")
    }

    /// Whether Claude Code starts only the MCP servers that plugins or the
    /// organization provide: `true`, a list that names `mcp`, or a value it
    /// cannot read, which it treats as `true`.
    fn plugins_only(&self) -> bool {
        match self.value(PLUGINS_ONLY) {
            None | Some(Value::Bool(false)) => false,
            Some(Value::Array(surfaces)) => surfaces.iter().any(|surface| surface == "mcp"),
            Some(_) => true,
        }
    }

    /// The rules of a server list: `None` when the document leaves it unset,
    /// and `Some(None)` when its value is not a list. Claude Code strips an
    /// entry that is not a rule and enforces the rest.
    fn rules(&self, key: &str) -> Option<Option<Vec<ServerRule>>> {
        let entries = self.value(key)?.as_array();
        Some(entries.map(|entries| entries.iter().filter_map(ServerRule::parse).collect()))
    }
}

/// Claude Code's order: what MDM or Group Policy delivers, the settings files,
/// then the one policy a user can write, which it starts without when it
/// cannot read it.
fn ranked(
    mut mdm: Vec<Document>,
    files: Option<Document>,
    user: Result<Option<Document>, Unreadable>,
) -> Vec<Document> {
    if mdm.iter().filter(|document| document.sets_policy()).count() > 1 {
        // macOS can hold a profile for the user and one for the device, and
        // nothing published says whether Claude Code reads both or in which
        // order.
        for document in &mut mdm {
            document.doubt = document.doubt.or(Some(UNRANKED));
        }
    }
    let user = user.unwrap_or_default().map(|document| Document {
        administrator: false,
        ..document
    });
    mdm.into_iter().chain(files).chain(user).collect()
}

/// A configuration profile can hold settings under a `Settings` key as well as
/// beside it, and Claude Code applies both, apart from two keys it ignores
/// there. Nothing published says which value wins where the two places
/// differ, or how it reads anything but a dictionary there.
#[cfg(any(target_os = "macos", test))]
fn unnested(mut document: Document) -> Document {
    /// The keys the decision reads. Another key that differs changes nothing.
    const DECIDING: [&str; 6] = [ALLOWED, DENIED, LOCK, BEHAVIOR, HELPER, PLUGINS_ONLY];
    /// Ignored under `Settings` since Claude Code 2.1.345.
    const IGNORED: [&str; 2] = ["cleanupPeriodDays", "desktopSessionCleanupPeriodDays"];
    match document.settings.remove("Settings") {
        None | Some(Value::Null) => {}
        Some(Value::Object(nested)) => {
            let applied = nested
                .into_iter()
                .filter(|(key, _)| !IGNORED.contains(&key.as_str()));
            for (key, value) in applied {
                if document.value(&key).is_none_or(|beside| *beside == value) {
                    document.settings.insert(key, value);
                } else if DECIDING.contains(&key.as_str()) {
                    document.doubt = Some(NESTED_TWICE);
                }
            }
        }
        Some(_) => document.doubt = Some(NESTED_UNREAD),
    }
    document
}

/// Where macOS keeps the profile for `user`, when that names one folder, and
/// the one for the device.
#[cfg(any(target_os = "macos", test))]
fn profiles(managed: &Path, user: Option<&std::ffi::OsStr>) -> Vec<PathBuf> {
    const PREFERENCES: &str = "com.anthropic.claudecode.plist";
    let own = user.map(Path::new).filter(|user| {
        let mut folders = user.components();
        matches!(
            (folders.next(), folders.next()),
            (Some(std::path::Component::Normal(_)), None)
        )
    });
    own.map(|user| managed.join(user).join(PREFERENCES))
        .into_iter()
        .chain([managed.join(PREFERENCES)])
        .collect()
}

#[cfg(target_os = "macos")]
fn on_device(file: &Path) -> Result<Vec<Document>, Unreadable> {
    let user = std::env::var_os("USER");
    let mut delivered = Vec::new();
    for path in profiles(Path::new("/Library/Managed Preferences"), user.as_deref()) {
        delivered.extend(profile(&path)?);
    }
    Ok(ranked(delivered, files(file)?, Ok(None)))
}

/// Claude Code reads a profile through `plutil` too, so both accept the same
/// ones.
#[cfg(target_os = "macos")]
fn profile(path: &Path) -> Result<Option<Document>, Unreadable> {
    let location = path.display().to_string();
    let refused = |reason: String| Unreadable {
        location: location.clone(),
        reason,
    };
    if !found(path).map_err(&refused)? {
        return Ok(None);
    }
    let converted = std::process::Command::new("/usr/bin/plutil")
        .args(["-convert", "json", "-o", "-", "--"])
        .arg(path)
        .output()
        .map_err(|error| refused(format!("could not run plutil: {error}")))?;
    if !converted.status.success() {
        return Err(refused("plutil could not convert it to JSON".to_owned()));
    }
    Document::parse(location, &converted.stdout).map(|document| Some(unnested(document)))
}

#[cfg(windows)]
fn on_device(file: &Path) -> Result<Vec<Document>, Unreadable> {
    use windows_registry::{CURRENT_USER, LOCAL_MACHINE};
    const KEY: &str = r"SOFTWARE\Policies\ClaudeCode";
    let machine = registry(LOCAL_MACHINE, "HKLM", KEY)?;
    Ok(ranked(
        machine.into_iter().collect(),
        files(file)?,
        registry(CURRENT_USER, "HKCU", KEY),
    ))
}

/// The JSON in the `Settings` value of `key`.
#[cfg(windows)]
fn registry(
    hive: &windows_registry::Key,
    name: &str,
    key: &str,
) -> Result<Option<Document>, Unreadable> {
    /// `ERROR_FILE_NOT_FOUND`, for an absent key and an absent value alike.
    const ABSENT: i32 = 0x8007_0002_u32.cast_signed();
    let location = format!(r"{name}\{key}");
    match hive.open(key).and_then(|key| key.get_string("Settings")) {
        Ok(json) => Document::parse(location, json.as_bytes()).map(Some),
        Err(error) if error.code().0 == ABSENT => Ok(None),
        Err(error) => Err(Unreadable {
            location,
            reason: format!("could not read its Settings value: {error}"),
        }),
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
fn on_device(file: &Path) -> Result<Vec<Document>, Unreadable> {
    Ok(ranked(Vec::new(), files(file)?, Ok(None)))
}

/// `managed-settings.json` and the drop-ins beside it, which Claude Code
/// reads as one document.
fn files(path: &Path) -> Result<Option<Document>, Unreadable> {
    let directory = path.with_extension("d");
    let mut documents = Vec::from_iter(read(path)?);
    let together = if documents.is_empty() {
        directory.display().to_string()
    } else {
        format!("{} with managed-settings.d", path.display())
    };
    let drop_ins = drop_ins(&directory).map_err(|error| Unreadable {
        location: directory.display().to_string(),
        reason: error.to_string(),
    })?;
    for drop_in in drop_ins {
        // A drop-in can go away after the directory listed it.
        documents.extend(read(&drop_in)?);
    }
    Ok(documents.into_iter().reduce(|mut document, later| {
        let clashed = join(&mut document.settings, later.settings);
        document.clashed.extend(clashed);
        document.location.clone_from(&together);
        document
    }))
}

/// Lists join. Any other value replaces the one before it, which Claude Code
/// does key by key in nested blocks, where nothing decides about servers. A
/// later `null` leaves the earlier value, as it leaves a key unset in a
/// document: nothing published says what Claude Code does with one here.
/// Returns the server lists that one file set to a list and a later one to a
/// value that is not a list, where Claude Code keeps the earlier list only if
/// it checks each file before it combines them, and allowlists that a later
/// list replaced although the earlier value, enforced as empty, may still
/// count. The earlier list stays in the first case and the later list in the
/// second.
fn join(settings: &mut Map<String, Value>, later: Map<String, Value>) -> Vec<&'static str> {
    let mut clashed = Vec::new();
    for (key, value) in later {
        let list = [ALLOWED, DENIED].into_iter().find(|list| *list == key);
        match (settings.get_mut(&key), value) {
            (Some(_), Value::Null) => {}
            (Some(Value::Array(rules)), Value::Array(more)) => rules.extend(more),
            (Some(Value::Array(_)), _) if list.is_some() => clashed.extend(list),
            (Some(earlier), value @ Value::Array(_))
                if list == Some(ALLOWED) && !earlier.is_null() =>
            {
                clashed.push(ALLOWED);
                settings.insert(key, value);
            }
            (_, value) => {
                settings.insert(key, value);
            }
        }
    }
    clashed
}

fn read(path: &Path) -> Result<Option<Document>, Unreadable> {
    let location = path.display().to_string();
    let refused = |reason: String| Unreadable {
        location: location.clone(),
        reason,
    };
    if !found(path).map_err(&refused)? {
        return Ok(None);
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    // The file can change after the look at it, and must still not hold the
    // check.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(
        &mut options,
        rustix::fs::OFlags::NONBLOCK.bits() as i32,
    );
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(refused(error.to_string())),
    };
    let mut json = Vec::new();
    file.take(LARGEST)
        .read_to_end(&mut json)
        .map_err(|error| refused(error.to_string()))?;
    if json.is_empty() {
        // Claude Code reads an empty settings file as `{}`.
        json.extend_from_slice(b"{}");
    }
    Document::parse(location, &json).map(Some)
}

/// Whether `path` holds a settings document. A folder, a device, a FIFO or an
/// endless file is refused with the reason, so none can hold the check.
fn found(path: &Path) -> Result<bool, String> {
    match std::fs::metadata(path) {
        Ok(found) if !found.is_file() => Err("not a regular file".to_owned()),
        Ok(found) if found.len() > LARGEST => {
            Err("larger than the 4 MB this check reads".to_owned())
        }
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.to_string()),
    }
}

/// The visible `.json` files, in the order Claude Code merges them.
fn drop_ins(directory: &Path) -> io::Result<Vec<PathBuf>> {
    let entries = match std::fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut paths = entries
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<io::Result<Vec<_>>>()?;
    paths.retain(|path| {
        path.file_name()
            .map(|name| name.to_string_lossy())
            .is_some_and(|name| name.ends_with(".json") && !name.starts_with('.'))
    });
    paths.sort_unstable();
    Ok(paths)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::{ClaudeEntry, McpPolicy, Registration, claude_mcp_policy, warn_policy};
    use super::*;

    const PRIVATE: &str = "managed-settings-private-canary";

    fn document(location: &str, settings: &Value) -> Document {
        Document::parse(location.to_owned(), settings.to_string().as_bytes()).unwrap()
    }

    fn decided(documents: Vec<Document>) -> (String, McpPolicy) {
        let settings = ManagedSettings {
            file: PathBuf::new(),
            documents: Ok(documents),
        };
        claude_mcp_policy(&settings, None, Registration::User)
    }

    #[test]
    fn an_mdm_document_outranks_the_settings_file() {
        let proofline = json!([{"serverName": "proofline"}]);
        let other = json!([{"serverName": "github"}]);
        let blocked = McpPolicy::Blocks;
        for (mdm, file, location, policy) in [
            (
                json!({"allowedMcpServers": other}),
                json!({"allowedMcpServers": proofline}),
                "mdm",
                blocked("allowedMcpServers"),
            ),
            // An MDM document without an allowlist still hides the file's.
            (
                json!({"model": "chosen"}),
                json!({"allowedMcpServers": other}),
                "mdm",
                McpPolicy::Admits,
            ),
            // The lock in either document brings the file's allowlist back.
            (
                json!({"allowManagedMcpServersOnly": true}),
                json!({"allowedMcpServers": other}),
                "file",
                blocked("allowedMcpServers"),
            ),
            (
                json!({"model": "chosen"}),
                json!({"allowManagedMcpServersOnly": true, "allowedMcpServers": other}),
                "file",
                blocked("allowedMcpServers"),
            ),
            // So does a merge, which only the MDM document can ask for.
            (
                json!({"managedSourcesBehavior": "merge", "model": "chosen"}),
                json!({"allowedMcpServers": other}),
                "file",
                blocked("allowedMcpServers"),
            ),
            (
                json!({"model": "chosen"}),
                json!({"managedSourcesBehavior": "merge", "allowedMcpServers": other}),
                "mdm",
                McpPolicy::Admits,
            ),
            // A denylist counts in every administrator document.
            (
                json!({"allowedMcpServers": proofline}),
                json!({"deniedMcpServers": proofline}),
                "file",
                blocked("deniedMcpServers"),
            ),
            // A document that sets no policy leaves the decision to the next.
            (
                json!({"managedSourcesBehavior": "first-wins", "model": null}),
                json!({"allowedMcpServers": other}),
                "file",
                blocked("allowedMcpServers"),
            ),
            // Then the document that does apply is the one named.
            (
                json!({"wslInheritsWindowsSettings": true}),
                json!({"model": "chosen"}),
                "file",
                McpPolicy::Admits,
            ),
            // Under the lock or a merge the highest-ranked allowlist decides.
            (
                json!({"allowedMcpServers": proofline}),
                json!({"allowManagedMcpServersOnly": true, "allowedMcpServers": other}),
                "mdm",
                McpPolicy::Admits,
            ),
            (
                json!({"managedSourcesBehavior": "merge", "allowedMcpServers": other}),
                json!({"allowedMcpServers": proofline}),
                "mdm",
                blocked("allowedMcpServers"),
            ),
            // A lock reads as on unless it is false, quoted or not.
            (
                json!({"allowManagedMcpServersOnly": "true"}),
                json!({"allowedMcpServers": other}),
                "file",
                blocked("allowedMcpServers"),
            ),
            (
                json!({"allowManagedMcpServersOnly": 1}),
                json!({"allowedMcpServers": other}),
                "file",
                blocked("allowedMcpServers"),
            ),
            (
                json!({"allowManagedMcpServersOnly": false}),
                json!({"allowedMcpServers": other}),
                "mdm",
                McpPolicy::Admits,
            ),
            (
                json!({"allowManagedMcpServersOnly": "false"}),
                json!({"allowedMcpServers": other}),
                "mdm",
                McpPolicy::Admits,
            ),
            // A null list is unset, and its document still applies.
            (
                json!({"allowedMcpServers": null, "model": "chosen"}),
                json!({"allowedMcpServers": other}),
                "mdm",
                McpPolicy::Admits,
            ),
            // Every denylist is read, not only the first.
            (
                json!({"deniedMcpServers": other}),
                json!({"deniedMcpServers": proofline}),
                "file",
                blocked("deniedMcpServers"),
            ),
        ] {
            assert_eq!(
                decided(vec![document("mdm", &mdm), document("file", &file)]),
                (location.to_owned(), policy),
                "{mdm} over {file}"
            );
        }
        // A document with nothing but the merge key still turns merging on.
        let merging = [
            json!({"managedSourcesBehavior": "merge"}),
            json!({"model": "chosen"}),
            json!({"allowedMcpServers": other}),
        ];
        assert_eq!(
            decided(
                ["mdm", "file", "last"]
                    .into_iter()
                    .zip(&merging)
                    .map(|(location, settings)| document(location, settings))
                    .collect()
            ),
            ("last".to_owned(), blocked("allowedMcpServers"))
        );
    }

    #[test]
    fn a_command_rule_is_compared_in_the_document_that_supplies_the_allowlist() {
        let lock = json!({"allowManagedMcpServersOnly": true});
        let commands = json!({"allowedMcpServers": [{"serverCommand": ["/opt/proofline", "mcp"]}]});
        let decide = |entry: Option<&ClaudeEntry>| {
            let settings = ManagedSettings {
                file: PathBuf::new(),
                documents: Ok(vec![document("mdm", &lock), document("file", &commands)]),
            };
            claude_mcp_policy(&settings, entry, Registration::User)
        };
        let runs = |program: &str| ClaudeEntry::Present {
            command: Some(program.to_owned()),
            args: Some(vec!["mcp".to_owned()]),
            url: None,
            expands: false,
        };
        let at_file = |policy| ("file".to_owned(), policy);
        assert_eq!(
            decide(Some(&runs("/opt/proofline"))),
            at_file(McpPolicy::Admits)
        );
        assert_eq!(
            decide(Some(&runs("/usr/bin/proofline"))),
            at_file(McpPolicy::Blocks("allowedMcpServers"))
        );
        assert_eq!(decide(None), at_file(McpPolicy::Unverified));
    }

    #[test]
    fn a_url_rule_is_compared_in_the_document_that_supplies_the_allowlist() {
        let hosted = |url: &str, expands: bool| ClaudeEntry::Present {
            command: None,
            args: Some(Vec::new()),
            url: Some(url.to_owned()),
            expands,
        };
        let decide = |documents: Vec<Document>, entry: &ClaudeEntry, registration| {
            let settings = ManagedSettings {
                file: PathBuf::new(),
                documents: Ok(documents),
            };
            claude_mcp_policy(&settings, Some(entry), registration)
        };
        let allow = |url: &str| json!({"allowedMcpServers": [{"serverUrl": url}]});
        let at = |location: &str, policy| (location.to_owned(), policy);
        let proofline = hosted("https://proofline.sh/mcp", false);
        // The higher-ranked document's URL rules decide, whatever the file allows.
        let ranked = || {
            vec![
                document("mdm", &allow("https://other.example/*")),
                document("file", &allow("https://proofline.sh/*")),
            ]
        };
        assert_eq!(
            decide(ranked(), &proofline, Registration::User),
            at("mdm", McpPolicy::Blocks("allowedMcpServers"))
        );
        assert_eq!(
            decide(
                vec![document("mdm", &allow("https://proofline.sh/*"))],
                &proofline,
                Registration::Plugin
            ),
            at("mdm", McpPolicy::Admits)
        );
        // Once a URL rule exists, a name rule no longer admits a hosted server.
        let named = json!({"allowedMcpServers": [
            {"serverName": "proofline"},
            {"serverUrl": "https://other.example/*"}
        ]});
        assert_eq!(
            decide(
                vec![document("mdm", &named)],
                &proofline,
                Registration::User
            ),
            at("mdm", McpPolicy::Blocks("allowedMcpServers"))
        );
        // A denylist URL rule counts in every administrator document.
        let denied = vec![
            document("mdm", &json!({"model": "chosen"})),
            document(
                "file",
                &json!({"deniedMcpServers": [{"serverUrl": "https://proofline.sh/mcp"}]}),
            ),
        ];
        assert_eq!(
            decide(denied, &proofline, Registration::User),
            at("file", McpPolicy::Blocks("deniedMcpServers"))
        );
        // A managed entry skips the allowlist unless a value outside `env`
        // uses a variable.
        let other = || vec![document("mdm", &allow("https://other.example/*"))];
        assert_eq!(
            decide(other(), &proofline, Registration::Managed),
            at("mdm", McpPolicy::Admits)
        );
        assert_eq!(
            decide(
                other(),
                &hosted("https://proofline.sh/mcp", true),
                Registration::Managed
            ),
            at("mdm", McpPolicy::Blocks("allowedMcpServers"))
        );
        // A variable in the URL leaves the match unknown.
        assert_eq!(
            decide(
                other(),
                &hosted("${PROOFLINE_BASE_URL}/mcp", true),
                Registration::User
            ),
            at("mdm", McpPolicy::Unverified)
        );
    }

    #[test]
    fn a_policy_warning_keeps_text_direction_controls_out_of_the_terminal() {
        let deny = json!({"deniedMcpServers": [{"serverName": "proofline"}]});
        let settings = ManagedSettings {
            file: PathBuf::new(),
            documents: Ok(vec![document("10-\u{202e}nosj.json", &deny)]),
        };
        let mut diagnostics = Vec::new();
        warn_policy(
            &settings,
            &ClaudeEntry::Missing,
            Registration::User,
            &mut diagnostics,
        )
        .unwrap();
        let warning = String::from_utf8(diagnostics).unwrap();
        assert!(
            warning.contains("excludes the proofline server") && !warning.contains('\u{202e}'),
            "{warning}"
        );
    }

    #[test]
    fn an_entry_that_is_not_one_rule_is_stripped() {
        let proofline = json!({"serverName": "proofline"});
        let blocked = McpPolicy::Blocks;
        let at = |policy| ("file".to_owned(), policy);
        for (settings, policy) in [
            // An entry holds one of the three keys: two make it invalid, so it
            // matches nothing.
            (
                json!({"allowedMcpServers": [{"serverName": "proofline", "serverCommand": ["/opt/proofline", "mcp"]}]}),
                blocked("allowedMcpServers"),
            ),
            (
                json!({"allowedMcpServers": [{"serverName": "proofline", "serverUrl": "https://mcp.example"}]}),
                blocked("allowedMcpServers"),
            ),
            (
                json!({"deniedMcpServers": [{"serverName": "proofline", "serverCommand": ["npx"]}]}),
                McpPolicy::Admits,
            ),
            // Another key beside one rule leaves it a rule, as Claude Code
            // 2.1.348 showed on Linux, Windows and macOS.
            (
                json!({"deniedMcpServers": [{"serverName": "proofline", "comment": "approved"}]}),
                blocked("deniedMcpServers"),
            ),
            (
                json!({"allowedMcpServers": [{"serverName": "proofline", "comment": "approved"}]}),
                McpPolicy::Admits,
            ),
            // Entries of the wrong shape or type match nothing.
            (
                json!({"allowedMcpServers": [null, 5, "proofline", {}, {"serverName": 5}, {"serverCommand": "proofline"}]}),
                blocked("allowedMcpServers"),
            ),
            (
                json!({"deniedMcpServers": [null, 5, "proofline", {}, {"serverName": 5}, {"serverCommand": "proofline"}]}),
                McpPolicy::Admits,
            ),
            // The valid rules are enforced, here a name list that admits.
            (
                json!({"allowedMcpServers": [null, 5, "proofline", {}, {"serverName": 5}, {"serverCommand": "proofline"}, proofline]}),
                McpPolicy::Admits,
            ),
            // A URL rule never admits a stdio server.
            (
                json!({"allowedMcpServers": [{"serverUrl": "https://mcp.example/*"}]}),
                blocked("allowedMcpServers"),
            ),
            // A denylist that is not a list is dropped.
            (json!({"deniedMcpServers": "proofline"}), McpPolicy::Admits),
            (json!({"deniedMcpServers": proofline}), McpPolicy::Admits),
            // An allowlist that is not a list admits no server users add.
            (
                json!({"allowedMcpServers": "proofline"}),
                McpPolicy::Unreadable(NOT_A_LIST.to_owned()),
            ),
        ] {
            assert_eq!(
                decided(vec![document("file", &settings)]),
                at(policy),
                "{settings}"
            );
        }
        // A broken denylist in a lower document no longer hides the decision.
        assert_eq!(
            decided(vec![
                document("mdm", &json!({"allowedMcpServers": [proofline]})),
                document("file", &json!({"deniedMcpServers": "proofline"})),
            ]),
            ("mdm".to_owned(), McpPolicy::Admits)
        );
    }

    #[test]
    fn a_lock_to_plugins_stops_the_servers_users_register() {
        let decide = |documents: Vec<Document>, registration| {
            let settings = ManagedSettings {
                file: PathBuf::new(),
                documents: Ok(documents),
            };
            claude_mcp_policy(&settings, None, registration)
        };
        let locked = |location: &str| {
            (
                location.to_owned(),
                McpPolicy::Blocks("strictPluginOnlyCustomization"),
            )
        };
        let admits = |location: &str| (location.to_owned(), McpPolicy::Admits);
        // `true`, a list that names mcp, and a value Claude Code cannot read.
        for value in [
            json!(true),
            json!(["hooks", "mcp"]),
            json!("false"),
            json!(1),
        ] {
            let lock = || {
                vec![document(
                    "mdm",
                    &json!({"strictPluginOnlyCustomization": value}),
                )]
            };
            assert_eq!(decide(lock(), Registration::User), locked("mdm"), "{value}");
            // The organization's own servers and the plugin's server still start.
            for registration in [Registration::Managed, Registration::Plugin] {
                assert_eq!(decide(lock(), registration), admits("mdm"), "{value}");
            }
        }
        for value in [
            json!(false),
            json!(["hooks", "skills"]),
            json!([]),
            json!(null),
        ] {
            let open = json!({"strictPluginOnlyCustomization": value, "model": "chosen"});
            assert_eq!(
                decide(vec![document("mdm", &open)], Registration::User),
                admits("mdm"),
                "{value}"
            );
        }
        // Read from the document that applies, and from any under `merge`.
        let file = || document("file", &json!({"strictPluginOnlyCustomization": true}));
        let above =
            |settings: Value| decide(vec![document("mdm", &settings), file()], Registration::User);
        assert_eq!(above(json!({"model": "chosen"})), admits("mdm"));
        assert_eq!(
            above(json!({"managedSourcesBehavior": "merge", "model": "chosen"})),
            locked("file")
        );
    }

    #[test]
    fn the_user_policy_ranks_last_and_is_ignored_when_unreadable() {
        let deny = json!({"deniedMcpServers": [{"serverName": "proofline"}]});
        let policy = json!({"model": "chosen"});
        let blocked = McpPolicy::Blocks("deniedMcpServers");
        let all = ranked(
            vec![document("mdm", &policy)],
            Some(document("file", &policy)),
            Ok(Some(document("user", &deny))),
        );
        let order: Vec<_> = all
            .iter()
            .map(|document| (document.location.as_str(), document.administrator))
            .collect();
        assert_eq!(order, [("mdm", true), ("file", true), ("user", false)]);
        assert_eq!(decided(all), ("mdm".to_owned(), McpPolicy::Admits));

        let user = || Ok(Some(document("user", &deny)));
        assert_eq!(
            decided(ranked(Vec::new(), Some(document("file", &policy)), user())),
            ("file".to_owned(), McpPolicy::Admits)
        );
        assert_eq!(
            decided(ranked(
                Vec::new(),
                Some(document("file", &json!({}))),
                user()
            )),
            ("user".to_owned(), blocked)
        );
        let unreadable = Err(Unreadable::malformed("user"));
        assert_eq!(
            decided(ranked(Vec::new(), None, unreadable)).1,
            McpPolicy::Absent
        );
    }

    #[test]
    fn a_decision_the_documentation_does_not_settle_is_not_guessed() {
        let proofline = json!([{"serverName": "proofline"}]);
        let helper =
            json!({"policyHelper": {"path": "/opt/policy"}, "deniedMcpServers": proofline});
        let unverified =
            |location: &str, reason| (location.to_owned(), McpPolicy::Unsettled(reason));
        let blocked = |location: &str| (location.to_owned(), McpPolicy::Blocks("deniedMcpServers"));
        assert_eq!(
            decided(vec![document("mdm", &helper)]),
            unverified("mdm", HELPER_DECIDES)
        );
        // Only the administrator document that applies can name a helper, also
        // under `merge`, and a helper without a path is not one.
        for above in [
            json!({"model": "chosen"}),
            json!({"managedSourcesBehavior": "merge", "model": "chosen"}),
        ] {
            assert_eq!(
                decided(vec![document("mdm", &above), document("file", &helper)]),
                blocked("file")
            );
        }
        let user = Document {
            administrator: false,
            ..document("user", &helper)
        };
        assert_eq!(decided(vec![user]), blocked("user"));
        let pathless = json!({"policyHelper": "/opt/policy", "deniedMcpServers": proofline});
        assert_eq!(decided(vec![document("mdm", &pathless)]), blocked("mdm"));

        // macOS can hold a profile for the user and one for the device.
        let profiles = |user: &Value, device: &Value| {
            decided(ranked(
                vec![document("user", user), document("device", device)],
                None,
                Ok(None),
            ))
        };
        let policy = json!({"model": "chosen"});
        let allowing = json!({"allowedMcpServers": proofline});
        assert_eq!(profiles(&policy, &allowing), unverified("user", UNRANKED));
        assert_eq!(
            profiles(&json!({}), &allowing),
            ("device".to_owned(), McpPolicy::Admits)
        );
        assert_eq!(
            profiles(&policy, &json!({"deniedMcpServers": proofline})),
            unverified("user", UNRANKED)
        );
    }

    #[test]
    fn a_profile_can_hold_its_settings_under_a_settings_key() {
        let deny = json!([{"serverName": "proofline"}]);
        let decide = |profile: Value| decided(vec![unnested(document("profile", &profile))]).1;
        let blocked = McpPolicy::Blocks("deniedMcpServers");
        assert_eq!(decide(json!({"deniedMcpServers": deny})), blocked);
        assert_eq!(
            decide(json!({"Settings": {"deniedMcpServers": deny}})),
            blocked
        );
        assert_eq!(
            decide(json!({"Settings": {"deniedMcpServers": deny}, "deniedMcpServers": deny})),
            blocked
        );
        assert_eq!(
            decide(json!({"Settings": {"deniedMcpServers": deny}, "deniedMcpServers": []})),
            McpPolicy::Unsettled(NESTED_TWICE)
        );
        // The lock to plugins decides too.
        assert_eq!(
            decide(json!({"Settings": {"strictPluginOnlyCustomization": true}})),
            McpPolicy::Blocks("strictPluginOnlyCustomization")
        );
        assert_eq!(
            decide(json!({
                "Settings": {"strictPluginOnlyCustomization": true},
                "strictPluginOnlyCustomization": false,
            })),
            McpPolicy::Unsettled(NESTED_TWICE)
        );
        // Another key that differs between the two places decides nothing.
        assert_eq!(
            decide(json!({"Settings": {"model": "a"}, "model": "b", "deniedMcpServers": deny})),
            blocked
        );
        assert_eq!(
            decide(json!({"Settings": json!({"deniedMcpServers": deny}).to_string()})),
            McpPolicy::Unsettled(NESTED_UNREAD)
        );
        // A profile whose `Settings` holds nothing Claude Code applies sets no
        // policy, so the next document applies and its allowlist counts.
        let file = || {
            document(
                "file",
                &json!({"allowedMcpServers": [{"serverName": "github"}]}),
            )
        };
        for nested in [json!({}), json!({"cleanupPeriodDays": 30})] {
            let profile = unnested(document("profile", &json!({"Settings": &nested})));
            assert_eq!(
                decided(vec![profile, file()]),
                ("file".to_owned(), McpPolicy::Blocks("allowedMcpServers")),
                "{nested}"
            );
        }
    }

    #[test]
    fn the_user_profile_is_one_folder_inside_managed_preferences() {
        let managed = Path::new("managed");
        let device = managed.join("com.anthropic.claudecode.plist");
        let own = managed.join("alice").join("com.anthropic.claudecode.plist");
        let found = |user: &str| profiles(managed, Some(std::ffi::OsStr::new(user)));
        assert_eq!(found("alice"), [own, device.clone()]);
        for elsewhere in ["", ".", "..", "/tmp/other", "alice/..", "a/b"] {
            assert_eq!(found(elsewhere), [device.as_path()], "{elsewhere:?}");
        }
        assert_eq!(profiles(managed, None), [device]);
    }

    #[test]
    fn a_user_policy_applies_only_when_no_administrator_sets_one() {
        let user = || Document {
            administrator: false,
            ..document(
                "user",
                &json!({"deniedMcpServers": [{"serverName": "proofline"}]}),
            )
        };
        let blocked = ("user".to_owned(), McpPolicy::Blocks("deniedMcpServers"));
        assert_eq!(decided(vec![user()]), blocked);
        let control = document("mdm", &json!({"wslInheritsWindowsSettings": true}));
        assert_eq!(decided(vec![control, user()]), blocked);
        let policy = document("mdm", &json!({"model": "chosen"}));
        assert_eq!(
            decided(vec![policy, user()]),
            ("mdm".to_owned(), McpPolicy::Admits)
        );
    }

    #[test]
    fn drop_ins_join_the_settings_file_in_name_order() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("managed-settings.json");
        let drop_ins = directory.path().join("managed-settings.d");
        let policy =
            || claude_mcp_policy(&ManagedSettings::in_files(&file), None, Registration::User);
        let at = |path: &Path| path.display().to_string();
        std::fs::create_dir_all(&drop_ins).unwrap();
        for ignored in [".hidden.json", "notes.txt"] {
            std::fs::write(drop_ins.join(ignored), "{").unwrap();
        }
        assert_eq!(policy().1, McpPolicy::Absent);
        assert!(policy().0.ends_with(&at(&file)), "{}", policy().0);

        let write = |name: &str, settings: Value| {
            std::fs::write(drop_ins.join(name), settings.to_string()).unwrap();
        };
        let blocked = McpPolicy::Blocks("allowedMcpServers");
        write(
            "20-servers.json",
            json!({"allowedMcpServers": [{"serverName": "github"}], "model": "last"}),
        );
        assert_eq!(
            policy(),
            (at(&drop_ins.join("20-servers.json")), blocked),
            "one document is named by its own path"
        );
        write("10-model.json", json!({"model": "first"}));
        assert_eq!(policy().0, at(&drop_ins));
        assert_eq!(files(&file).unwrap().unwrap().settings["model"], "last");

        std::fs::write(
            &file,
            json!({"allowedMcpServers": [{"serverName": "proofline"}]}).to_string(),
        )
        .unwrap();
        assert_eq!(
            policy(),
            (
                format!("{} with managed-settings.d", at(&file)),
                McpPolicy::Admits
            )
        );
    }

    #[test]
    fn a_later_null_leaves_an_earlier_list() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("managed-settings.json");
        let drop_ins = directory.path().join("managed-settings.d");
        std::fs::create_dir_all(&drop_ins).unwrap();
        let deny = json!({"deniedMcpServers": [{"serverName": "proofline"}]});
        std::fs::write(&file, deny.to_string()).unwrap();
        std::fs::write(
            drop_ins.join("10-unset.json"),
            r#"{"deniedMcpServers":null}"#,
        )
        .unwrap();
        assert_eq!(
            claude_mcp_policy(&ManagedSettings::in_files(&file), None, Registration::User).1,
            McpPolicy::Blocks("deniedMcpServers")
        );
    }

    #[test]
    fn a_server_list_two_files_set_differently_is_read_both_ways() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("managed-settings.json");
        let drop_ins = directory.path().join("managed-settings.d");
        std::fs::create_dir_all(&drop_ins).unwrap();
        let team = drop_ins.join("10-team.json");
        let decide = |earlier: &Value, later: &Value, mdm: Option<&Value>| {
            std::fs::write(&file, earlier.to_string()).unwrap();
            std::fs::write(&team, later.to_string()).unwrap();
            let above = mdm.map(|mdm| document("mdm", mdm)).into_iter().collect();
            let settings = ManagedSettings {
                file: file.clone(),
                documents: files(&file).map(|files| ranked(above, files, Ok(None))),
            };
            claude_mcp_policy(&settings, None, Registration::User)
        };
        let both = |policy| {
            (
                format!("{} with managed-settings.d", file.display()),
                policy,
            )
        };
        let above = |policy| ("mdm".to_owned(), policy);
        let proofline = json!([{"serverName": "proofline"}]);
        let github = json!([{"serverName": "github"}]);
        // Read one way the earlier list counts, read the other it does not.
        for key in [ALLOWED, DENIED] {
            for later in [json!("x"), json!(5), json!({"serverName": "proofline"})] {
                assert_eq!(
                    decide(&json!({key: proofline}), &json!({key: later}), None),
                    both(McpPolicy::Unsettled(CLASHED)),
                    "{key}: {later}"
                );
            }
        }
        // An allowlist that is not a list may still be enforced as empty.
        assert_eq!(
            decide(&json!({ALLOWED: "x"}), &json!({ALLOWED: proofline}), None),
            both(McpPolicy::Unsettled(CLASHED))
        );
        // Both readings block.
        assert_eq!(
            decide(&json!({ALLOWED: github}), &json!({ALLOWED: "x"}), None),
            both(McpPolicy::Blocks("allowedMcpServers"))
        );
        // A denylist that is not part of the difference still blocks.
        assert_eq!(
            decide(
                &json!({DENIED: proofline, ALLOWED: github}),
                &json!({ALLOWED: "x"}),
                None
            ),
            both(McpPolicy::Blocks("deniedMcpServers"))
        );
        let deny = json!({DENIED: proofline});
        for earlier in [&github, &proofline] {
            assert_eq!(
                decide(
                    &json!({DENIED: earlier}),
                    &json!({DENIED: "x"}),
                    Some(&deny)
                ),
                above(McpPolicy::Blocks("deniedMcpServers"))
            );
        }
        // A list that decides nothing either way changes nothing.
        assert_eq!(
            decide(&json!({DENIED: github}), &json!({DENIED: "x"}), None),
            both(McpPolicy::Admits)
        );
        let allow = json!({ALLOWED: proofline});
        assert_eq!(
            decide(
                &json!({ALLOWED: github}),
                &json!({ALLOWED: "x"}),
                Some(&allow)
            ),
            above(McpPolicy::Admits)
        );
        // A later list over a denylist that is not one replaces it either way,
        // and leaves the allowlist alone.
        assert_eq!(
            decide(&json!({DENIED: "x"}), &json!({DENIED: proofline}), None),
            both(McpPolicy::Blocks("deniedMcpServers"))
        );
        assert_eq!(
            decide(
                &json!({DENIED: "x", ALLOWED: proofline}),
                &json!({DENIED: github}),
                None
            ),
            both(McpPolicy::Admits)
        );
        // Other keys keep their documented order.
        assert_eq!(
            decide(
                &json!({DENIED: proofline, "model": ["a"]}),
                &json!({"model": "b"}),
                None
            ),
            both(McpPolicy::Blocks("deniedMcpServers"))
        );
    }

    #[test]
    fn a_settings_document_is_a_regular_file_of_bounded_size() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("managed-settings.json");
        let drop_ins = directory.path().join("managed-settings.d");
        let folder = drop_ins.join("10-team.json");
        std::fs::create_dir_all(&folder).unwrap();
        let refused =
            || match claude_mcp_policy(&ManagedSettings::in_files(&file), None, Registration::User)
            {
                (location, McpPolicy::Unreadable(reason)) => (location, reason),
                (location, policy) => panic!("{location} was readable: {policy:?}"),
            };
        assert_eq!(
            refused(),
            (
                folder.display().to_string(),
                "not a regular file".to_owned()
            )
        );
        std::fs::remove_dir(&folder).unwrap();

        let endless = std::fs::File::create(&file).unwrap();
        endless.set_len(LARGEST + 1).unwrap();
        assert_eq!(
            refused(),
            (
                file.display().to_string(),
                "larger than the 4 MB this check reads".to_owned()
            )
        );
        endless.set_len(LARGEST).unwrap();
        assert_eq!(refused().1, Unreadable::malformed("").reason);
    }

    #[test]
    fn a_malformed_drop_in_is_named_without_its_content() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("managed-settings.json");
        let drop_ins = directory.path().join("managed-settings.d");
        std::fs::write(&file, b"").unwrap();
        std::fs::create_dir_all(&drop_ins).unwrap();
        let policy =
            || claude_mcp_policy(&ManagedSettings::in_files(&file), None, Registration::User);
        assert_eq!(policy().1, McpPolicy::Admits, "an empty file is readable");

        let broken = drop_ins.join("10-env.json");
        std::fs::write(&broken, format!(r#"{{"env":{{"SECRET":"{PRIVATE}"}}"#)).unwrap();
        let (location, McpPolicy::Unreadable(reason)) = policy() else {
            panic!("a malformed drop-in was readable");
        };
        assert_eq!(location, broken.display().to_string());
        assert!(!reason.contains(PRIVATE), "{reason}");
        assert_eq!(reason, "not a JSON object");
        // JSON that is not an object is refused the same way.
        std::fs::write(&broken, b"[]").unwrap();
        assert_eq!(
            policy(),
            (
                broken.display().to_string(),
                McpPolicy::Unreadable("not a JSON object".to_owned())
            )
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_configuration_profile_is_read_as_settings() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("com.anthropic.claudecode.plist");
        assert!(profile(&path).unwrap().is_none());
        let plist = |entries: &str| {
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>{entries}</dict></plist>"#
            )
        };
        std::fs::write(
            &path,
            plist(
                "<key>deniedMcpServers</key><array><dict><key>serverName</key><string>proofline</string></dict></array>",
            ),
        )
        .unwrap();
        assert_eq!(
            decided(vec![profile(&path).unwrap().unwrap()]),
            (
                path.display().to_string(),
                McpPolicy::Blocks("deniedMcpServers")
            )
        );
        std::fs::write(
            &path,
            plist(
                "<key>Settings</key><dict><key>deniedMcpServers</key><array><dict><key>serverName</key><string>proofline</string></dict></array></dict>",
            ),
        )
        .unwrap();
        assert_eq!(
            decided(vec![profile(&path).unwrap().unwrap()]).1,
            McpPolicy::Blocks("deniedMcpServers")
        );
        std::fs::write(&path, plist(&format!("<key>{PRIVATE}"))).unwrap();
        let Err(refused) = profile(&path) else {
            panic!("a malformed profile was readable");
        };
        assert!(!refused.reason.contains(PRIVATE), "{}", refused.reason);
    }

    #[cfg(windows)]
    #[test]
    fn the_registry_policy_is_the_json_in_its_settings_value() {
        use windows_registry::CURRENT_USER;
        /// Removes the test key, also when a step in between fails.
        struct Removed<'a>(&'a str);
        impl Drop for Removed<'_> {
            fn drop(&mut self) {
                let _ = CURRENT_USER.remove_tree(self.0);
            }
        }
        let key = format!(r"Software\proofline-cli-test-{}", std::process::id());
        let read = || registry(CURRENT_USER, "HKCU", &key);
        let no_key = read();
        let removed = Removed(&key);
        let created = CURRENT_USER.create(&key).unwrap();
        let no_value = read();
        let policy = json!({"deniedMcpServers": [{"serverName": "proofline"}]}).to_string();
        created.set_string("Settings", &policy).unwrap();
        let string = read();
        created.set_expand_string("Settings", &policy).unwrap();
        let expand_string = read();
        created.set_string("Settings", PRIVATE).unwrap();
        let malformed = read();
        created.set_u32("Settings", 1).unwrap();
        let number = read();
        drop(removed);

        assert!(no_key.unwrap().is_none());
        assert!(no_value.unwrap().is_none());
        for document in [string, expand_string] {
            assert_eq!(
                decided(vec![document.unwrap().unwrap()]),
                (
                    format!(r"HKCU\{key}"),
                    McpPolicy::Blocks("deniedMcpServers")
                )
            );
        }
        for refused in [malformed, number] {
            let Err(refused) = refused else {
                panic!("a malformed policy was readable");
            };
            assert!(!refused.reason.contains(PRIVATE), "{}", refused.reason);
        }
    }
}
