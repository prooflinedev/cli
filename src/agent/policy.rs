//! The managed settings Claude Code applies on this device. An administrator
//! can deliver them through an MDM service or Group Policy as well as in
//! files, and Claude Code ranks the documents it finds:
//! <https://code.claude.com/docs/en/managed-settings#how-claude-code-combines-managed-sources>.

use std::io;
use std::path::{Path, PathBuf};

use serde::Deserialize as _;
use serde_json::{Map, Value};

use super::ServerRule;

const ALLOWED: &str = "allowedMcpServers";
const DENIED: &str = "deniedMcpServers";
/// Says whether ranked documents combine.
const BEHAVIOR: &str = "managedSourcesBehavior";
/// A document with only these keys sets no policy, so a lower one applies.
const CONTROL_KEYS: [&str; 2] = [BEHAVIOR, "wslInheritsWindowsSettings"];

/// Precedes the path of an absent settings file where an administrator can
/// also deliver settings without one.
const NOT_DELIVERED: &str = if cfg!(target_os = "macos") {
    "No com.anthropic.claudecode profile is installed, and "
} else if cfg!(windows) {
    r"HKLM and HKCU hold no policy in SOFTWARE\Policies\ClaudeCode, and "
} else {
    ""
};

/// One managed settings document.
struct Document {
    location: String,
    /// False for the one document a user can write. It never joins an
    /// administrator's.
    administrator: bool,
    settings: Map<String, Value>,
}

/// A document Claude Code refuses to start with. The reason never quotes it,
/// since it may hold other private settings.
#[derive(Debug, Clone)]
pub(super) struct Unreadable {
    pub(super) location: String,
    pub(super) reason: String,
}

impl Unreadable {
    fn malformed(location: &str) -> Self {
        Self {
            location: location.to_owned(),
            reason: "not a JSON object whose allowedMcpServers and deniedMcpServers are lists of server rules"
                .to_owned(),
        }
    }
}

/// The server lists in force, each with the location of its document.
pub(super) struct Lists<'a> {
    /// The document that applies when no list decides.
    pub(super) location: &'a str,
    pub(super) allowed: Option<(&'a str, Vec<ServerRule>)>,
    pub(super) denied: Vec<(&'a str, Vec<ServerRule>)>,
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
            documents: ranked(file),
        }
    }

    /// Only the settings files, so a test never reads the host's own policy.
    #[cfg(test)]
    pub(crate) fn in_files(file: &Path) -> Self {
        Self {
            file: file.to_owned(),
            documents: files(file).map(|document| document.into_iter().collect()),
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
        let locked = peers().any(|document| {
            document.value("allowManagedMcpServersOnly") == Some(&Value::Bool(true))
        });
        let allowing = if merged || locked {
            peers().find(|document| document.value(ALLOWED).is_some())
        } else {
            Some(applied)
        };
        let mut denied = Vec::new();
        for document in peers() {
            denied.extend(document.rules(DENIED)?);
        }
        Ok(Some(Lists {
            location: &applied.location,
            allowed: match allowing {
                Some(document) => document.rules(ALLOWED)?,
                None => None,
            },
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

    fn rules(&self, key: &str) -> Result<Option<(&str, Vec<ServerRule>)>, Unreadable> {
        let Some(value) = self.value(key) else {
            return Ok(None);
        };
        let rules = Vec::deserialize(value).map_err(|_| Unreadable::malformed(&self.location))?;
        Ok(Some((&self.location, rules)))
    }
}

/// The configuration profile for this user, the one for the device, then the
/// files.
#[cfg(target_os = "macos")]
fn ranked(file: &Path) -> Result<Vec<Document>, Unreadable> {
    const PREFERENCES: &str = "com.anthropic.claudecode.plist";
    let managed = Path::new("/Library/Managed Preferences");
    let user = std::env::var_os("USER").unwrap_or_default();
    Ok([
        profile(&managed.join(user).join(PREFERENCES))?,
        profile(&managed.join(PREFERENCES))?,
        files(file)?,
    ]
    .into_iter()
    .flatten()
    .collect())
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
    match path.try_exists() {
        Ok(true) => {}
        Ok(false) => return Ok(None),
        Err(error) => return Err(refused(error.to_string())),
    }
    let converted = std::process::Command::new("/usr/bin/plutil")
        .args(["-convert", "json", "-o", "-", "--"])
        .arg(path)
        .output()
        .map_err(|error| refused(format!("could not run plutil: {error}")))?;
    if !converted.status.success() {
        return Err(refused("plutil could not convert it to JSON".to_owned()));
    }
    Document::parse(location, &converted.stdout).map(Some)
}

/// The machine policy, the files, then the policy a user can write.
#[cfg(windows)]
fn ranked(file: &Path) -> Result<Vec<Document>, Unreadable> {
    use windows_registry::{CURRENT_USER, LOCAL_MACHINE};
    const KEY: &str = r"SOFTWARE\Policies\ClaudeCode";
    let machine = registry(LOCAL_MACHINE, "HKLM", KEY)?;
    let files = files(file)?;
    // Claude Code starts without a user policy that it cannot read.
    let user = registry(CURRENT_USER, "HKCU", KEY)
        .unwrap_or_default()
        .map(|document| Document {
            administrator: false,
            ..document
        });
    Ok([machine, files, user].into_iter().flatten().collect())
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
fn ranked(file: &Path) -> Result<Vec<Document>, Unreadable> {
    Ok(files(file)?.into_iter().collect())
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
        join(&mut document.settings, later.settings);
        document.location.clone_from(&together);
        document
    }))
}

/// Lists join. Any other value replaces the one before it, which Claude Code
/// does key by key in nested blocks, where nothing decides about servers.
fn join(settings: &mut Map<String, Value>, later: Map<String, Value>) {
    for (key, value) in later {
        if let (Some(Value::Array(rules)), Value::Array(more)) = (settings.get_mut(&key), &value) {
            rules.extend_from_slice(more);
        } else {
            settings.insert(key, value);
        }
    }
}

fn read(path: &Path) -> Result<Option<Document>, Unreadable> {
    let location = path.display().to_string();
    match std::fs::read(path) {
        // Claude Code reads an empty settings file as `{}`.
        Ok(json) if json.is_empty() => Document::parse(location, b"{}").map(Some),
        Ok(json) => Document::parse(location, &json).map(Some),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(Unreadable {
            location,
            reason: error.to_string(),
        }),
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

    use super::super::{McpPolicy, claude_mcp_policy};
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
        claude_mcp_policy(&settings, None)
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
        ] {
            assert_eq!(
                decided(vec![document("mdm", &mdm), document("file", &file)]),
                (location.to_owned(), policy),
                "{mdm} over {file}"
            );
        }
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
        let policy = || claude_mcp_policy(&ManagedSettings::in_files(&file), None);
        let at = |path: &Path| path.display().to_string();
        std::fs::create_dir_all(&drop_ins).unwrap();
        for ignored in [".hidden.json", "notes.txt"] {
            std::fs::write(drop_ins.join(ignored), "{").unwrap();
        }
        assert_eq!(policy().1, McpPolicy::Absent);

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
    fn a_malformed_drop_in_is_named_without_its_content() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("managed-settings.json");
        let drop_ins = directory.path().join("managed-settings.d");
        std::fs::write(&file, b"").unwrap();
        std::fs::create_dir_all(&drop_ins).unwrap();
        let policy = || claude_mcp_policy(&ManagedSettings::in_files(&file), None);
        assert_eq!(policy().1, McpPolicy::Admits, "an empty file is readable");

        let broken = drop_ins.join("10-env.json");
        std::fs::write(&broken, format!(r#"{{"env":{{"SECRET":"{PRIVATE}"}}"#)).unwrap();
        let (location, McpPolicy::Unreadable(reason)) = policy() else {
            panic!("a malformed drop-in was readable");
        };
        assert_eq!(location, broken.display().to_string());
        assert!(!reason.contains(PRIVATE), "{reason}");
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
        let key = format!(r"Software\proofline-cli-test-{}", std::process::id());
        let read = || registry(CURRENT_USER, "HKCU", &key);
        let no_key = read();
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
        CURRENT_USER.remove_tree(&key).unwrap();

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
