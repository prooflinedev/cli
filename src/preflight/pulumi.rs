//! Recognizes Pulumi secrets that an export shows in plain text.
//!
//! Exports, saved plans and state hold each secret as an object that opens with
//! a fixed type. The next key is `ciphertext`, or `plaintext` after
//! `--show-secrets`. SST writes its state the same way.

use super::{Lines, PreflightError, is_allowed};
use crate::git::PatchPaths;

/// The type of a secret, `sig.Secret` in Pulumi's source.
const SECRET: &str = "\"1b47061264138c4ac30d75fd1eb44270\"";

/// What precedes a line on one side of a hunk.
#[derive(Debug, Default)]
enum Before {
    /// Nothing, so a `SECRET` right above the hunk would be missing.
    #[default]
    Start,
    Secret,
    Other,
}

/// Follows both sides of one hunk.
#[derive(Debug, Default)]
pub(super) struct Secrets {
    old: Before,
    new: Before,
}

impl Secrets {
    /// Reads one hunk line and refuses a secret that either side shows.
    pub(super) fn inspect(
        &mut self,
        file: &PatchPaths,
        lines: &Lines,
        line: &str,
        allowed: &[String],
    ) -> Result<(), PreflightError> {
        let Some((sign, text)) = line.split_at_checked(1) else {
            return Ok(());
        };
        let old = matches!(sign, "-" | " ") && shows_secret(&mut self.old, text);
        let new = matches!(sign, "+" | " ") && shows_secret(&mut self.new, text);
        let (path, line, coordinate) = if new {
            (&file.new, lines.new, "new line")
        } else if old {
            (&file.old, lines.old, "base line")
        } else {
            return Ok(());
        };
        if let Some(path) = path
            && !is_allowed(path, allowed)
        {
            return Err(PreflightError::Secret {
                path: path.clone(),
                line,
                coordinate,
                kind: "a Pulumi secret in plain text",
            });
        }
        Ok(())
    }
}

/// Whether `plaintext` is the next key after `SECRET`. An indented export puts
/// them on two lines, and a hunk can start with the second.
fn shows_secret(before: &mut Before, line: &str) -> bool {
    let mut shown = false;
    for (index, text) in line.split(SECRET).enumerate() {
        if index > 0 {
            *before = Before::Secret;
        }
        let text = text.trim_start_matches([',', ' ', '\t']);
        let value = text.strip_prefix("\"plaintext\"");
        shown |= match before {
            Before::Start => value.is_some_and(is_nested_json),
            Before::Secret => value.is_some(),
            Before::Other => false,
        };
        if !text.is_empty() {
            *before = Before::Other;
        }
    }
    shown
}

/// Whether a value is JSON inside a string, such as `"\"hunter2\""`, and no
/// other key follows it. Pulumi writes every `plaintext` that way.
fn is_nested_json(value: &str) -> bool {
    serde_json::from_str::<String>(value.trim_start_matches([':', ' ', '\t']))
        .is_ok_and(|text| serde_json::from_str::<serde_json::Value>(&text).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The number of the first line that shows a secret.
    fn shown(text: &str) -> Option<usize> {
        let mut before = Before::default();
        text.lines()
            .zip(1..)
            .find_map(|(line, number)| shows_secret(&mut before, line).then_some(number))
    }

    /// The same document without line breaks and indentation.
    fn compact(text: &str) -> String {
        text.lines().map(str::trim_start).collect()
    }

    const SHOWN: &str = r#"{
    "dbPassword": {
        "4dabf18193072939515e22adb298388d": "1b47061264138c4ac30d75fd1eb44270",
        "plaintext": "\"hunter2\""
    }
}"#;

    const ENCRYPTED: &str = r#"{
    "dbPassword": {
        "4dabf18193072939515e22adb298388d": "1b47061264138c4ac30d75fd1eb44270",
        "ciphertext": "v1:3ut8lsej:VLCMsK6N"
    }
}"#;

    #[test]
    fn a_shown_secret_is_found_on_one_line_or_two() {
        for (text, line) in [
            (SHOWN.to_owned(), 4),
            (SHOWN.replace("    ", "\t"), 4),
            (SHOWN.replace(r#""\"hunter2\"""#, r#""1234""#), 4),
            (compact(SHOWN), 1),
            // The second secret on one line, after an encrypted one.
            (format!("[{},{}]", compact(ENCRYPTED), compact(SHOWN)), 1),
        ] {
            assert_eq!(shown(&text), Some(line), "{text}");
        }
    }

    #[test]
    fn a_hunk_that_starts_below_the_type_needs_json_in_the_last_value() {
        for value in [
            r#""\"hunter2\"""#,
            r#""\u0022hunter2\u0022""#,
            r#""{\"password\":\"hunter2\"}""#,
            r#""[5432,\"hunter2\"]""#,
            r#""1234""#,
        ] {
            let line = format!("        \"plaintext\": {value}");
            assert_eq!(shown(&line), Some(1), "{line}");
            assert_eq!(shown(&format!("    {{\n{line}")), None, "{line}");
        }
        // An editor setting, a KMS input, ordinary text and a test vector.
        for value in ["true", "{", r#""public""#, r#""{\"v\":1}","#] {
            let line = format!("        \"plaintext\": {value}");
            assert_eq!(shown(&line), None, "{line}");
        }
    }

    #[test]
    fn encrypted_secrets_and_other_plaintext_keys_stay_reviewable() {
        // `aws.kms.Ciphertext` has an input of that name.
        let input = ENCRYPTED.replace("dbPassword", "plaintext");
        let after = ENCRYPTED.replace("\n    }\n", "\n    },\n    \"plaintext\": \"public\"\n");
        let asset = SHOWN.replace(
            "1b47061264138c4ac30d75fd1eb44270",
            "c44067f5952c0a294b673a41bacd8c17",
        );
        let source = "Secret = \"1b47061264138c4ac30d75fd1eb44270\"\n\n// plaintext\n\"plaintext\"";
        for text in [ENCRYPTED, &input, &after, &asset, source] {
            assert_eq!(shown(text), None, "{text}");
            assert_eq!(shown(&compact(text)), None, "{text}");
        }
    }
}
