//! Server and repository text printed to a terminal. Findings quote model
//! output and repository content, which is untrusted, so control characters
//! that could move the cursor or rewrite earlier lines never reach the terminal.

/// Returns whether a character is a Unicode bidirectional formatting control.
fn is_bidi_control(character: char) -> bool {
    matches!(
        character as u32,
        0x061C
            | 0x200E..=0x200F
            | 0x202A..=0x202E
            | 0x2066..=0x2069
    )
}

/// Replaces every control character except a newline and a tab.
pub fn terminal_safe(text: &str) -> String {
    text.chars()
        .map(|character| {
            if (character.is_control() || is_bidi_control(character))
                && character != '\n'
                && character != '\t'
            {
                '\u{FFFD}'
            } else {
                character
            }
        })
        .collect()
}

/// As [`terminal_safe`], on one line.
pub fn one_line(text: &str) -> String {
    terminal_safe(text).replace(['\n', '\t'], " ")
}

/// Writes what [`terminal_safe`] replaces (DEL, C1 and bidirectional controls,
/// which `serde_json` leaves raw) as JSON `\u` escapes, so values are kept.
/// JSON whitespace (space, tab, newline, carriage return) stays as it is.
pub fn json_safe(json: &str) -> String {
    use std::fmt::Write as _;

    let mut escaped = String::with_capacity(json.len());
    for character in json.chars() {
        if (character.is_control() && !matches!(character, '\t' | '\n' | '\r'))
            || is_bidi_control(character)
        {
            // Every such character is in the Basic Multilingual Plane, so one
            // escape holds it. Writing to a `String` cannot fail.
            let _ = write!(escaped, "\\u{:04x}", u32::from(character));
        } else {
            escaped.push(character);
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_sequences_never_reach_the_terminal() {
        assert_eq!(
            terminal_safe("ok\u{1b}[2Jgone\r"),
            "ok\u{FFFD}[2Jgone\u{FFFD}"
        );
        assert_eq!(terminal_safe("a\u{9b}31m"), "a\u{FFFD}31m");
        assert_eq!(terminal_safe("line\n\tindent"), "line\n\tindent");
        assert_eq!(one_line("a\nb\tc"), "a b c");
    }

    #[test]
    fn bidirectional_override_is_replaced() {
        assert_eq!(terminal_safe("file\u{202E}gpj.exe"), "file\u{FFFD}gpj.exe");
    }

    #[test]
    fn bidirectional_isolates_are_replaced() {
        assert_eq!(
            terminal_safe("text\u{2066}hidden\u{2069}"),
            "text\u{FFFD}hidden\u{FFFD}"
        );
    }

    #[test]
    fn bidirectional_controls_are_removed_from_single_line_output() {
        assert_eq!(one_line("report\u{202E}txt"), "report\u{FFFD}txt");
    }

    #[test]
    fn ordinary_unicode_is_preserved() {
        assert_eq!(terminal_safe("Café — résumé"), "Café — résumé");
    }

    #[test]
    fn json_strings_escape_every_terminal_control_and_keep_their_value() {
        let value = serde_json::json!({
            "title": "fix\u{202e}txt.exe \u{2066}x\u{2069} \u{9b}31m \u{7f} \u{85} \u{61c} \u{200e}",
            "kept": "Café — résumé\u{1b}[2J\n\t\\\u{202e}",
        });
        for json in [
            serde_json::to_string(&value).unwrap(),
            serde_json::to_string_pretty(&value).unwrap(),
        ] {
            let escaped = json_safe(&json);
            assert_eq!(terminal_safe(&escaped), escaped);
            assert!(
                escaped.contains(
                    r"fix\u202etxt.exe \u2066x\u2069 \u009b31m \u007f \u0085 \u061c \u200e"
                )
            );
            // A backslash in the string stays escaped ahead of the new escape.
            assert!(escaped.contains(r#"\\\u202e""#));
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&escaped).unwrap(),
                value
            );
        }
        let pretty = serde_json::to_string_pretty(&value).unwrap();
        assert_eq!(json_safe(&pretty).lines().count(), pretty.lines().count());
    }

    #[test]
    fn json_without_terminal_controls_is_unchanged() {
        let json = r#"{"name":"Café — résumé","escaped":"\u001b[2J\n"}"#;
        assert_eq!(json_safe(json), json);
    }

    #[test]
    fn json_whitespace_between_tokens_stays_raw() {
        let json = "{\r\n\t\"a\" :\t[1,\r\n 2]\n}";
        assert_eq!(json_safe(json), json);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&json_safe(json)).unwrap(),
            serde_json::json!({"a": [1, 2]})
        );
    }
}
