//! Server and repository text printed to a terminal. Findings quote model
//! output and repository content, which is untrusted, so control characters
//! that could move the cursor or rewrite earlier lines never reach the terminal.

use std::fmt::Write as _;

/// A non-rendering character sequence that can conceal content from a reviewer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StealthKind {
    BidiControl,
    UnicodeTag,
    ZeroWidth,
    VariationSelectorRun,
}

impl std::fmt::Display for StealthKind {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::BidiControl => "bidirectional control",
            Self::UnicodeTag => "Unicode tag",
            Self::ZeroWidth => "zero-width character",
            Self::VariationSelectorRun => "variation-selector run",
        })
    }
}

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

fn is_unicode_tag(character: char) -> bool {
    matches!(character as u32, 0xE0000..=0xE007F)
}

fn is_zero_width(character: char) -> bool {
    matches!(
        character as u32,
        0x00AD | 0x034F | 0x180E | 0x200B | 0x2060 | 0xFEFF
    )
}

fn is_variation_selector(character: char) -> bool {
    matches!(character as u32, 0xFE00..=0xFE0F | 0xE0100..=0xE01EF)
}

fn direct_stealth_kind(character: char) -> Option<StealthKind> {
    if is_bidi_control(character) {
        Some(StealthKind::BidiControl)
    } else if is_unicode_tag(character) {
        Some(StealthKind::UnicodeTag)
    } else if is_zero_width(character) {
        Some(StealthKind::ZeroWidth)
    } else {
        None
    }
}

/// The first character from a sequence that hides or visually reorders text.
///
/// A single variation selector is legitimate in emoji and ideographic text. A
/// consecutive run has no such normal rendering purpose and is the encoding
/// shape used to carry arbitrary bytes in invisible-selector attacks.
pub(crate) fn stealth(text: &str) -> Option<(StealthKind, char)> {
    let mut characters = text.chars().peekable();
    while let Some(character) = characters.next() {
        if let Some(kind) = direct_stealth_kind(character) {
            return Some((kind, character));
        }
        if is_variation_selector(character) {
            let mut count = 1;
            while characters
                .next_if(|next| is_variation_selector(*next))
                .is_some()
            {
                count += 1;
            }
            if count >= 2 {
                return Some((StealthKind::VariationSelectorRun, character));
            }
        }
    }
    None
}

fn visible_codepoint(output: &mut String, character: char) {
    // Writing the scalar value, rather than the original character, gives a
    // reviewer an unambiguous representation without replaying hidden text.
    write!(output, "<U+{:04X}>", character as u32).expect("writing to String cannot fail");
}

/// Replaces every control character except a newline and a tab.
pub fn terminal_safe(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    let mut characters = text.chars().peekable();
    while let Some(character) = characters.next() {
        if is_variation_selector(character) {
            let mut selectors = String::from(character);
            while let Some(next) = characters.next_if(|next| is_variation_selector(*next)) {
                selectors.push(next);
            }
            if selectors.chars().count() >= 2 {
                for selector in selectors.chars() {
                    visible_codepoint(&mut output, selector);
                }
            } else {
                output.push(character);
            }
        } else if (character.is_control() || is_bidi_control(character))
            && character != '\n'
            && character != '\t'
        {
            output.push('\u{FFFD}');
        } else if is_unicode_tag(character) || is_zero_width(character) {
            visible_codepoint(&mut output, character);
        } else {
            output.push(character);
        }
    }
    output
}

/// As [`terminal_safe`], on one line.
pub fn one_line(text: &str) -> String {
    terminal_safe(text).replace(['\n', '\t'], " ")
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
    fn hidden_unicode_is_classified_without_rejecting_an_emoji_selector() {
        assert_eq!(
            stealth("rule\u{e0049}"),
            Some((StealthKind::UnicodeTag, '\u{e0049}'))
        );
        assert_eq!(
            stealth("file\u{200b}name"),
            Some((StealthKind::ZeroWidth, '\u{200b}'))
        );
        assert_eq!(
            stealth("ok\u{e0100}\u{e0101}"),
            Some((StealthKind::VariationSelectorRun, '\u{e0100}'))
        );
        assert_eq!(stealth("warning\u{fe0f}"), None);
    }

    #[test]
    fn hidden_unicode_is_visible_in_terminal_output() {
        assert_eq!(terminal_safe("rule\u{e0049}"), "rule<U+E0049>");
        assert_eq!(terminal_safe("file\u{200b}name"), "file<U+200B>name");
        assert_eq!(
            terminal_safe("ok\u{e0100}\u{e0101}"),
            "ok<U+E0100><U+E0101>"
        );
        assert_eq!(terminal_safe("warning\u{fe0f}"), "warning\u{fe0f}");
    }
}
