//! ANSI styling for CLI text that has already been made terminal-safe.

use std::ffi::OsStr;
use std::fmt::{self, Display};
use std::io::{self, IsTerminal};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum Color {
    #[default]
    Auto,
    Always,
    Never,
}

impl Color {
    pub fn stdout(self) -> Style {
        self.for_stream(io::stdout().is_terminal())
    }

    pub fn stderr(self) -> Style {
        self.for_stream(io::stderr().is_terminal())
    }

    fn for_stream(self, terminal: bool) -> Style {
        self.resolve(
            terminal,
            std::env::var_os("NO_COLOR").as_deref(),
            std::env::var_os("CLICOLOR_FORCE").as_deref(),
            std::env::var_os("TERM").as_deref(),
        )
    }

    fn resolve(
        self,
        terminal: bool,
        no_color: Option<&OsStr>,
        force: Option<&OsStr>,
        term: Option<&OsStr>,
    ) -> Style {
        let enabled = match self {
            Self::Always => true,
            Self::Never => false,
            Self::Auto if no_color.is_some_and(|value| !value.is_empty()) => false,
            Self::Auto if force.is_some_and(|value| !value.is_empty() && value != "0") => true,
            Self::Auto => terminal && term != Some(OsStr::new("dumb")),
        };
        Style(enabled)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Style(bool);

#[derive(Clone, Copy, Debug)]
pub enum Sgr {
    Bold,
    Dim,
    BoldRed,
    Red,
    Green,
    BoldYellow,
    Yellow,
    DimCyan,
}

impl Sgr {
    const fn start(self) -> &'static str {
        match self {
            Self::Bold => "\x1b[1m",
            Self::Dim => "\x1b[2m",
            Self::BoldRed => "\x1b[1;31m",
            Self::Red => "\x1b[31m",
            Self::Green => "\x1b[32m",
            Self::BoldYellow => "\x1b[1;33m",
            Self::Yellow => "\x1b[33m",
            Self::DimCyan => "\x1b[2;36m",
        }
    }
}

impl Style {
    pub fn paint(self, sgr: Sgr, text: &str) -> impl Display {
        self.paint_if(Some(sgr), text)
    }

    pub(crate) fn paint_if(self, sgr: Option<Sgr>, text: &str) -> impl Display {
        Styled {
            sgr: sgr.filter(|_| self.0 && !text.is_empty()),
            text,
        }
    }
}

struct Styled<'a> {
    sgr: Option<Sgr>,
    text: &'a str,
}

impl Display for Styled<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(sgr) = self.sgr {
            out.write_str(sgr.start())?;
            // Width and alignment apply to the visible cell only.
            out.pad(self.text)?;
            out.write_str("\x1b[0m")
        } else {
            out.pad(self.text)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_modes_and_environment_have_defined_precedence() {
        use Color::{Always, Auto, Never};

        for (color, terminal, no_color, force, term, expected) in [
            (Auto, true, None, None, None, true),
            (Auto, false, None, None, None, false),
            (Auto, true, Some("1"), None, None, false),
            (Auto, false, Some("1"), Some("1"), None, false),
            (Auto, true, Some(""), Some("0"), None, true),
            (Auto, true, None, None, Some("dumb"), false),
            (Auto, false, None, Some("0"), None, false),
            (Auto, false, None, Some(""), None, false),
            (Auto, false, None, Some("1"), Some("dumb"), true),
            (Always, false, Some("1"), None, Some("dumb"), true),
            (Never, true, None, Some("1"), None, false),
        ] {
            assert_eq!(
                color.resolve(
                    terminal,
                    no_color.map(OsStr::new),
                    force.map(OsStr::new),
                    term.map(OsStr::new)
                ),
                Style(expected),
                "{color:?} terminal={terminal} NO_COLOR={no_color:?} CLICOLOR_FORCE={force:?} TERM={term:?}"
            );
        }
    }

    #[test]
    fn styled_and_plain_cells_have_the_same_visible_padding() {
        let plain = Style::default();
        let styled = Style(true);
        assert_eq!(format!("{:<6}", plain.paint(Sgr::Green, "on")), "on    ");
        assert_eq!(
            format!("{:<6}", styled.paint(Sgr::Green, "on")),
            "\x1b[32mon    \x1b[0m"
        );
    }
}
