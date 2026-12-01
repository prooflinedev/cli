//! Finding severities: the order the renderer prints them in, the Git hooks'
//! `failOn` comparison, and the names `ci review --fail-on` takes.

use clap::ValueEnum;

/// A finding severity this CLI knows, least severe first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, ValueEnum)]
pub(crate) enum Severity {
    Warning,
    Serious,
}

impl Severity {
    /// The severity as the review API spells it.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Warning => "WARNING",
            Self::Serious => "SERIOUS",
        }
    }

    /// Reads the review API's spelling. The four-level scale counts
    /// `CRITICAL` with `SERIOUS` and `NOTE` with `WARNING`. `None` is a
    /// severity this CLI does not know, which a newer server can send.
    pub(crate) fn parse(severity: &str) -> Option<Self> {
        match severity {
            "NOTE" | "WARNING" => Some(Self::Warning),
            "SERIOUS" | "CRITICAL" => Some(Self::Serious),
            _ => None,
        }
    }

    /// Where a finding of `severity` prints, most severe highest. Display
    /// keeps all four of the API's levels apart; thresholds compare two.
    /// `None` is a severity this CLI does not know, which prints last.
    pub(crate) fn display_rank(severity: &str) -> Option<u8> {
        match severity {
            "NOTE" => Some(0),
            "WARNING" => Some(1),
            "SERIOUS" => Some(2),
            "CRITICAL" => Some(3),
            _ => None,
        }
    }

    /// Reads a threshold a person set, which names one of the two levels
    /// exactly. The API's `NOTE` and `CRITICAL` are finding severities, not
    /// thresholds.
    pub(crate) fn parse_threshold(threshold: &str) -> Option<Self> {
        match threshold {
            "WARNING" => Some(Self::Warning),
            "SERIOUS" => Some(Self::Serious),
            _ => None,
        }
    }

    /// Whether a finding of `severity` is at or above this threshold. A
    /// severity this CLI does not know reaches every threshold: unknown is
    /// never read as below one.
    pub(crate) fn reached_by(self, severity: &str) -> bool {
        Self::parse(severity).is_none_or(|known| known >= self)
    }
}

#[cfg(test)]
mod tests {
    use super::Severity::{Serious, Warning};

    #[test]
    fn the_api_spellings_map_onto_the_two_thresholds() {
        use super::Severity;
        assert_eq!(Severity::parse("CRITICAL"), Some(Serious));
        assert_eq!(Severity::parse("SERIOUS"), Some(Serious));
        assert_eq!(Severity::parse("WARNING"), Some(Warning));
        assert_eq!(Severity::parse("NOTE"), Some(Warning));
        assert_eq!(Severity::parse("FUTURE"), None);
        assert_eq!(Severity::parse_threshold("SERIOUS"), Some(Serious));
        assert_eq!(Severity::parse_threshold("WARNING"), Some(Warning));
        assert_eq!(Severity::parse_threshold("CRITICAL"), None);
        assert_eq!(Severity::parse_threshold("NOTE"), None);
    }

    #[test]
    fn a_threshold_is_reached_by_its_own_level_a_higher_one_and_an_unknown_one() {
        for (threshold, severity, reached) in [
            (Warning, "WARNING", true),
            (Warning, "SERIOUS", true),
            (Serious, "WARNING", false),
            (Serious, "SERIOUS", true),
            (Serious, "CRITICAL", true),
            (Warning, "NOTE", true),
            (Serious, "NOTE", false),
            (Serious, "", true),
        ] {
            assert_eq!(
                threshold.reached_by(severity),
                reached,
                "{threshold:?} by {severity:?}"
            );
        }
    }
}
