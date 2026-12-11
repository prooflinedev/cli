//! The status line a long wait shows on standard error.
//!
//! On an interactive terminal one transient line is redrawn in place with a
//! spinner, the phase and the elapsed time, and is erased before any other
//! output. Anywhere else (a pipe, a CI log, a coding agent, `TERM=dumb`) a
//! phase is written once as an ordinary line when it changes, with no carriage
//! return or escape sequence, so a log does not repeat an unchanged status.

use std::io::{IsTerminal as _, Write};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Returns the cursor to the start of the line and erases it.
const ERASE: &str = "\r\x1b[2K";
const SPINNER: [char; 10] = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];
/// How often an interactive line is redrawn.
const REDRAW: Duration = Duration::from_millis(100);
/// The longest phase an interactive line shows, so it stays on one row of an
/// ordinary terminal and the erase clears all of it.
const LONGEST_PHASE: usize = 60;

/// The wait under way, if any. One wait runs at a time; `say` reads it to
/// erase the transient line before writing.
static ACTIVE: Mutex<Option<(u64, Line<std::io::Stderr>)>> = Mutex::new(None);
/// Numbers each wait, so a wait that a later one replaced leaves it alone.
static WAITS: AtomicU64 = AtomicU64::new(0);

/// What a wait writes to `out`, a terminal when `interactive` holds.
struct Line<W: Write> {
    out: W,
    interactive: bool,
    phase: String,
    /// Whether a transient line is on screen.
    drawn: bool,
    frame: usize,
    /// The phase last written as a plain line.
    written: Option<String>,
}

impl<W: Write> Line<W> {
    fn new(out: W, interactive: bool, phase: String) -> Self {
        Self {
            out,
            interactive,
            phase,
            drawn: false,
            frame: 0,
            written: None,
        }
    }

    /// Shows the current phase `elapsed` into the wait: a redraw on a
    /// terminal, otherwise a plain line only when the phase changed.
    fn show(&mut self, elapsed: Duration) {
        let text = if self.interactive {
            let spinner = SPINNER[self.frame % SPINNER.len()];
            self.frame = self.frame.wrapping_add(1);
            self.drawn = true;
            format!(
                "{ERASE}{spinner} {} ({})...",
                shortened(&self.phase),
                elapsed_text(elapsed)
            )
        } else if self.written.as_deref() == Some(self.phase.as_str()) {
            return;
        } else {
            self.written = Some(self.phase.clone());
            format!("{} ({})...\n", self.phase, elapsed_text(elapsed))
        };
        let _ = self.out.write_all(text.as_bytes());
        let _ = self.out.flush();
    }

    /// Erases a transient line on screen, so the next write starts on a
    /// clean row.
    fn erase(&mut self) {
        if self.drawn {
            self.drawn = false;
            let _ = self.out.write_all(ERASE.as_bytes());
            let _ = self.out.flush();
        }
    }
}

/// A phase cut to [`LONGEST_PHASE`] characters.
fn shortened(phase: &str) -> String {
    if phase.chars().count() <= LONGEST_PHASE {
        return phase.to_owned();
    }
    let mut cut: String = phase.chars().take(LONGEST_PHASE - 1).collect();
    cut.push('…');
    cut
}

/// `elapsed` in whole seconds: `24s`, `1m 12s`, `2h 5m`.
fn elapsed_text(elapsed: Duration) -> String {
    let seconds = elapsed.as_secs();
    match seconds {
        0..60 => format!("{seconds}s"),
        60..3600 => format!("{}m {}s", seconds / 60, seconds % 60),
        _ => format!("{}h {}m", seconds / 3600, seconds % 3600 / 60),
    }
}

/// Whether standard error is a terminal that takes cursor control.
fn interactive() -> bool {
    std::io::stderr().is_terminal() && std::env::var_os("TERM").is_none_or(|term| term != "dumb")
}

fn active() -> std::sync::MutexGuard<'static, Option<(u64, Line<std::io::Stderr>)>> {
    ACTIVE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Writes `line` to standard error as a permanent line, erasing the status
/// line first. The next redraw puts the status line back below it.
pub(crate) fn say(line: &str) {
    let mut active = active();
    if let Some((_, status)) = active.as_mut() {
        status.erase();
    }
    let mut stderr = std::io::stderr().lock();
    // A closed standard error leaves nothing to report the failure to.
    let _ = writeln!(stderr, "{line}");
}

/// A wait in progress. Dropping it, including when its future is cancelled,
/// erases the status line, so output that follows starts on a clean row.
pub(crate) struct Wait {
    id: u64,
    started: tokio::time::Instant,
}

impl Wait {
    /// Starts a wait in `phase` and shows it.
    pub(crate) fn start(phase: impl Into<String>) -> Self {
        let wait = Self {
            id: WAITS.fetch_add(1, Ordering::Relaxed),
            started: tokio::time::Instant::now(),
        };
        let mut active = active();
        if let Some((_, earlier)) = active.as_mut() {
            earlier.erase();
        }
        let line = Line::new(std::io::stderr(), interactive(), phase.into());
        let (_, line) = active.insert((wait.id, line));
        line.show(Duration::ZERO);
        wait
    }

    /// Moves the wait to `phase`; the elapsed time keeps counting from the
    /// start.
    pub(crate) fn phase(&self, phase: impl Into<String>) {
        let phase = phase.into();
        if let Some(line) = self.line(&mut active())
            && line.phase != phase
        {
            line.phase = phase;
            line.show(self.started.elapsed());
        }
    }

    /// Awaits `future`, redrawing an interactive line until it settles.
    pub(crate) async fn during<F: Future>(&self, future: F) -> F::Output {
        if !self
            .line(&mut active())
            .is_some_and(|line| line.interactive)
        {
            return future.await;
        }
        let mut future = std::pin::pin!(future);
        let mut redraw = tokio::time::interval(REDRAW);
        redraw.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                output = &mut future => return output,
                _ = redraw.tick() => {
                    if let Some(line) = self.line(&mut active()) {
                        line.show(self.started.elapsed());
                    }
                }
            }
        }
    }

    /// This wait's line, unless a later wait replaced it.
    fn line<'a>(
        &self,
        active: &'a mut Option<(u64, Line<std::io::Stderr>)>,
    ) -> Option<&'a mut Line<std::io::Stderr>> {
        active
            .as_mut()
            .filter(|(id, _)| *id == self.id)
            .map(|(_, line)| line)
    }
}

/// Shows `phase` on `wait`, starting the wait when there is none yet.
pub(crate) fn show(wait: &mut Option<Wait>, phase: String) -> &Wait {
    match wait {
        Some(current) => {
            current.phase(phase);
            current
        }
        None => wait.insert(Wait::start(phase)),
    }
}

impl Drop for Wait {
    fn drop(&mut self) {
        let mut active = active();
        if let Some(line) = self.line(&mut active) {
            line.erase();
            *active = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn written(line: &Line<Vec<u8>>) -> String {
        String::from_utf8(line.out.clone()).unwrap()
    }

    #[test]
    fn a_terminal_redraws_one_line_and_erases_it() {
        let mut line = Line::new(Vec::new(), true, "Review is RUNNING".to_owned());
        line.show(Duration::from_secs(3));
        line.show(Duration::from_secs(24));
        assert_eq!(
            written(&line),
            "\r\x1b[2K⠋ Review is RUNNING (3s)...\r\x1b[2K⠙ Review is RUNNING (24s)..."
        );
        assert!(!written(&line).contains('\n'));
        line.erase();
        assert!(written(&line).ends_with("(24s)...\r\x1b[2K"));
        // Nothing is on screen to erase a second time.
        let before = written(&line);
        line.erase();
        assert_eq!(written(&line), before);
    }

    #[test]
    fn a_line_never_drawn_writes_nothing_when_erased() {
        let mut line = Line::new(Vec::new(), true, "Waiting".to_owned());
        line.erase();
        assert!(line.out.is_empty());
    }

    #[test]
    fn a_log_gets_one_plain_line_per_phase_and_no_escapes() {
        let mut line = Line::new(Vec::new(), false, "Review is PENDING".to_owned());
        line.show(Duration::ZERO);
        line.show(Duration::from_secs(5));
        line.phase = "Review is RUNNING".to_owned();
        line.show(Duration::from_secs(15));
        line.show(Duration::from_secs(35));
        line.erase();
        let text = written(&line);
        assert_eq!(
            text,
            "Review is PENDING (0s)...\nReview is RUNNING (15s)...\n"
        );
        assert!(!text.contains('\r') && !text.contains('\x1b'), "{text:?}");
    }

    #[test]
    fn elapsed_time_reads_in_seconds_minutes_and_hours() {
        assert_eq!(elapsed_text(Duration::from_millis(900)), "0s");
        assert_eq!(elapsed_text(Duration::from_secs(59)), "59s");
        assert_eq!(elapsed_text(Duration::from_secs(72)), "1m 12s");
        assert_eq!(elapsed_text(Duration::from_secs(3599)), "59m 59s");
        assert_eq!(elapsed_text(Duration::from_secs(7500)), "2h 5m");
    }

    #[test]
    fn a_long_phase_is_cut_on_a_terminal_only() {
        let phase = "x".repeat(80);
        assert_eq!(shortened(&phase).chars().count(), LONGEST_PHASE);
        let mut line = Line::new(Vec::new(), false, phase.clone());
        line.show(Duration::ZERO);
        assert!(written(&line).contains(&phase));
    }
}
