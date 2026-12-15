//! The `proofline` binary.

use std::io::{self, Write as _};
use std::process::ExitCode;

use clap::ValueEnum as _;
use proofline_cli::style::{Color, Sgr, Style};
use proofline_cli::text::terminal_safe;
use proofline_cli::{Cli, Verdict, run};
use secrecy::SecretString;

fn main() -> ExitCode {
    if let Err(error) = use_user_session_bus() {
        report_error(
            requested_color().stderr(),
            &format!("could not connect to the user session bus: {error}"),
            None,
        );
        return ExitCode::FAILURE;
    }
    let cli = match Cli::try_parse_command_line() {
        Ok(cli) => cli,
        Err(error) => {
            proofline_cli::update::on_invocation();
            // `--help` and `--version` arrive here and are not failures. For a
            // refused command line clap exits 2, which this CLI keeps for a
            // review without a complete result.
            return if error.use_stderr() {
                let style = requested_color().stderr();
                let mut stderr = io::stderr().lock();
                let _ = write_parse_error(&mut stderr, &error.to_string(), style);
                if let Some(hint) = proofline_cli::parse_hint(&error) {
                    let _ = write_hint(&mut stderr, hint, style);
                }
                ExitCode::FAILURE
            } else {
                let _ = write!(io::stdout().lock(), "{}", terminal_safe(&error.to_string()));
                ExitCode::SUCCESS
            };
        }
    };
    let stderr = cli.stderr_style();
    cli.check_for_updates();
    // Read here rather than through clap, so the value never appears in help.
    let token = std::env::var("PROOFLINE_TOKEN")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .map(SecretString::from);
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            report_error(stderr, &format!("could not start: {error}"), None);
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run(cli, token)) {
        Ok(Verdict::Done) => ExitCode::SUCCESS,
        // Distinct from a failure to run: the review exists but is not a
        // complete result.
        Ok(Verdict::NotComplete) => ExitCode::from(2),
        // Proofline gave no answer in time; distinct from the caller's error.
        Ok(Verdict::Unavailable) => ExitCode::from(4),
        // `--fail-on`: the review is complete and a finding reaches the
        // caller's threshold. `ci deploy`: a deploy failed or a check
        // recorded a regression.
        // `init`: the sign-in was refused.
        Ok(Verdict::ThresholdReached | Verdict::Regressed | Verdict::Refused) => ExitCode::from(3),
        Ok(Verdict::Blocked) => ExitCode::FAILURE,
        Err(error) => {
            // A stdout write to a closed pipe, as in `proofline reviews --all
            // | head`, ends the reader's output early; that is not the
            // command's failure. Transport failures keep exit 1.
            if is_broken_pipe(&error) {
                return ExitCode::SUCCESS;
            }
            let (what, hint) = proofline_cli::present(&error);
            report_error(stderr, &what, hint.as_deref());
            ExitCode::FAILURE
        }
    }
}

/// Whether the error is a stdout write to a closed pipe. Only a failure whose
/// root cause is `io::ErrorKind::BrokenPipe` and whose chain carries no API
/// error counts: a network transport failure can also name a broken pipe, and
/// must still fail the command.
fn is_broken_pipe(error: &anyhow::Error) -> bool {
    let root = error
        .root_cause()
        .downcast_ref::<io::Error>()
        .is_some_and(|error| error.kind() == io::ErrorKind::BrokenPipe);
    root && !error.chain().any(|cause| {
        cause
            .downcast_ref::<proofline_cli::api::ApiError>()
            .is_some()
    })
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::is_broken_pipe;

    fn broken_pipe() -> io::Error {
        io::Error::new(io::ErrorKind::BrokenPipe, "closed")
    }

    #[test]
    fn broken_pipe_counts_only_when_it_is_the_root_failure() {
        assert!(is_broken_pipe(&anyhow::Error::from(broken_pipe())));
        let contextual = anyhow::Error::from(broken_pipe()).context("printing the page failed");
        assert!(is_broken_pipe(&contextual));
        let denied = io::Error::new(io::ErrorKind::PermissionDenied, "denied");
        assert!(!is_broken_pipe(&anyhow::Error::from(denied)));
        let api = proofline_cli::api::ApiError::Transport {
            origin: "https://proofline.example".to_owned(),
            reason: "connection failed: broken pipe".to_owned(),
        };
        assert!(!is_broken_pipe(
            &anyhow::Error::new(api).context("page 2 failed")
        ));
    }
}

/// Prints `error: <what failed>` and at most one `hint: <what to run next>`.
fn report_error(style: Style, what: &str, hint: Option<&str>) {
    let mut stderr = io::stderr().lock();
    let _ = writeln!(
        stderr,
        "{} {}",
        style.paint(Sgr::BoldRed, "error:"),
        terminal_safe(what)
    );
    if let Some(hint) = hint {
        let _ = write_hint(&mut stderr, hint, style);
    }
}

fn write_hint(mut out: impl io::Write, hint: &str, style: Style) -> io::Result<()> {
    writeln!(
        out,
        "{} {}",
        style.paint(Sgr::Bold, "hint:"),
        terminal_safe(hint)
    )
}

fn write_parse_error(mut out: impl io::Write, message: &str, style: Style) -> io::Result<()> {
    for line in terminal_safe(message).split_inclusive('\n') {
        if let Some(detail) = line.strip_prefix("error:") {
            write!(out, "{}{detail}", style.paint(Sgr::BoldRed, "error:"))?;
        } else if let Some(detail) = line.strip_prefix("  tip:") {
            write!(out, "  {}{detail}", style.paint(Sgr::Bold, "tip:"))?;
        } else {
            write!(out, "{line}")?;
        }
    }
    Ok(())
}

/// A parse failure has no `Cli`. Recover just the color request for its diagnostic.
fn requested_color() -> Color {
    let mut args = std::env::args_os()
        .skip(1)
        .take_while(|arg| arg != "--")
        .peekable();
    let mut color = Color::Auto;
    while let Some(arg) = args.next() {
        let value = if arg == "--color" {
            args.peek().and_then(|next| next.to_str())
        } else {
            arg.to_str().and_then(|arg| arg.strip_prefix("--color="))
        };
        if let Some(mode) = value.and_then(|value| Color::from_str(value, false).ok()) {
            color = mode;
        }
    }
    color
}

/// The keychain library reads its bus address from the environment. Restart
/// with the discovered address before initialization, keeping environment
/// mutation out of this process. The explicit address ends discovery on restart.
#[cfg(target_os = "linux")]
fn use_user_session_bus() -> io::Result<()> {
    use std::os::unix::process::CommandExt as _;

    if let Some(address) = proofline_cli::credentials::default_session_bus() {
        let executable = std::env::current_exe()?;
        return Err(std::process::Command::new(executable)
            .args(std::env::args_os().skip(1))
            .env("DBUS_SESSION_BUS_ADDRESS", address)
            .exec());
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn use_user_session_bus() -> io::Result<()> {
    Ok(())
}
