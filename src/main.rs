//! The `proofline` binary.

use std::io::{self, Write as _};
use std::process::ExitCode;
use std::time::Duration;

use clap::ValueEnum as _;
use proofline_cli::style::{Color, Sgr, Style};
use proofline_cli::text::terminal_safe;
use proofline_cli::{Cli, Verdict, run};
use secrecy::SecretString;

/// How long exit waits for blocking work the command left running, such as a
/// read of a pipe that another process still holds open.
const RUNTIME_SHUTDOWN_GRACE: Duration = Duration::from_secs(1);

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
    let outcome = runtime.block_on(run(cli, token));
    // Dropping the runtime waits for every blocking task without a limit. On
    // Windows a child's pipe is read on a blocking thread that cannot be
    // cancelled, so a process psql leaves holding its stderr would keep the
    // CLI from exiting after `postgres-catalog` returned at its deadline.
    // Writes still on a blocking thread get a short time to finish.
    runtime.shutdown_timeout(RUNTIME_SHUTDOWN_GRACE);
    match outcome {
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
            let (what, hint) = proofline_cli::present(&error);
            report_error(stderr, &what, hint.as_deref());
            ExitCode::FAILURE
        }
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
