//! The `tutamcp` binary: parses the command line and hands over to the library.

use std::io::{self, Write};

use clap::Parser;
use tracing::Level;
use tracing_subscriber::{EnvFilter, Layer, filter::filter_fn, fmt, prelude::*};
use tutamcp::{cli::Cli, commands};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Stdout belongs to the MCP protocol, so logs always go to stderr.
    let wanted = EnvFilter::try_from_env("TUTAMCP_LOG")
        // Clients choose part of what `rmcp` warns about.
        .unwrap_or_else(|_| EnvFilter::new("warn,rmcp=error"));
    tracing_subscriber::registry()
        .with(
            fmt::layer()
                .with_writer(|| PlainLines(io::stderr()))
                .with_ansi(false)
                .with_filter(wanted),
        )
        .with(filter_fn(|meta| may_log(meta.target(), *meta.level())))
        .init();
    // The message of a panic can quote mail, so only the place is reported.
    std::panic::set_hook(Box::new(|panic| {
        let place = panic.location().map(ToString::to_string);
        tracing::error!("internal error at {}", place.as_deref().unwrap_or("?"));
    }));

    commands::run(Cli::parse()).await
}

/// Writes each record as one short line without control characters.
///
/// Approval is asked for in the same terminal, and records can quote what a
/// client sent: that must not be able to repaint the question.
struct PlainLines<W>(W);

const MAX_LOG_LINE: usize = 500;

impl<W: Write> Write for PlainLines<W> {
    /// `record` is a whole record: `tracing-subscriber` writes each one at once.
    fn write(&mut self, record: &[u8]) -> io::Result<usize> {
        let text = String::from_utf8_lossy(record);
        let mut line = String::new();
        for c in text.trim_end().chars() {
            if line.len() >= MAX_LOG_LINE {
                line.push_str("...");
                break;
            }
            if c == ' ' || c.is_ascii_graphic() {
                line.push(c);
            } else {
                line.extend(c.escape_default());
            }
        }
        line.push('\n');
        self.0.write_all(line.as_bytes())?;
        Ok(record.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

/// Whether a record may be logged, whatever `TUTAMCP_LOG` says.
///
/// Below `info`, libraries log whole requests and responses: `rmcp` would write
/// out decrypted mail. Only this crate's own records are known to be free of it.
fn may_log(target: &str, level: Level) -> bool {
    level <= Level::INFO || target.split("::").next() == Some(env!("CARGO_CRATE_NAME"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_log_record_cannot_repaint_the_terminal() {
        let mut screen = Vec::new();
        let forged = "WARN id=\x1b[2A\x1b[2K- Spam\nType 123\u{202E}\n".as_bytes();
        let written = PlainLines(&mut screen).write(forged).expect("writes");
        assert_eq!(written, forged.len());
        assert_eq!(
            String::from_utf8(screen).expect("text"),
            "WARN id=\\u{1b}[2A\\u{1b}[2K- Spam\\nType 123\\u{202e}\n"
        );
        let mut screen = Vec::new();
        let long = "x".repeat(100_000);
        PlainLines(&mut screen)
            .write_all(long.as_bytes())
            .expect("writes");
        assert!(screen.len() < 600);
    }

    #[test]
    fn libraries_cannot_log_payloads() {
        assert!(!may_log("rmcp::service", Level::TRACE));
        assert!(!may_log("rmcp::transport::async_rw", Level::DEBUG));
        assert!(!may_log("tutamcp_other", Level::DEBUG));
        assert!(may_log("rmcp::service", Level::WARN));
        assert!(may_log("tutamcp::server", Level::TRACE));
    }
}
