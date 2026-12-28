//! The command line interface.

use std::{net::SocketAddr, path::PathBuf};

use clap::{Args, Parser, Subcommand, ValueEnum};

/// A local, security-first MCP server for Tuta Mail.
#[derive(Debug, Parser)]
#[command(version, about)]
pub struct Cli {
    /// What to do.
    #[command(subcommand)]
    pub command: Command,
}

/// The available commands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Sign in and keep the session in the system credential store
    Login {
        /// Your Tuta address; asked for when omitted
        email: Option<String>,
    },
    /// Close the session on the server and forget it
    Logout {
        /// Only forget the local session, without contacting the server
        #[arg(long)]
        local: bool,
    },
    /// Check whether the stored session still works
    Status,
    /// Sign in for a server in this container that was started with
    /// `serve --wait-for-sign-in`, and print the token for its clients
    SignIn,
    /// Run the MCP server, on stdin and stdout unless `--http` is given
    Serve(ServeOptions),
    /// Print a new token for `serve --http`; the previous one stops working
    Token,
}

/// Options of `tutamcp serve`.
// Switches of a command line, not states of a machine.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Default, Args)]
pub struct ServeOptions {
    /// Offer only the tools that change nothing
    #[arg(long)]
    pub read_only: bool,

    /// Append a line to this file for every tool call, without mail content. A full
    /// file (10 MB) is renamed to `<FILE>.1`, and 14 such files are kept
    #[arg(long, value_name = "FILE")]
    pub audit_log: Option<PathBuf>,

    /// Who asks the user before mail is moved to Trash
    #[arg(long, value_enum, default_value_t)]
    pub confirm: ConfirmMode,

    /// Move mail to Trash without asking the user. It can be restored from there
    /// until Tuta empties Trash. Has no effect with `--read-only`
    // Can be repeated, since `compose.yaml` sets it already.
    #[arg(
        long,
        conflicts_with = "confirm",
        overrides_with = "trash_without_asking"
    )]
    pub trash_without_asking: bool,

    /// Do not show the assistant the content of mail that seems to contain a
    /// sign-in code or a link to reset a password, only who sent it. It goes by
    /// typical words, so it can miss some
    // Can be repeated, since `compose.yaml` sets it already.
    #[arg(long, overrides_with = "hide_codes")]
    pub hide_codes: bool,

    /// Sign in now and keep the session in memory only; it is closed when the
    /// server stops, and the token for clients is new each time
    #[arg(long, requires = "http")]
    pub in_memory: bool,

    /// Do not sign in here, but wait for `tutamcp sign-in` in the same container, so
    /// that the server can run in the background. Only on Linux
    #[arg(long, requires = "in_memory")]
    pub wait_for_sign_in: bool,

    /// Accept any address for `--http`. Only for use in a container whose port is
    /// published on 127.0.0.1, because the connection is not encrypted
    #[arg(long, requires = "http")]
    pub in_container: bool,

    /// Serve over HTTP on this local IP address and port, for clients in a container;
    /// approval is then asked for in this terminal
    #[arg(
        long,
        value_name = "ADDRESS",
        num_args = 0..=1,
        default_missing_value = "127.0.0.1:8765",
        conflicts_with = "confirm"
    )]
    pub http: Option<SocketAddr>,
}

impl ServeOptions {
    /// Whether some tool waits for the user's approval.
    #[must_use]
    pub fn needs_approval(&self) -> bool {
        !self.read_only && !self.trash_without_asking
    }
}

/// Who asks the user to approve a sensitive action.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum ConfirmMode {
    /// This server asks through MCP elicitation, and refuses if it cannot
    #[default]
    Ask,
    /// Trust the MCP client's own tool approval prompt; this server does not ask
    Client,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn options_that_compose_sets_can_be_repeated() {
        let twice = ["--hide-codes", "--trash-without-asking"].repeat(2);
        let arguments = [&["tutamcp", "serve", "--read-only"], &*twice].concat();
        let Command::Serve(options) = Cli::parse_from(arguments).command else {
            panic!("not serve");
        };
        assert!(options.hide_codes && options.trash_without_asking && options.read_only);
    }

    #[test]
    fn the_definition_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn confirmation_is_on_by_default() {
        let cli = Cli::parse_from(["tutamcp", "serve"]);
        let Command::Serve(options) = cli.command else {
            panic!("expected serve");
        };
        assert_eq!(options.confirm, ConfirmMode::Ask);
        assert!(options.needs_approval());
        assert_eq!(options.http, None);
    }

    #[test]
    fn signing_in_at_start_needs_a_terminal_and_so_http() {
        assert!(Cli::try_parse_from(["tutamcp", "serve", "--in-memory"]).is_err());
        assert!(Cli::try_parse_from(["tutamcp", "serve", "--in-memory", "--http"]).is_ok());
    }

    #[test]
    fn only_a_session_in_memory_can_be_waited_for() {
        let mut arguments = vec!["tutamcp", "serve", "--http", "--wait-for-sign-in"];
        assert!(Cli::try_parse_from(&arguments).is_err());
        arguments.push("--in-memory");
        assert!(Cli::try_parse_from(&arguments).is_ok());
    }

    #[test]
    fn over_http_the_client_cannot_be_the_one_to_confirm() {
        let cli = Cli::parse_from(["tutamcp", "serve", "--http"]);
        let Command::Serve(options) = cli.command else {
            panic!("expected serve");
        };
        assert!(
            options
                .http
                .is_some_and(|address| address.ip().is_loopback())
        );
        for mode in ["client", "ask"] {
            let args = ["tutamcp", "serve", "--http", "--confirm", mode];
            assert!(Cli::try_parse_from(args).is_err());
        }
    }
}
