//! CLI grammar and dispatch: start the daemon or send it a Unix-socket command.
//! Runtime implementation lives in [`crate::daemon`].

mod commands;
pub(crate) mod error;
mod output;
mod time;

use std::process;

use bindizr_core::{errln, stream};
use clap::{Parser, Subcommand};
use clap_complete::Shell;

use crate::cli::commands::config::ConfigCommand;
use crate::cli::commands::dnssec::DnssecCommand;
use crate::cli::commands::logs::LogCommand;
use crate::cli::commands::notify::NotifyArgs;
use crate::cli::commands::record::RecordCommand;
use crate::cli::commands::role::RoleCommand;
use crate::cli::commands::secondary::SecondaryCommand;
use crate::cli::commands::token::ApiTokenCommand;
use crate::cli::commands::tsig_key::TsigKeyCommand;
use crate::cli::commands::zone::ZoneCommand;
use crate::cli::error::CliError;
use crate::cli::output::OutputFormat;
use crate::daemon;

/// Top-level CLI argument parser.
#[derive(Debug, Clone, PartialEq, Eq, Parser)]
#[command(name = "bindizr", version, about)]
pub(crate) struct Args {
    #[command(subcommand)]
    pub(crate) command: Command,
}

/// Top-level CLI subcommands. Declaration order is `--help` order.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub(crate) enum Command {
    /// Start bindizr on foreground
    Start {
        /// Path to the configuration file (default: /etc/bindizr/bindizr.conf.toml)
        #[arg(short, long, value_name = "FILE")]
        config: Option<String>,
    },
    /// Stop the running bindizr daemon
    Stop {
        /// Output format
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,
    },
    /// Restart the running bindizr daemon in place
    Restart {
        /// Output format
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,
    },
    /// Show the status of the bindizr service
    Status {
        /// Output format
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,
    },
    /// Check that the bindizr installation is healthy
    Doctor {
        /// Path to the configuration file (default: /etc/bindizr/bindizr.conf.toml)
        #[arg(short, long, value_name = "FILE")]
        config: Option<String>,
        /// Output format
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,
    },
    /// Inspect and validate configuration
    Config {
        #[command(subcommand)]
        subcommand: ConfigCommand,
    },
    /// Manage zones
    Zone {
        #[command(subcommand)]
        subcommand: ZoneCommand,
    },
    /// Manage records
    Record {
        #[command(subcommand)]
        subcommand: RecordCommand,
    },
    /// Manage the secondary servers: who receives NOTIFY and may pull zones
    Secondary {
        #[command(subcommand)]
        subcommand: SecondaryCommand,
    },
    /// Send DNS NOTIFY messages for selected zones and secondaries
    #[command(after_help = "\
Examples:
  bindizr notify
  bindizr notify --zone example.com
  bindizr notify --zone example.com --secondary ns2
  bindizr notify --zone example.com --bump-serial")]
    Notify(NotifyArgs),
    /// Manage roles: the grants API tokens and TSIG keys act under
    Role {
        #[command(subcommand)]
        subcommand: RoleCommand,
    },
    /// Manage API tokens, each authenticating into a role
    Token {
        #[command(subcommand)]
        subcommand: ApiTokenCommand,
    },
    /// Manage TSIG keys, each authenticating nsupdate and transfers into a role
    TsigKey {
        #[command(subcommand)]
        subcommand: TsigKeyCommand,
    },
    /// Read the activity, access, transfer and synchronization logs
    Log {
        #[command(subcommand)]
        subcommand: LogCommand,
    },
    /// Manage DNSSEC: each zone's signing (keys, DS records, re-signing) and the policies zones sign under
    Dnssec {
        #[command(subcommand)]
        subcommand: DnssecCommand,
    },
    /// Print a shell completion script on stdout
    #[command(after_help = "\
Examples:
  bindizr completion bash | sudo tee /usr/share/bash-completion/completions/bindizr
  bindizr completion zsh  | sudo tee /usr/share/zsh/site-functions/_bindizr
  bindizr completion fish > ~/.config/fish/completions/bindizr.fish")]
    Completion {
        /// Shell to generate for
        #[arg(value_enum)]
        shell: Shell,
    },
    /// Print the bindizr man page (roff) on stdout
    #[command(after_help = "\
Example:
  bindizr man | sudo tee /usr/share/man/man1/bindizr.1 > /dev/null")]
    Man,
}

/// Parse CLI arguments and dispatch to the matching command handler.
pub async fn execute() {
    let args = Args::parse();

    let result = match args.command {
        Command::Start { config } => daemon::bootstrap(config.as_deref())
            .await
            .map_err(CliError::from),
        Command::Stop { output } => commands::stop::handle_command(output).await,
        Command::Restart { output } => commands::restart::handle_command(output).await,
        Command::Status { output } => commands::status::handle_command(output).await,
        Command::Doctor { config, output } => {
            commands::doctor::handle_command(config.as_deref(), output).await
        }
        Command::Config { subcommand } => commands::config::handle_command(subcommand).await,
        Command::Zone { subcommand } => commands::zone::handle_command(subcommand).await,
        Command::Record { subcommand } => commands::record::handle_command(subcommand).await,
        Command::Secondary { subcommand } => commands::secondary::handle_command(subcommand).await,
        Command::Notify(args) => commands::notify::handle_command(args).await,
        Command::Role { subcommand } => commands::role::handle_command(subcommand).await,
        Command::Token { subcommand } => commands::token::handle_command(subcommand).await,
        Command::TsigKey { subcommand } => commands::tsig_key::handle_command(subcommand).await,
        Command::Log { subcommand } => commands::logs::handle_command(subcommand).await,
        Command::Dnssec { subcommand } => commands::dnssec::handle_command(subcommand).await,
        Command::Completion { shell } => commands::completion::handle_command(shell),
        Command::Man => commands::completion::handle_man_command(),
    };

    // Lost output must not read as success; a reader that stopped early is
    // not lost output.
    let result = result.and_then(|()| match stream::write_failure() {
        Some(failure) => Err(CliError::request_with_source(
            format!("output was lost: {failure}"),
            failure,
        )),
        None => Ok(()),
    });

    if let Err(error) = result {
        errln!("Error: {}", error.message);
        if let Some(hint) = error.hint() {
            errln!("Hint: {hint}");
        }
        process::exit(error.exit_code());
    }
}
