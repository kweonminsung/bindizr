use bindizr_core::outln;
use bindizr_service::types::{MessageResponse, NotifySerial};
use clap::Args;

use crate::cli::error::CliError;
use crate::cli::output::{self, OutputFormat};
use crate::socket::client;
use crate::socket::types::DaemonCommand;

/// Arguments for sending DNS NOTIFY.
#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub(crate) struct NotifyArgs {
    /// Zone to announce. Omit to select all enabled zones
    #[arg(long, value_name = "ZONE_NAME")]
    zone: Option<String>,
    /// Secondary to notify. Defaults to all enabled secondaries
    ///
    /// Selecting one requires a zone with a current lagging incident.
    #[arg(
        long,
        requires = "zone",
        conflicts_with = "bump_serial",
        value_name = "NAME"
    )]
    secondary: Option<String>,
    /// Bump the SOA serial before sending to all enabled secondaries
    #[arg(long)]
    bump_serial: bool,
    /// Output format
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
    output: OutputFormat,
}

/// Send a manual NOTIFY through the daemon socket.
pub(crate) async fn handle_command(args: NotifyArgs) -> Result<(), CliError> {
    let response = client::send_command::<MessageResponse>(DaemonCommand::SendNotify {
        zone_name: args.zone,
        secondary_name: args.secondary,
        serial: NotifySerial::from_bump_serial(args.bump_serial),
    })
    .await?;

    if args.output == OutputFormat::Table {
        outln!("{}", response.message);
    } else {
        output::print_payload(&response.data, args.output)?;
    }
    Ok(())
}
