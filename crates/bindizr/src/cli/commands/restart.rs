use std::time::Duration;

use bindizr_core::outln;

use crate::cli::error::CliError;
use crate::cli::output::OutputFormat;
use crate::cli::{commands, output};
use crate::socket::client;
use crate::socket::types::{DaemonCommand, DaemonRestartResponse, DaemonStatusResponse};

/// The stop budget again, plus room for the replacement to open its database
/// and listeners.
const RESTART_DEADLINE: Duration = Duration::from_secs(40);

/// Handle the `restart` subcommand: re-exec the daemon in place and wait for
/// the replacement to answer.
pub(crate) async fn handle_command(output: OutputFormat) -> Result<(), CliError> {
    let response =
        client::send_control_command::<DaemonRestartResponse>(DaemonCommand::Restart).await?;

    // The acknowledgement is progress, not the result: the command answers for
    // the replacement it waits for below.
    if output == OutputFormat::Table {
        outln!("{}", response.message);
    }

    let replaced = commands::poll_with_deadline(RESTART_DEADLINE, async || {
        client::send_control_command::<DaemonStatusResponse>(DaemonCommand::Status)
            .await
            .ok()
            .map(|response| response.data)
            .filter(|status| response.data.has_restarted(status))
    })
    .await;

    match replaced {
        Some(status) => {
            let pid = status.pid;

            if output == OutputFormat::Table {
                outln!("Bindizr restarted: pid {pid} (version {})", status.version);
            } else {
                output::print_payload(&status, output)?;
            }

            Ok(())
        }
        None => Err(CliError::request(format!(
            "Bindizr did not come back within {} seconds after the restart request",
            RESTART_DEADLINE.as_secs()
        ))),
    }
}
