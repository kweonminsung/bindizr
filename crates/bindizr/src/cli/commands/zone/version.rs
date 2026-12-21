//! The `zone version` subcommands: list, get, diff, and rollback.

use bindizr_core::dns::Serial;
use bindizr_core::model::zone_version::VersionFilter;
use bindizr_core::{out, outln};
use bindizr_service::types::{
    DiffZoneVersionsResponse, GetZoneVersionResponse, PaginatedResponse, RollbackZoneResponse, Run,
    ZoneVersionResponse,
};
use clap::Subcommand;

use crate::cli::error::CliError;
use crate::cli::output;
use crate::cli::output::{OutputFormat, RollbackSummaryRow, VersionRecordRow, VersionRow};
use crate::socket::client;
use crate::socket::types::DaemonCommand;

/// Subcommands for inspecting a zone's versions.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub(crate) enum ZoneVersionCommand {
    /// List a zone's versions (serial history)
    #[command(
        alias = "ls",
        after_help = "\
Examples:
  bindizr zone version list example.com
  bindizr zone version list example.com --include-signer-only-versions

By default, past serials with only derived DNSSEC changes are hidden.
The current serial and serials without recorded changes remain visible.
Use --include-signer-only-versions to list every stored version."
    )]
    List {
        /// The name of the zone
        #[arg(value_name = "ZONE_NAME")]
        name: String,
        /// Maximum number of versions to return
        #[arg(long)]
        limit: Option<u32>,
        /// Number of versions to skip
        #[arg(long)]
        offset: Option<u64>,
        /// Include signer-only serials (DNSSEC re-signs and rollovers)
        #[arg(long)]
        include_signer_only_versions: bool,
        /// Output format
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,
    },
    /// Show the zone state captured at one version serial
    #[command(after_help = "\
Examples:
  bindizr zone version get example.com 2026010101

`zone version list` prints the serials.")]
    Get {
        /// The name of the zone
        #[arg(value_name = "ZONE_NAME")]
        name: String,
        /// Version serial to inspect
        serial: u32,
        /// Output format
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,
    },
    /// Show the record differences between two serials
    #[command(after_help = "\
Examples:
  bindizr zone version diff example.com 2026010101 2026010105
  bindizr zone version diff example.com 2026010101

Omit the second serial to compare that version against the zone as it stands.")]
    Diff {
        /// The name of the zone
        #[arg(value_name = "ZONE_NAME")]
        name: String,
        /// The serial to diff from
        from_serial: u32,
        /// The serial to diff to (omit to compare against the current serial)
        to_serial: Option<u32>,
        /// Output format
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,
    },
    /// Roll a zone back to the state captured at a version serial
    #[command(after_help = "\
Examples:
  bindizr zone version rollback example.com 2026010101 --dry-run
  bindizr zone version rollback example.com 2026010101

The zone serial still advances, so secondaries transfer the rollback as an
ordinary change rather than seeing the serial go backwards.")]
    Rollback {
        /// The name of the zone
        #[arg(value_name = "ZONE_NAME")]
        name: String,
        /// Target version serial (the zone serial still advances)
        serial: u32,
        /// Compute and report the rollback without applying any change
        #[arg(long)]
        dry_run: bool,
        /// Output format
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,
    },
}

/// Handle the `zone version` subcommand by dispatching to the daemon over the socket.
pub(crate) async fn handle_command(subcommand: ZoneVersionCommand) -> Result<(), CliError> {
    match subcommand {
        ZoneVersionCommand::List {
            name: zone_name,
            limit,
            offset,
            include_signer_only_versions,
            output,
        } => {
            let response = client::send_command::<PaginatedResponse<ZoneVersionResponse>>(
                DaemonCommand::ListZoneVersions {
                    name: zone_name,
                    limit,
                    offset,
                    filter: VersionFilter::from_include_signer_only_versions(
                        include_signer_only_versions,
                    ),
                },
            )
            .await?;
            output::print_page(&response.data, output, |version| VersionRow::from(version))?;
        }
        ZoneVersionCommand::Get {
            name: zone_name,
            serial,
            output,
        } => {
            let response =
                client::send_command::<GetZoneVersionResponse>(DaemonCommand::GetZoneVersion {
                    name: zone_name,
                    serial: Serial::from(serial),
                })
                .await?;
            let detail = &response.data;

            if output == OutputFormat::Table {
                output::print_table(vec![VersionRow::from(&detail.version)]);
                output::print_table(detail.records.iter().map(VersionRecordRow::from).collect());
            } else {
                output::print_payload(detail, output)?;
            }
        }
        ZoneVersionCommand::Diff {
            name: zone_name,
            from_serial,
            to_serial,
            output,
        } => {
            let response =
                client::send_command::<DiffZoneVersionsResponse>(DaemonCommand::DiffZoneVersions {
                    name: zone_name,
                    from_serial: Serial::from(from_serial),
                    to_serial: to_serial.map(Serial::from),
                })
                .await?;

            if output == OutputFormat::Table {
                out!("{}", output::render_version_diff(&response.data));
            } else {
                output::print_payload(&response.data, output)?;
            }
        }
        ZoneVersionCommand::Rollback {
            name: zone_name,
            serial,
            dry_run,
            output,
        } => {
            let response =
                client::send_command::<RollbackZoneResponse>(DaemonCommand::RollbackZone {
                    name: zone_name,
                    serial: Serial::from(serial),
                    run: Run::from_dry_run(dry_run),
                })
                .await?;

            if output == OutputFormat::Table {
                outln!("{}", response.message);
                output::print_table(vec![RollbackSummaryRow::from(&response.data)]);
            } else {
                output::print_payload(&response.data, output)?;
            }
        }
    }

    Ok(())
}
