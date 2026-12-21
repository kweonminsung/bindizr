//! The `dnssec` subcommands.

mod keys;
mod policy;

use bindizr_core::dns::Ttl;
use bindizr_core::outln;
use bindizr_service::types::{
    DnssecStatusResponse, DsCheck, EnableDnssecRequest, Holddown, MessageResponse,
    StartDnssecRolloverRequest, UpdateDnssecSettingsRequest,
};
use clap::Subcommand;
pub(crate) use keys::DnssecKeysCommand;
pub(crate) use policy::DnssecPolicyCommand;

use crate::cli::error::CliError;
use crate::cli::output;
use crate::cli::output::{DnssecKeyRow, DnssecPolicyRow, OutputFormat, RenderOutputError};
use crate::socket::client;
use crate::socket::types::DaemonCommand;

/// Subcommands for managing a zone's DNSSEC signing.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub(crate) enum DnssecCommand {
    /// Enable DNSSEC: generate the signing key(s) a policy prescribes and
    /// sign the zone
    #[command(after_help = "\
Examples:
  bindizr zone update example.com --parent-ns-addrs a.gtld-servers.net,b.gtld-servers.net
  bindizr dnssec enable example.com --policy default

The parent nameservers saved on the zone are used by `check-ds`,
`rollover advance`, and `disable`. Publish the DS from `dnssec status`
through the registrar.")]
    Enable {
        /// The name of the zone
        #[arg(value_name = "ZONE_NAME")]
        name: String,
        /// DNSSEC policy to sign under (default: the built-in "default"
        /// policy; see `bindizr dnssec policy list`)
        #[arg(long, value_name = "POLICY_NAME")]
        policy: Option<String>,
        /// Output format
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,
    },
    /// Move a signed zone to a different policy
    #[command(after_help = "\
Examples:
  bindizr dnssec set example.com --policy stronger

A policy with a new denial mode replaces the chain, and a new algorithm
starts a rollover.")]
    Set {
        /// The name of the zone
        #[arg(value_name = "ZONE_NAME")]
        name: String,
        /// Move to a policy with the same key layout; a new denial mode
        /// replaces the chain, and a new algorithm starts a rollover
        #[arg(long, value_name = "POLICY_NAME")]
        policy: String,
        /// Output format
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,
    },
    /// Publish or cancel the RFC 8078 delete CDS/CDNSKEY pair that asks a
    /// CDS-consuming parent to drop the zone's DS: the first step of going
    /// insecure
    Withdraw {
        #[command(subcommand)]
        subcommand: DnssecWithdrawCommand,
    },
    /// Disable DNSSEC: delete the zone's keys and signatures. Refused while
    /// the parent zone still serves this zone's DS record or cannot be asked;
    /// remove the DS and wait out its TTL first
    Disable {
        /// The name of the zone
        #[arg(value_name = "ZONE_NAME")]
        name: String,
        /// Skip the parent DS check
        #[arg(long)]
        skip_ds_check: bool,
        /// Output format
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,
    },
    /// Ask the parent zone whether it serves this zone's DS record: the
    /// check that gates `disable`
    CheckDs {
        /// The name of the zone
        #[arg(value_name = "ZONE_NAME")]
        name: String,
        /// Output format
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,
    },
    /// Show a zone's DNSSEC status (policy, keys, DS records, signature expiry)
    Status {
        /// The name of the zone
        #[arg(value_name = "ZONE_NAME")]
        name: String,
        /// Output format
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,
    },
    /// Re-sign a zone from scratch, discarding stored signatures
    Sign {
        /// The name of the zone
        #[arg(value_name = "ZONE_NAME")]
        name: String,
        /// Output format
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,
    },
    /// Roll a zone's signing key: pre-publish a replacement, then promote it
    Rollover {
        #[command(subcommand)]
        subcommand: DnssecRolloverCommand,
    },
    /// Import or export the zone's raw keys (BIND `K*.key`/`K*.private` form)
    Keys {
        #[command(subcommand)]
        subcommand: DnssecKeysCommand,
    },
    /// Manage DNSSEC policies, the signing-parameter bundles zones sign under
    Policy {
        #[command(subcommand)]
        subcommand: DnssecPolicyCommand,
    },
}

/// Subcommands for rolling a zone's signing keys.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub(crate) enum DnssecRolloverCommand {
    /// Publish a replacement key with the same algorithm. After the publish
    /// wait, the scheduler promotes ZSKs automatically and CSK/KSKs once the
    /// parent serves their DS; `advance` can promote a ready SEP key on request
    #[command(after_help = "\
Examples:
  bindizr dnssec rollover start example.com
  bindizr dnssec rollover start example.com --role ksk

--role is required on a split-key zone and rejected on a CSK zone, which has
only one key to roll.")]
    Start {
        /// The name of the zone
        #[arg(value_name = "ZONE_NAME")]
        name: String,
        /// Which key to roll: required for split-key zones (ksk or zsk),
        /// omitted for CSK zones
        #[arg(long, value_name = "ksk|zsk")]
        role: Option<String>,
        /// Output format
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,
    },
    /// Advance a rollover by promoting the pre-published key and retiring the
    /// one it replaces once the parent DS and hold-down conditions are met.
    /// ZSK rollovers involve no DS and promote automatically
    #[command(after_help = "\
Examples:
  bindizr dnssec rollover advance example.com
  bindizr dnssec rollover advance example.com --skip-ds-check

Add the DS at the registrar before requesting promotion. --skip-holddown
is for a compromised key only: resolvers
still caching the previous keys fail until the hold-down would have expired.")]
    Advance {
        /// The name of the zone
        #[arg(value_name = "ZONE_NAME")]
        name: String,
        /// Take the DS on your word instead of asking the parent
        #[arg(long)]
        skip_ds_check: bool,
        /// Promote before the hold-down ends; resolvers still caching the
        /// previous keys fail until it expires (compromised key only)
        #[arg(long)]
        skip_holddown: bool,
        /// Output format
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,
    },
}

/// Subcommands for a zone's DS withdrawal.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub(crate) enum DnssecWithdrawCommand {
    /// Publish the delete pair (`CDS 0 0 0 00`) to request DS removal
    /// from a parent that processes CDS records
    Start {
        /// The name of the zone
        #[arg(value_name = "ZONE_NAME")]
        name: String,
        /// Output format
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,
    },
    /// Take a published withdrawal back
    Cancel {
        /// The name of the zone
        #[arg(value_name = "ZONE_NAME")]
        name: String,
        /// Output format
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,
    },
}

/// Handle the `dnssec` subcommand by dispatching to the daemon over the socket.
pub(crate) async fn handle_command(subcommand: DnssecCommand) -> Result<(), CliError> {
    match subcommand {
        DnssecCommand::Enable {
            name: zone_name,
            policy,
            output,
        } => {
            let response =
                client::send_command::<DnssecStatusResponse>(DaemonCommand::EnableDnssec {
                    zone_name,
                    request: EnableDnssecRequest {
                        policy_name: policy,
                    },
                })
                .await?;
            print_status(&response.data, output)?;
        }
        DnssecCommand::Set {
            name: zone_name,
            policy,
            output,
        } => {
            let response =
                client::send_command::<DnssecStatusResponse>(DaemonCommand::UpdateDnssecSettings {
                    zone_name,
                    request: UpdateDnssecSettingsRequest {
                        policy_name: policy,
                    },
                })
                .await?;
            print_status(&response.data, output)?;
        }
        DnssecCommand::Withdraw { subcommand } => {
            let (command, output) = match subcommand {
                DnssecWithdrawCommand::Start {
                    name: zone_name,
                    output,
                } => (DaemonCommand::WithdrawDnssec { name: zone_name }, output),
                DnssecWithdrawCommand::Cancel {
                    name: zone_name,
                    output,
                } => (
                    DaemonCommand::CancelDnssecWithdrawal { name: zone_name },
                    output,
                ),
            };

            let response = client::send_command::<DnssecStatusResponse>(command).await?;
            print_status(&response.data, output)?;
        }
        DnssecCommand::Disable {
            name: zone_name,
            skip_ds_check,
            output,
        } => {
            let response = client::send_command::<MessageResponse>(DaemonCommand::DisableDnssec {
                zone_name,
                ds_check: DsCheck::from_skip_ds_check(skip_ds_check),
            })
            .await?;

            if output == OutputFormat::Table {
                outln!("{}", response.message);
            } else {
                output::print_payload(&response.data, output)?;
            }
        }
        DnssecCommand::CheckDs {
            name: zone_name,
            output,
        } => {
            let response =
                client::send_command::<DnssecStatusResponse>(DaemonCommand::CheckDnssecDs {
                    name: zone_name,
                })
                .await?;
            print_status(&response.data, output)?;
        }
        DnssecCommand::Status {
            name: zone_name,
            output,
        } => {
            let response =
                client::send_command::<DnssecStatusResponse>(DaemonCommand::GetDnssecStatus {
                    name: zone_name,
                })
                .await?;
            print_status(&response.data, output)?;
        }
        DnssecCommand::Sign {
            name: zone_name,
            output,
        } => {
            let response = client::send_command::<MessageResponse>(DaemonCommand::SignZone {
                name: zone_name,
            })
            .await?;

            if output == OutputFormat::Table {
                outln!("{}", response.message);
            } else {
                output::print_payload(&response.data, output)?;
            }
        }
        DnssecCommand::Rollover { subcommand } => match subcommand {
            DnssecRolloverCommand::Start {
                name: zone_name,
                role,
                output,
            } => {
                let response = client::send_command::<DnssecStatusResponse>(
                    DaemonCommand::StartDnssecRollover {
                        zone_name,
                        request: StartDnssecRolloverRequest { role },
                    },
                )
                .await?;
                print_status(&response.data, output)?;
            }
            DnssecRolloverCommand::Advance {
                name: zone_name,
                skip_ds_check,
                skip_holddown,
                output,
            } => {
                let response = client::send_command::<DnssecStatusResponse>(
                    DaemonCommand::AdvanceDnssecRollover {
                        zone_name,
                        ds_check: DsCheck::from_skip_ds_check(skip_ds_check),
                        holddown: Holddown::from_skip_holddown(skip_holddown),
                    },
                )
                .await?;
                print_status(&response.data, output)?;
            }
        },
        DnssecCommand::Keys { subcommand } => keys::handle_command(subcommand).await?,
        DnssecCommand::Policy { subcommand } => policy::handle_command(subcommand).await?,
    }

    Ok(())
}

/// Print the zone's DNSSEC status and key information in the selected output
/// format.
fn print_status(
    status: &DnssecStatusResponse,
    output: OutputFormat,
) -> Result<(), RenderOutputError> {
    if output == OutputFormat::Table {
        let Some(policy) = status.policy.as_ref().filter(|_| status.enabled) else {
            outln!(
                "Zone {} (serial {}): DNSSEC disabled",
                status.zone_name,
                status.serial
            );
            return Ok(());
        };

        outln!(
            "Zone {} (serial {}): DNSSEC enabled, {} denial",
            status.zone_name,
            status.serial,
            policy.denial
        );

        if status.withdrawing {
            outln!(
                "DS withdrawal published (RFC 8078): the parent should drop this zone's DS records."
            );
        }

        if let Some(addresses) = &status.parent_ns_addrs {
            outln!("Parent nameservers: {}", addresses.join(", "));
        }

        if let Some(delegation) = &status.delegation {
            let servers = delegation.parent_ns_addrs.join(", ");

            if delegation.ds_key_tags.is_empty() {
                outln!("Parent DS: none served by {servers}");
            } else {
                outln!(
                    "Parent DS: key tag{} {} served by {servers} (TTL {}s)",
                    if delegation.ds_key_tags.len() == 1 {
                        ""
                    } else {
                        "s"
                    },
                    delegation
                        .ds_key_tags
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", "),
                    delegation.ds_ttl.map_or(0, Ttl::as_secs)
                );
            }

            for key in &delegation.keys {
                let mut line = format!(
                    "  {} ({}, {}): {}",
                    key.key_tag,
                    key.role,
                    key.state,
                    match (key.ds_published, key.ds_digest_unsupported) {
                        (true, _) => "at parent",
                        (false, true) => "at parent in a digest type bindizr cannot check",
                        (false, false) => "not at parent",
                    }
                );

                if let Some(eligible_at) = key.eligible_at {
                    line.push_str(&format!(
                        ", promotable from {}",
                        output::display_time(eligible_at)
                    ));
                }

                outln!("{line}");
            }
        }

        if let Some(expires_at) = status.earliest_signature_expires_at {
            outln!(
                "Earliest signature expiry: {}",
                output::display_time(expires_at)
            );
        }

        if let Some(resign_at) = status.next_resign_at {
            outln!("Next re-signing: {}", output::display_time(resign_at));
        }

        if status.expired_signatures == 0 {
            outln!("Signatures: {}", status.signatures);
        } else {
            // Resolvers are already failing this much of the zone.
            outln!(
                "Signatures: {} ({} EXPIRED)",
                status.signatures,
                status.expired_signatures
            );
        }

        outln!("Policy:");
        output::print_table(vec![DnssecPolicyRow::from(policy)]);
        outln!("Keys:");
        output::print_table(status.keys.iter().map(DnssecKeyRow::from).collect());

        if !status.ds_records.is_empty() {
            outln!("DS records (register in the parent zone):");
            for ds in &status.ds_records {
                outln!("  {}", ds.presentation);
            }
        }
    } else {
        output::print_payload(status, output)?;
    }

    Ok(())
}
