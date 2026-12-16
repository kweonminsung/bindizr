//! The `dnssec keys` subcommands: BIND key-file export and import.

use std::fs;

use bindizr_core::outln;
use bindizr_service::types::{
    DnssecStatusResponse, ExportDnssecKeysResponse, ImportDnssecKeyPair, ImportDnssecKeysRequest,
};
use clap::Subcommand;

use crate::cli::commands::{ReadInputError, dnssec};
use crate::cli::error::CliError;
use crate::cli::output::OutputFormat;
use crate::socket::client;
use crate::socket::types::DaemonCommand;

/// Subcommands for moving raw key material in and out of bindizr.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub(crate) enum DnssecKeysCommand {
    /// Print the zone's keys in BIND key-file form, private halves
    /// included — redirect somewhere with tight permissions
    #[command(after_help = "\
Examples:
  umask 077 && bindizr dnssec keys export example.com > example.com.keys

The output carries the private halves, so anyone who reads it can sign the
zone.")]
    Export {
        /// The name of the zone
        #[arg(value_name = "ZONE_NAME")]
        name: String,
    },
    /// Import BIND key pairs and sign an unsigned zone: active CSK or KSK/ZSK,
    /// plus optional rollover keys whose state follows their private-file timings
    #[command(after_help = "\
Examples:
  bindizr dnssec keys import example.com \\
    --key Kexample.com.+013+12345.key --private Kexample.com.+013+12345.private

  bindizr dnssec keys import example.com --policy split \\
    --key Kexample.com.+013+11111.key --private Kexample.com.+013+11111.private \\
    --key Kexample.com.+013+22222.key --private Kexample.com.+013+22222.private

Repeat --key and --private once per pair, in the same order: the Nth --private
is matched with the Nth --key.")]
    Import {
        /// The name of the zone
        #[arg(value_name = "ZONE_NAME")]
        name: String,
        /// Path to a K*.key file (the DNSKEY record); repeat with --private
        /// for each pair
        #[arg(long, value_name = "FILE", required = true)]
        key: Vec<String>,
        /// Path to the matching K*.private file, in the same order as --key
        #[arg(long, value_name = "FILE", required = true)]
        private: Vec<String>,
        /// Policy the zone signs under (default: "default"); its algorithm
        /// and key layout decide what the keys must be
        #[arg(long, value_name = "POLICY_NAME")]
        policy: Option<String>,
        /// Output format
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,
    },
}

/// Handle the `dnssec keys` subcommand by dispatching to the daemon over the socket.
pub(crate) async fn handle_command(subcommand: DnssecKeysCommand) -> Result<(), CliError> {
    match subcommand {
        DnssecKeysCommand::Export { name: zone_name } => {
            let response =
                client::send_command::<ExportDnssecKeysResponse>(DaemonCommand::ExportDnssecKeys {
                    name: zone_name,
                })
                .await?;
            print_key_material(&response.data);
        }
        DnssecKeysCommand::Import {
            name: zone_name,
            key: key_paths,
            private: private_paths,
            policy,
            output,
        } => {
            if key_paths.len() != private_paths.len() {
                return Err(CliError::request(format!(
                    "--key and --private must be given in pairs ({} and {})",
                    key_paths.len(),
                    private_paths.len()
                )));
            }

            let mut keys = Vec::with_capacity(key_paths.len());

            for (key_path, private_path) in key_paths.iter().zip(&private_paths) {
                let dnskey =
                    fs::read_to_string(key_path).map_err(|source| ReadInputError::File {
                        path: key_path.clone(),
                        source,
                    })?;
                let private_key =
                    fs::read_to_string(private_path).map_err(|source| ReadInputError::File {
                        path: private_path.clone(),
                        source,
                    })?;
                keys.push(ImportDnssecKeyPair {
                    dnskey,
                    private_key,
                });
            }

            let response =
                client::send_command::<DnssecStatusResponse>(DaemonCommand::ImportDnssecKeys {
                    zone_name,
                    request: ImportDnssecKeysRequest {
                        keys,
                        policy_name: policy,
                    },
                })
                .await?;
            dnssec::print_status(&response.data, output)?;
        }
    }

    Ok(())
}

/// Print each key as its BIND file pair, headed by the file name BIND
/// tooling expects, so the stream splits cleanly into `K*.key`/`K*.private`.
fn print_key_material(exported: &ExportDnssecKeysResponse) {
    for (index, key) in exported.keys.iter().enumerate() {
        let mut base = format!(
            "K{}.+{:03}+{:05}",
            exported.zone_name, key.algorithm, key.key_tag
        );

        // Distinct keys may share (algorithm, tag); the suffix keeps names unique.
        let duplicate_count = exported.keys[..index]
            .iter()
            .filter(|candidate_key| {
                candidate_key.algorithm == key.algorithm && candidate_key.key_tag == key.key_tag
            })
            .count();

        if duplicate_count > 0 {
            base.push_str(&format!(".{}", duplicate_count + 1));
        }

        outln!("; {base}.key ({}, tag {})", key.role, key.key_tag);
        outln!("{}", key.dnskey_record);
        outln!("; {base}.private");
        outln!("{}", key.private_key.trim_end());
    }
}
