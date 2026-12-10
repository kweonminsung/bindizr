//! Write SOA-delimited IXFR streams (RFC 1995, Section 4).

use std::collections::HashMap;

use bindizr_core::dns::Serial;
use bindizr_core::dns::message::{DnsMessageBuilder, ParsedQuery};
use bindizr_core::dns::tsig::TransferSigner;
use bindizr_core::model::zone::Zone;
use bindizr_core::model::zone_record_change::{ChangeOperation, ZoneRecordChange};
use bindizr_core::model::zone_version::ZoneVersion;
use thiserror::Error;

use crate::dns::error::DnsError;
use crate::dns::stream::ResponseWriter;

/// Send the current SOA alone (RFC 1995, Section 2), returning the signer.
pub(crate) async fn send_soa_response(
    writer: &ResponseWriter,
    query: &ParsedQuery,
    zone: &Zone,
    signer: &mut Option<TransferSigner>,
) -> Result<(), DnsError> {
    let mut builder = DnsMessageBuilder::new(query);

    if let Some(signer) = signer.take() {
        builder = builder.sign_with(signer);
    }

    let sent = async {
        builder.add_soa(zone, zone.serial)?;
        writer.flush_if_not_empty(&mut builder).await?;
        Ok(())
    }
    .await;

    *signer = builder.take_signer();
    sent
}

/// Outcome of a failed IXFR stream: whether any bytes reached the client yet.
#[derive(Debug, Error)]
pub(crate) enum SendIxfrError {
    /// No bytes sent; AXFR may reuse the signer.
    #[error("{source}")]
    NotStarted {
        #[source]
        source: DnsError,
        /// Boxed: a signing context dwarfs the error beside it.
        signer: Option<Box<TransferSigner>>,
    },
    /// Bytes may have been sent; AXFR would corrupt the stream.
    #[error("{source}")]
    Partial {
        #[source]
        source: DnsError,
        signer: Option<Box<TransferSigner>>,
    },
}

/// Stream IXFR within the message limit, reporting whether failure permits AXFR.
pub(crate) async fn send_ixfr_response(
    writer: &ResponseWriter,
    query: &ParsedQuery,
    zone: &Zone,
    client_serial: Serial,
    changes: &[ZoneRecordChange],
    versions_by_serial: &HashMap<Serial, ZoneVersion>,
    signer: Option<TransferSigner>,
) -> Result<(), SendIxfrError> {
    let mut builder = DnsMessageBuilder::new(query);

    if let Some(signer) = signer {
        builder = builder.sign_with(signer);
    }

    let mut messages_sent = 0usize;

    let streamed = async {
        let current_version =
            versions_by_serial
                .get(&zone.serial)
                .ok_or(DnsError::MissingVersion {
                    which: "current serial",
                    serial: zone.serial,
                })?;

        // Initial SOA (current serial).
        writer
            .add_answer_and_flush_if_needed(&mut builder, &mut messages_sent, |builder| {
                builder.add_version_soa(current_version)
            })
            .await?;

        let mut changes_by_serial: HashMap<Serial, Vec<&ZoneRecordChange>> = HashMap::new();

        for change in changes {
            let serial = change.serial;
            changes_by_serial.entry(serial).or_default().push(change);
        }

        let mut serials: Vec<Serial> = changes_by_serial.keys().copied().collect();
        serials.sort_by_key(|serial| serial.distance_from(client_serial));

        for (index, &serial) in serials.iter().enumerate() {
            let serial_changes = &changes_by_serial[&serial];

            let old_serial = if index == 0 {
                client_serial
            } else {
                serials[index - 1]
            };

            // Old SOA (deletion section marker).
            let old_soa = versions_by_serial
                .get(&old_serial)
                .ok_or(DnsError::MissingVersion {
                    which: "old",
                    serial: old_serial,
                })?;

            writer
                .add_answer_and_flush_if_needed(&mut builder, &mut messages_sent, |builder| {
                    builder.add_version_soa(old_soa)
                })
                .await?;

            for change in serial_changes
                .iter()
                .filter(|change| change.operation == ChangeOperation::Delete)
            {
                writer
                    .add_answer_and_flush_if_needed(&mut builder, &mut messages_sent, |builder| {
                        builder.add_change(change, &zone.name)
                    })
                    .await?;
            }

            // New SOA (addition section marker).
            let new_soa = versions_by_serial
                .get(&serial)
                .ok_or(DnsError::MissingVersion {
                    which: "new",
                    serial,
                })?;

            writer
                .add_answer_and_flush_if_needed(&mut builder, &mut messages_sent, |builder| {
                    builder.add_version_soa(new_soa)
                })
                .await?;

            for change in serial_changes
                .iter()
                .filter(|change| change.operation == ChangeOperation::Add)
            {
                writer
                    .add_answer_and_flush_if_needed(&mut builder, &mut messages_sent, |builder| {
                        builder.add_change(change, &zone.name)
                    })
                    .await?;
            }
        }

        // Final SOA (current serial).
        writer
            .add_answer_and_flush_if_needed(&mut builder, &mut messages_sent, |builder| {
                builder.add_version_soa(current_version)
            })
            .await?;
        messages_sent += writer.flush_if_not_empty(&mut builder).await?;

        Ok::<(), DnsError>(())
    }
    .await;

    match streamed {
        Ok(()) => {
            log::info!("IXFR: sent response in {messages_sent} DNS message(s)");
            Ok(())
        }
        // A failure after the first flush leaves the stream mid-transfer, and
        // so does an I/O failure on the first frame: part of it may be out.
        Err(error)
            if messages_sent > 0
                || matches!(error, DnsError::Io(_) | DnsError::WriteTimeout { .. }) =>
        {
            Err(SendIxfrError::Partial {
                source: error,
                signer: builder.take_signer().map(Box::new),
            })
        }
        Err(error) => Err(SendIxfrError::NotStarted {
            source: error,
            signer: builder.take_signer().map(Box::new),
        }),
    }
}
