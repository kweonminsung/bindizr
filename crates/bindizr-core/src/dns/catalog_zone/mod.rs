//! Catalog member identities and schema-2 member extraction (RFC 9432).

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};

use aws_lc_rs::digest;
use aws_lc_rs::digest::SHA256;
use domain::base::iana::Rtype;
use domain::base::name::NameError;
use thiserror::Error;

use crate::dns::name::{MAX_WIRE_NAME_LEN, OwnerName, ParseNameError, WireName, ZoneName};
use crate::dns::query::TransferRecord;
use crate::dns::record::TxtRecordValue;
use crate::dns::{Serial, SoaInterval, Ttl};

/// Digest octets retained in stable catalog member IDs.
const MEMBER_ID_DIGEST_LEN: usize = 16;

/// Schema-2 subtree containing member PTR owners (RFC 9432, Section 4.1).
const MEMBER_SUBTREE: &str = "zones";

/// Wire space added before the catalog by one member ID and its subtree label.
const MEMBER_PREFIX_WIRE_LEN: usize = 1 + MEMBER_ID_DIGEST_LEN * 2 + 1 + MEMBER_SUBTREE.len();

/// Longest catalog name allowing every generated owner; the member prefix exceeds "version.".
pub(crate) const MAX_CATALOG_ZONE_WIRE_LEN: usize = MAX_WIRE_NAME_LEN - MEMBER_PREFIX_WIRE_LEN;

/// The virtual catalog's SOA metadata, without a managed-zone row or signing settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogZone {
    pub name: ZoneName,
    pub serial: Serial,
    pub default_ttl: Ttl,
    pub refresh: SoaInterval,
    pub retry: SoaInterval,
    pub expire: SoaInterval,
    pub minimum_ttl: Ttl,
}

/// Build a schema-2 member PTR owner, relative to the catalog zone, using the
/// same prefix startup validates.
pub(crate) fn catalog_member_owner_name(zone_name: &ZoneName) -> OwnerName {
    let member_id = zone_name_to_member_id(zone_name);
    OwnerName::from_row(&format!("{member_id}.{MEMBER_SUBTREE}"))
        .expect("catalog member ID and subtree are valid relative labels")
}

/// Build a stable member label from truncated SHA-256 (RFC 9432, Section 4.1).
pub(crate) fn zone_name_to_member_id(zone_name: &ZoneName) -> String {
    // A zone name is case-folded by construction (RFC 4343), so one zone has one id.
    let digest = digest::digest(&SHA256, zone_name.as_str().as_bytes());
    hex::encode(&digest.as_ref()[..MEMBER_ID_DIGEST_LEN])
}

/// Why a transferred catalog zone could not be read as one.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ExtractMemberZonesError {
    #[error("the catalog carries no apex NS record (RFC 9432, Section 4)")]
    MissingApexNs,
    #[error("the catalog carries no version record (RFC 9432, Section 4.2.1)")]
    MissingVersion,
    #[error("the catalog carries more than one version record (RFC 9432, Section 4.2.1)")]
    VersionNotSingular,
    #[error("the catalog's version is {found}, not \"2\" (RFC 9432, Section 4.2.1)")]
    UnsupportedVersion { found: String },
    #[error("invalid owner name '{name}': {source}")]
    OwnerName {
        name: String,
        #[source]
        source: ParseNameError,
    },
    #[error("member record at '{name}' does not hold a name")]
    MemberRdata {
        name: String,
        #[source]
        source: NameError,
    },
    #[error("member '{name}' is not a zone name: {source}")]
    MemberName {
        name: String,
        #[source]
        source: ParseNameError,
    },
    #[error("member node '{name}' holds more than one PTR record (RFC 9432, Section 4.1)")]
    MemberNodeNotSingular { name: String },
    #[error("zone '{name}' is listed under more than one member node (RFC 9432, Section 4.1)")]
    MemberRepeated { name: String },
}

/// Read sorted schema-2 members, ignoring duplicate records (RFC 5936, Section 2.2).
/// Reject conflicting versions, targets, or member nodes (RFC 9432, Sections 4.1–4.3).
pub fn extract_member_zones(
    records: &[TransferRecord],
    catalog_zone_name: &ZoneName,
) -> Result<Vec<ZoneName>, ExtractMemberZonesError> {
    let mut version = None;
    let mut apex_ns = false;
    let mut member_nodes: HashMap<Vec<u8>, ZoneName> = HashMap::new();
    let mut listed_zone_names: HashSet<&ZoneName> = HashSet::new();

    for record in records {
        let owner = OwnerName::parse_absolute_in_zone(&record.name, catalog_zone_name).map_err(
            |source| ExtractMemberZonesError::OwnerName {
                name: record.name.clone(),
                source,
            },
        )?;
        let labels = owner.labels();

        match record.rtype {
            Rtype::NS if owner.is_apex() => apex_ns = true,
            Rtype::TXT if labels.len() == 1 && labels[0].as_slice() == b"version" => {
                if version.is_some_and(|value| value != record.rdata.as_bytes()) {
                    return Err(ExtractMemberZonesError::VersionNotSingular);
                }

                version = Some(record.rdata.as_bytes());
            }
            Rtype::PTR if labels.len() == 2 && labels[1] == MEMBER_SUBTREE.as_bytes() => {
                let zone_name = WireName::from_octets(record.rdata.as_bytes().to_vec())
                    .map_err(|source| ExtractMemberZonesError::MemberRdata {
                        name: record.name.clone(),
                        source,
                    })?
                    .to_string();
                let member_zone_name = ZoneName::parse(&zone_name).map_err(|source| {
                    ExtractMemberZonesError::MemberName {
                        name: zone_name,
                        source,
                    }
                })?;

                match member_nodes.entry(labels[0].clone()) {
                    Entry::Occupied(entry) if entry.get() != &member_zone_name => {
                        return Err(ExtractMemberZonesError::MemberNodeNotSingular {
                            name: record.name.clone(),
                        });
                    }
                    Entry::Occupied(_) => {}
                    Entry::Vacant(entry) => {
                        entry.insert(member_zone_name);
                    }
                }
            }
            _ => {}
        }
    }

    match version {
        // One character-string, "2": the rdata is its length byte and the digit.
        Some(rdata) if rdata == [1, b'2'] => {}
        Some(rdata) => {
            // The whole value, every character-string of it, as a zone file
            // spells it; RDATA no TXT reading accepts is shown as it came.
            let found = TxtRecordValue::from_rdata(rdata).map_or_else(
                |_| String::from_utf8_lossy(rdata).into_owned(),
                |txt| txt.to_presentation(),
            );
            return Err(ExtractMemberZonesError::UnsupportedVersion { found });
        }
        None => return Err(ExtractMemberZonesError::MissingVersion),
    }

    // Different member IDs must not provision the same zone twice.
    let mut member_zone_names: Vec<ZoneName> = member_nodes.into_values().collect();

    for member_zone_name in &member_zone_names {
        if !listed_zone_names.insert(member_zone_name) {
            return Err(ExtractMemberZonesError::MemberRepeated {
                name: member_zone_name.to_string(),
            });
        }
    }

    // The AXFR client checks the SOA envelope; the catalog schema also needs
    // an apex NS (RFC 9432, Section 4), before any member is imported.
    if !apex_ns {
        return Err(ExtractMemberZonesError::MissingApexNs);
    }

    member_zone_names.sort();

    Ok(member_zone_names)
}

#[cfg(test)]
mod tests;
