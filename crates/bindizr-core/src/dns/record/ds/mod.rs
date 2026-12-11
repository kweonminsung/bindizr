//! DS record values (RFC 4034, Section 5): a child zone's key digest, entered
//! by the operator at the delegation point.

use domain::base::iana::SecurityAlgorithm;

use crate::dns::dnssec::KeyTag;
use crate::dns::record::value::MAX_RECORD_RDATA;
use crate::dns::record::{EncodeRdataError, ParseRecordValueError, Rdata, value};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DsRecordValue {
    key_tag: KeyTag,
    algorithm: u8,
    digest_type: u8,
    digest: Vec<u8>,
}

impl DsRecordValue {
    /// Hold a DS computed from a key: its tag, algorithm number, digest type
    /// and the digest itself (RFC 4034, Section 5.1).
    pub fn new(key_tag: KeyTag, algorithm: u8, digest_type: u8, digest: Vec<u8>) -> Self {
        Self {
            key_tag,
            algorithm,
            digest_type,
            digest,
        }
    }

    /// Parse `<key tag> <algorithm> <digest type> <digest>`: the algorithm a
    /// number or mnemonic (RFC 4034, Section 5.3), the hex digest groupable as `dig` prints.
    pub fn parse(value: &str) -> Result<Self, ParseRecordValueError> {
        let mut fields = value.split_whitespace();
        let (Some(key_tag), Some(algorithm), Some(digest_type)) =
            (fields.next(), fields.next(), fields.next())
        else {
            return Err(ParseRecordValueError::DsShape {
                value: value.to_string(),
            });
        };
        // The IANA DNS Security Algorithm Numbers registry, as `domain` carries it.
        let algorithm = match SecurityAlgorithm::from_mnemonic(algorithm.as_bytes()) {
            Some(mnemonic) => mnemonic.to_int(),
            None => value::parse_u8_record_field("DS algorithm", algorithm)?,
        };

        Ok(Self {
            key_tag: KeyTag::from(value::parse_u16_record_field("DS key tag", key_tag)?),
            algorithm,
            digest_type: value::parse_u8_record_field("DS digest type", digest_type)?,
            digest: value::parse_hex_record_field("DS digest", fields)?,
        })
    }

    /// Validate the fields of this DS value.
    pub fn validate(&self) -> Result<(), ParseRecordValueError> {
        // Bounded so the record fits one transfer message beside its 4 fixed
        // RDATA bytes; enforced here so a stored row cannot poison an AXFR.
        const MAX_DIGEST: usize = MAX_RECORD_RDATA - 4;

        // Digest lengths are fixed per type (RFC 4509 for SHA-256); a wrong
        // length is a broken delegation, not a serveable record.
        let expected = match self.digest_type {
            1 => Some(20),
            2 => Some(32),
            4 => Some(48),
            _ => None,
        };

        if let Some(expected) = expected
            && self.digest.len() != expected
        {
            return Err(ParseRecordValueError::DsDigestLength {
                digest_type: self.digest_type,
                expected,
                len: self.digest.len(),
            });
        }

        if self.digest.len() > MAX_DIGEST {
            return Err(ParseRecordValueError::DsDigestTooLong {
                max: MAX_DIGEST,
                len: self.digest.len(),
            });
        }

        Ok(())
    }

    /// Return the digest octets.
    pub fn digest(&self) -> &[u8] {
        &self.digest
    }

    /// Render the DS value in canonical text form.
    pub fn to_text(&self) -> String {
        format!(
            "{} {} {} {}",
            self.key_tag,
            self.algorithm,
            self.digest_type,
            hex::encode_upper(&self.digest)
        )
    }

    /// Encode the stored value as wire RDATA (RFC 4034, Section 5.1).
    pub fn to_rdata(&self) -> Result<Rdata, EncodeRdataError> {
        let mut rdata = Vec::with_capacity(4 + self.digest.len());
        rdata.extend_from_slice(&self.key_tag.as_u16().to_be_bytes());
        rdata.push(self.algorithm);
        rdata.push(self.digest_type);
        rdata.extend_from_slice(&self.digest);

        Rdata::new(rdata)
    }
}

#[cfg(test)]
mod tests;
