//! WKS addresses, protocol numbers, and service bitmaps (RFC 1035, Section 3.4.2).

use std::net::Ipv4Addr;

use crate::dns::record::{EncodeRdataError, ParseRecordValueError, Rdata, value};

/// IPv4 address and protocol length, preceding the service bitmap.
const WKS_PREFIX_LEN: usize = 5;

/// Bitmap length covering every 16-bit port, one bit per port.
const MAX_SERVICE_BITMAP_LEN: usize = (u16::MAX as usize + 1) / 8;

/// One IPv4 address and protocol with a validated service bitmap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WksRecordValue {
    address: Ipv4Addr,
    protocol: u8,
    services: Vec<u8>,
}

impl WksRecordValue {
    /// Parse `<IPv4> <protocol> [ports...]`, accepting TCP/UDP or a protocol number.
    pub fn parse(value: &str) -> Result<Self, ParseRecordValueError> {
        let mut fields = value.split_whitespace();
        let (Some(address), Some(protocol)) = (fields.next(), fields.next()) else {
            return Err(ParseRecordValueError::WksShape);
        };
        let address = address
            .parse::<Ipv4Addr>()
            .map_err(|_| ParseRecordValueError::WksAddress)?;
        let protocol = match protocol.to_ascii_uppercase().as_str() {
            "TCP" => 6,
            "UDP" => 17,
            _ => value::parse_u8_record_field("WKS protocol", protocol)?,
        };
        let mut services = Vec::new();

        for port in fields.filter(|field| !matches!(*field, "(" | ")")) {
            let port = usize::from(value::parse_u16_record_field("WKS port", port)?);
            let index = port / 8;
            if services.len() <= index {
                services.resize(index + 1, 0);
            }
            services[index] |= 0x80 >> (port % 8);
        }

        Ok(Self {
            address,
            protocol,
            services,
        })
    }

    /// Decode WKS wire fields, rejecting bitmap shapes BIND cannot load.
    pub fn from_rdata(rdata: &[u8]) -> Result<Self, ParseRecordValueError> {
        if !(WKS_PREFIX_LEN..=WKS_PREFIX_LEN + MAX_SERVICE_BITMAP_LEN).contains(&rdata.len()) {
            return Err(ParseRecordValueError::WksRdata);
        }

        // BIND rejects trailing zero bitmap bytes, which would prevent zone loading.
        if rdata.len() > WKS_PREFIX_LEN && rdata.last() == Some(&0) {
            return Err(ParseRecordValueError::WksBitmapPadding);
        }

        Ok(Self {
            address: Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]),
            protocol: rdata[4],
            services: rdata[WKS_PREFIX_LEN..].to_vec(),
        })
    }

    /// Return the identity used when an UPDATE replaces a WKS value (RFC 2136, Section 1.1.5).
    pub fn address_and_protocol(&self) -> (Ipv4Addr, u8) {
        (self.address, self.protocol)
    }

    /// Render the protocol and distinct ports as ordered numeric fields.
    pub fn to_text(&self) -> String {
        let mut value = format!("{} {}", self.address, self.protocol);

        for (index, byte) in self.services.iter().enumerate() {
            for bit in 0..8 {
                if byte & (0x80 >> bit) != 0 {
                    value.push_str(&format!(" {}", index * 8 + bit));
                }
            }
        }

        value
    }

    /// Encode the address, protocol, and original service bitmap.
    pub fn to_rdata(&self) -> Result<Rdata, EncodeRdataError> {
        Rdata::new(self.wire_bytes())
    }

    /// Join the fixed fields and bitmap without altering their octets.
    fn wire_bytes(&self) -> Vec<u8> {
        let mut bytes = self.address.octets().to_vec();
        bytes.push(self.protocol);
        bytes.extend_from_slice(&self.services);
        bytes
    }
}

#[cfg(test)]
mod tests;
