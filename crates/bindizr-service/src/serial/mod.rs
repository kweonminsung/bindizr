//! Serial generation uses the complete DNS serial space, wrapping past the
//! maximum to one, never zero (RFC 2136, Section 7.11).

use bindizr_core::dns::Serial;

/// Start at one or advance modulo 2^32 (RFC 1982, Section 3.1), skipping zero.
pub(crate) fn generate_serial(current_serial: Option<Serial>) -> Serial {
    current_serial.map_or(Serial::from(1), Serial::next)
}

#[cfg(test)]
mod tests;
