use crate::dns::name;
use crate::dns::record::{ParseRecordValueError, value};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PtrRecordValue<'a> {
    target: &'a str,
}

impl<'a> PtrRecordValue<'a> {
    /// Parse and validate a PTR record value.
    pub fn parse(value: &'a str) -> Result<Self, ParseRecordValueError> {
        value::validate_domain_record_value("PTR record value", value)?;

        Ok(Self { target: value })
    }

    /// Render the PTR value in canonical text form.
    pub fn to_text(self) -> String {
        name::to_fqdn_lowercase(self.target)
    }
}

#[cfg(test)]
mod tests;
