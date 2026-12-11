use crate::dns::name;
use crate::dns::record::{ParseRecordValueError, value};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnameRecordValue<'a> {
    target: &'a str,
}

impl<'a> DnameRecordValue<'a> {
    /// Parse and validate a DNAME record value.
    pub fn parse(value: &'a str) -> Result<Self, ParseRecordValueError> {
        value::validate_domain_record_value("DNAME record value", value)?;

        Ok(Self { target: value })
    }

    /// Render the DNAME value in canonical text form.
    pub fn to_text(self) -> String {
        name::to_fqdn(self.target)
    }
}

#[cfg(test)]
mod tests;
