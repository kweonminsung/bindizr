use crate::dns::name;
use crate::dns::record::{ParseRecordValueError, value};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CnameRecordValue<'a> {
    target: &'a str,
}

impl<'a> CnameRecordValue<'a> {
    /// Parse and validate a CNAME record value.
    pub fn parse(value: &'a str) -> Result<Self, ParseRecordValueError> {
        value::validate_domain_record_value("CNAME record value", value)?;

        Ok(Self { target: value })
    }

    /// Render a CNAME target in canonical text form.
    pub fn to_text(self) -> String {
        name::to_fqdn_lowercase(self.target)
    }
}

#[cfg(test)]
mod tests;
