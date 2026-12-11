use crate::dns::name;
use crate::dns::record::{ParseRecordValueError, value};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NsRecordValue<'a> {
    target: &'a str,
}

impl<'a> NsRecordValue<'a> {
    /// Parse and validate a NS record value.
    pub fn parse(value: &'a str) -> Result<Self, ParseRecordValueError> {
        value::validate_domain_record_value("NS record value", value)?;

        Ok(Self { target: value })
    }

    /// Render the NS value in canonical text form.
    pub fn to_text(self) -> String {
        name::to_fqdn_lowercase(self.target)
    }
}

#[cfg(test)]
mod tests;
