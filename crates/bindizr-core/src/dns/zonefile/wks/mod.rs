//! Adapt native WKS text to the generic wire syntax understood by `domain`.

use std::iter;
use std::ops::Range;
use std::str::FromStr;

use domain::base::iana::Rtype;
use thiserror::Error;

use crate::dns::record::{EncodeRdataError, ParseRecordValueError, WksRecordValue};

/// Why native WKS text could not be prepared for the zone-file parser.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RewriteNativeRecordsError {
    #[error("unexpected ')' in zone file")]
    UnexpectedClosingParenthesis,
    #[error("unterminated parentheses, quote, or escape in zone file")]
    UnterminatedEntry,
    #[error("{line}: WKS: {source}")]
    Value {
        line: usize,
        #[source]
        source: ParseRecordValueError,
    },
    #[error("{line}: WKS: {source}")]
    Rdata {
        line: usize,
        #[source]
        source: EncodeRdataError,
    },
}

/// Rewrite native WKS records in generic wire syntax, preserving other records and source lines.
pub(crate) fn rewrite_native_records(content: &str) -> Result<String, RewriteNativeRecordsError> {
    let mut output = String::with_capacity(content.len());
    let mut fields = Vec::new();
    let mut entry_start = 0;
    let mut token_start = None;
    let mut quoted = false;
    let mut escaped = false;
    let mut comment = false;
    let mut depth = 0usize;

    for (index, byte) in content.bytes().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }

        if comment {
            if byte != b'\n' {
                continue;
            }
            comment = false;
        } else if byte == b'\\' {
            token_start.get_or_insert(index);
            escaped = true;
            continue;
        } else if byte == b'"' {
            token_start.get_or_insert(index);
            quoted = !quoted;
            continue;
        } else if !quoted && byte == b';' {
            if let Some(start) = token_start.take() {
                fields.push(start..index);
            }
            comment = true;
            continue;
        }

        if quoted {
            continue;
        }

        if byte.is_ascii_whitespace() || matches!(byte, b'(' | b')') {
            if let Some(start) = token_start.take() {
                fields.push(start..index);
            }

            match byte {
                b'(' => depth += 1,
                b')' => {
                    depth = depth
                        .checked_sub(1)
                        .ok_or(RewriteNativeRecordsError::UnexpectedClosingParenthesis)?;
                }
                _ => {}
            }

            if byte == b'\n' && depth == 0 {
                append_entry(&mut output, content, entry_start..index + 1, &fields)?;
                fields.clear();
                entry_start = index + 1;
            }
        } else {
            token_start.get_or_insert(index);
        }
    }

    if depth != 0 || quoted || escaped {
        return Err(RewriteNativeRecordsError::UnterminatedEntry);
    }

    if let Some(start) = token_start {
        fields.push(start..content.len());
    }

    append_entry(&mut output, content, entry_start..content.len(), &fields)?;

    Ok(output)
}

/// Convert a WKS entry without treating type-like text inside another record as a header.
fn append_entry(
    output: &mut String,
    content: &str,
    entry: Range<usize>,
    fields: &[Range<usize>],
) -> Result<(), RewriteNativeRecordsError> {
    let original = &content[entry.clone()];
    let owner_fields = usize::from(!original.starts_with(char::is_whitespace));
    let is_directive = fields
        .first()
        .is_some_and(|field| content[field.clone()].starts_with('$'));
    let record_type = fields
        .iter()
        .enumerate()
        .skip(owner_fields)
        .take(3)
        .find_map(|(index, field)| {
            Rtype::from_str(&content[field.clone()])
                .ok()
                .map(|rtype| (index, rtype))
        });
    let Some((type_index, Rtype::WKS)) = record_type.filter(|_| !is_directive) else {
        output.push_str(original);
        return Ok(());
    };
    let data_fields = &fields[type_index + 1..];

    if data_fields
        .first()
        .is_some_and(|field| &content[field.clone()] == r"\#")
    {
        output.push_str(original);
        return Ok(());
    }

    let value = data_fields
        .iter()
        .map(|field| &content[field.clone()])
        .collect::<Vec<_>>()
        .join(" ");
    let line = || {
        content[..entry.start]
            .bytes()
            .filter(|byte| *byte == b'\n')
            .count()
            + 1
    };
    let parsed =
        WksRecordValue::parse(&value).map_err(|source| RewriteNativeRecordsError::Value {
            line: line(),
            source,
        })?;
    let rdata = parsed
        .to_rdata()
        .map_err(|source| RewriteNativeRecordsError::Rdata {
            line: line(),
            source,
        })?;
    let data_start = fields[type_index].end;
    output.push_str(&content[entry.start..data_start]);
    output.push_str(&format!(
        r" \# {} {}",
        rdata.as_bytes().len(),
        hex::encode_upper(rdata.as_bytes())
    ));
    output.extend(iter::repeat_n(
        '\n',
        content[data_start..entry.end]
            .bytes()
            .filter(|byte| *byte == b'\n')
            .count(),
    ));

    Ok(())
}

#[cfg(test)]
mod tests;
