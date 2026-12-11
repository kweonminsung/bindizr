//! The zone's `parent_ns_addrs` setting: the parent nameservers its DS is
//! asked from, as the operator spells them.

use bindizr_core::dns::address;

use crate::error::ServiceError;

/// The width of the `zones.parent_ns_addrs` column.
const MAX_PARENT_NS_ADDRS_LEN: usize = 1024;

/// Normalize parent `host[:port]` entries into comma-separated storage; DS probes need a nonempty list.
pub(crate) fn normalize(entries: &[String]) -> Result<String, ServiceError> {
    let entries: Vec<&str> = entries
        .iter()
        .map(|entry| entry.trim())
        .filter(|entry| !entry.is_empty())
        .collect();

    if entries.is_empty() {
        return Err(ServiceError::invalid_input(
            "give at least one parent nameserver as host[:port]",
        ));
    }

    for entry in &entries {
        if !address::is_address_target(entry) {
            return Err(ServiceError::invalid_input(format!(
                "parent address '{entry}' must be host[:port] with a numeric port"
            )));
        }
    }

    let joined = entries.join(",");

    if joined.len() > MAX_PARENT_NS_ADDRS_LEN {
        return Err(ServiceError::invalid_input(format!(
            "parent nameserver list is {} characters; at most {MAX_PARENT_NS_ADDRS_LEN} are stored",
            joined.len()
        )));
    }

    Ok(joined)
}

/// Split a stored parent nameserver list into its entries.
pub(crate) fn split(stored: &str) -> Vec<String> {
    stored.split(',').map(str::to_string).collect()
}

#[cfg(test)]
mod tests;
