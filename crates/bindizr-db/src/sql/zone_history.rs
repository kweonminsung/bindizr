use bindizr_core::dns::Serial;
use bindizr_core::model::zone_version::VersionFilter;

/// Select visible versions from zone_versions v joined to its zone z.
pub(crate) fn version_filter_sql(filter: VersionFilter) -> &'static str {
    match filter {
        VersionFilter::All => "",
        VersionFilter::ExcludePastSignerOnly => {
            r#"
              AND (
                  v.serial = z.serial
                  OR EXISTS (
                      SELECT 1 FROM zone_record_changes j
                      WHERE j.zone_id = v.zone_id AND j.serial = v.serial AND j.derived = FALSE
                  )
                  OR NOT EXISTS (
                      SELECT 1 FROM zone_record_changes j
                      WHERE j.zone_id = v.zone_id AND j.serial = v.serial
                  )
              )"#
        }
    }
}

/// Render the RFC 1982 predicate for history outside the current serial's half-range.
pub(crate) fn outside_serial_window_sql(current: &'static str) -> String {
    let modulus = i64::from(Serial::MAX) + 1;
    let half_range = modulus / 2;
    format!("(({current} - serial + {modulus}) % {modulus}) >= {half_range}")
}
