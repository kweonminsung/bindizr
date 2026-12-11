use std::fmt;

use super::*;

/// Verify that an order by ends on the row id, in the sort's own direction.
#[test]
fn order_by_breaks_ties_by_id_in_the_same_direction() {
    // LIMIT/OFFSET over a non-unique sort would let tied rows swap between
    // pages, dropping or repeating one.
    assert_eq!(
        ZoneSortField::Serial.order_by_sql(SortOrder::Desc),
        "ORDER BY serial DESC, id DESC"
    );
    assert_eq!(
        RecordSortField::default().order_by_sql(SortOrder::default()),
        "ORDER BY r.name ASC, r.id ASC"
    );
    assert_eq!(
        AccessLogSortField::ClientIp.order_by_sql(SortOrder::Asc),
        "ORDER BY client_ip ASC, id ASC"
    );
    assert_eq!(
        TransferLogSortField::default().order_by_sql(SortOrder::Desc),
        "ORDER BY t.created_at DESC, t.id DESC"
    );
}

/// Verify that every sort field and order parses from its `as_str`, in any case.
#[test]
fn sort_fields_spell_themselves_once() {
    /// Assert that each value reads back from its spelling, lower and upper case.
    fn assert_round_trip<T>(values: &[T], as_str: fn(T) -> &'static str)
    where
        T: Copy + PartialEq + fmt::Debug + FromStr<Err = ParseSortError>,
    {
        for value in values {
            let text = as_str(*value);

            assert_eq!(text.parse::<T>(), Ok(*value), "{text}");
            assert_eq!(text.to_ascii_uppercase().parse::<T>(), Ok(*value), "{text}");
        }
    }

    assert_round_trip(&ZoneSortField::ALL, ZoneSortField::as_str);
    assert_round_trip(&RecordSortField::ALL, RecordSortField::as_str);
    assert_round_trip(&ActivityLogSortField::ALL, ActivityLogSortField::as_str);
    assert_round_trip(&AccessLogSortField::ALL, AccessLogSortField::as_str);
    assert_round_trip(&TransferLogSortField::ALL, TransferLogSortField::as_str);
    assert_round_trip(&SortOrder::ALL, SortOrder::as_str);
}

/// Verify that a rejected sort lists the vocabulary it accepts.
#[test]
fn parse_rejects_unknown_values_listing_every_accepted_one() {
    assert_eq!(
        "method".parse::<ZoneSortField>().unwrap_err().to_string(),
        "unknown sort field 'method': expected name, serial, default_ttl, or created_at"
    );
    assert_eq!(
        "up".parse::<SortOrder>().unwrap_err().to_string(),
        "unknown sort order 'up': expected asc or desc"
    );
}
