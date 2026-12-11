use super::*;

/// Wrap plain numbers as serials.
fn serials(values: &[u32]) -> Vec<Serial> {
    values.iter().copied().map(Serial::from).collect()
}

/// Verify that a delta covering every step is valid.
#[test]
fn ixfr_delta_accepts_complete_history() {
    assert_eq!(
        validate_delta(
            Serial::from(10),
            Serial::from(12),
            &serials(&[11, 12]),
            &serials(&[10, 11, 12])
        ),
        Ok(())
    );
}

/// Verify that versions at or below the client serial are not steps.
#[test]
fn ixfr_delta_ignores_versions_at_or_before_client_serial() {
    // The inclusive range may contain older versions; only later ones are steps.
    assert_eq!(
        validate_delta(
            Serial::from(10),
            Serial::from(12),
            &serials(&[11, 12]),
            &serials(&[8, 9, 10, 11, 12])
        ),
        Ok(())
    );
}

/// Verify that changes ending before the current serial falls back.
#[test]
fn ixfr_delta_falls_back_when_changes_miss_current_serial() {
    // Incomplete history must not advance the secondary past its content.
    assert!(
        validate_delta(
            Serial::from(10),
            Serial::from(12),
            &serials(&[11]),
            &serials(&[10, 11, 12])
        )
        .is_err()
    );
}

/// Verify that a missing SOA for the client serial falls back.
#[test]
fn ixfr_delta_falls_back_when_client_soa_is_missing() {
    // The first deletion section needs the client's SOA (RFC 1995, Section 4).
    assert!(
        validate_delta(
            Serial::from(10),
            Serial::from(12),
            &serials(&[11, 12]),
            &serials(&[11, 12])
        )
        .is_err()
    );
}

/// Verify that a missing change step refuses IXFR and identifies the gap.
#[test]
fn ixfr_delta_reports_missing_step() {
    // The version proves serial 11 occurred; omitting its changes would corrupt the replay.
    assert_eq!(
        validate_delta(
            Serial::from(10),
            Serial::from(12),
            &serials(&[12]),
            &serials(&[10, 11, 12]),
        ),
        Err(ValidateDeltaError::StepsDiffer {
            change_serials: serials(&[12]),
            client: Serial::from(10),
            steps: serials(&[11, 12]),
        })
    );
}
