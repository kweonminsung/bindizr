use std::error::Error;
use std::io;

use super::*;

/// Verify that parser failures are preserved while retaining their FORMERR classification.
#[test]
fn parser_errors_retain_their_sources() {
    let shape = ValidateUpdateShapeError::NonzeroTtl;
    let error = NsupdateError::from(shape);

    assert_eq!(error.rcode().ok(), Some(Rcode::FORMERR));
    assert_eq!(
        error
            .source()
            .unwrap()
            .downcast_ref::<ValidateUpdateShapeError>(),
        Some(&shape)
    );

    let parse = ParseUpdateError::Rdata { record_type: "A" };
    let error = NsupdateError::from(parse.clone());

    assert_eq!(error.rcode().ok(), Some(Rcode::FORMERR));
    assert_eq!(
        error.source().unwrap().downcast_ref::<ParseUpdateError>(),
        Some(&parse)
    );
}

/// Verify that caller and backend failures stay typed and reach the transport
/// unclassified, for it to map their codes.
#[test]
fn service_errors_retain_their_sources_and_codes() {
    for source in [
        ServiceError::forbidden("denied"),
        ServiceError::internal_with_source("storage failed", io::Error::other("storage")),
    ] {
        let code = source.code();
        let message = source.to_string();
        let error = NsupdateError::from(source);

        assert_eq!(error.rcode().map_err(ServiceError::code), Err(code));
        assert_eq!(error.to_string(), message);
        let service = error
            .source()
            .unwrap()
            .downcast_ref::<ServiceError>()
            .unwrap();

        if code.is_internal() {
            assert!(service.source().unwrap().is::<io::Error>());
        }
    }
}
