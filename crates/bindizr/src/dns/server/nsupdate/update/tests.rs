use std::io;

use bindizr_core::dns::message::Rcode;
use bindizr_core::dns::nsupdate::parser::ValidateUpdateShapeError;
use bindizr_service::error::ErrorCode;

use super::*;

/// Verify that the complete parser and backend source chains are preserved through the
/// DNS boundary.
#[test]
fn update_errors_retain_sources_across_layers() {
    use std::error::Error;

    let error = UpdateError::from(NsupdateError::from(ValidateUpdateShapeError::NonzeroTtl));
    let nsupdate = error
        .source()
        .unwrap()
        .downcast_ref::<NsupdateError>()
        .unwrap();

    assert_eq!(nsupdate.rcode().ok(), Some(Rcode::FORMERR));
    assert_eq!(
        nsupdate
            .source()
            .unwrap()
            .downcast_ref::<ValidateUpdateShapeError>(),
        Some(&ValidateUpdateShapeError::NonzeroTtl)
    );

    let error = UpdateError::from(NsupdateError::from(ServiceError::internal_with_source(
        "storage failed",
        io::Error::other("storage"),
    )));
    let nsupdate = error
        .source()
        .unwrap()
        .downcast_ref::<NsupdateError>()
        .unwrap();

    assert_eq!(
        nsupdate.rcode().map_err(ServiceError::code),
        Err(ErrorCode::Internal)
    );
    let service = nsupdate
        .source()
        .unwrap()
        .downcast_ref::<ServiceError>()
        .unwrap();

    assert!(service.source().unwrap().is::<io::Error>());

    let error = UpdateError::from(TsigError::EmptySecret);

    assert!(matches!(
        error.source().unwrap().downcast_ref::<TsigError>(),
        Some(TsigError::EmptySecret)
    ));
}
