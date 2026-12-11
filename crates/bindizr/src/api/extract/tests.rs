use std::error::Error;

use axum::body::Body;
use axum::extract::rejection::QueryRejection;
use axum::http::Request;
use bindizr_service::error::ErrorCode;
use bindizr_service::types::DeleteRecordsRequest;

use super::*;

/// Verify that a misspelled query key is rejected, naming the key.
#[tokio::test]
async fn query_rejects_unknown_key_by_name() {
    // Dropping a key the filter does not declare would widen this delete
    // to every type at the name.
    let (mut parts, _) = Request::builder()
        .uri("/records?zone_name=example.com&name=www&record_type=A")
        .body(Body::empty())
        .unwrap()
        .into_parts();

    let error = Query::<DeleteRecordsRequest>::from_request_parts(&mut parts, &())
        .await
        .unwrap_err();

    assert_eq!(error.code(), ErrorCode::InvalidInput);
    assert!(
        error
            .source()
            .and_then(|source| source.downcast_ref::<QueryRejection>())
            .is_some()
    );
    assert!(
        error.to_string().contains("unknown field `record_type`"),
        "{error}"
    );
    assert!(!format!("{error:#?}").contains("record_type"));
}

/// Verify that the spelled-out filter still parses, keys and all.
#[tokio::test]
async fn query_accepts_known_keys() {
    let (mut parts, _) = Request::builder()
        .uri("/records?zone_name=example.com&name=www&type=A&dry_run=true")
        .body(Body::empty())
        .unwrap()
        .into_parts();

    let Query(request) = Query::<DeleteRecordsRequest>::from_request_parts(&mut parts, &())
        .await
        .unwrap();

    assert_eq!(request.record_type.as_deref(), Some("A"));
    assert!(request.dry_run);
}
