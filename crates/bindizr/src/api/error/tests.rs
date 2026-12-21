use axum::body::Body;
use axum::extract::FromRequest;
use axum::http::Request;
use bindizr_service::types::CreateRecordRequest;

use super::*;

/// Verify that a field with the wrong value type is rejected by name.
#[tokio::test]
async fn body_rejects_wrong_field_type_by_name() {
    let request = Request::builder()
        .method("POST")
        .uri("/records")
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{"name":"www","type":"A","value":"192.0.2.1","zone_name":"example.com","ttl":"fixture-value"}"#,
        ))
        .unwrap();

    let rejection = Json::<CreateRecordRequest>::from_request(request, &())
        .await
        .unwrap_err();
    let error = ApiError::from(rejection);

    assert_eq!(error.code(), ErrorCode::InvalidJsonBody);
    assert!(
        std::error::Error::source(&error)
            .and_then(|source| source.downcast_ref::<JsonRejection>())
            .is_some()
    );
    assert!(error.to_string().contains("ttl"), "{error}");
    assert!(!format!("{error:#?}").contains("fixture-value"));
}
