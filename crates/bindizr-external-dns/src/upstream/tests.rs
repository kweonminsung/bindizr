use std::error::Error;

use tokio::net::TcpListener;

use super::*;

/// Verify that the client and its transport failures format without credentials.
#[tokio::test]
async fn client_diagnostics_omit_request_url_and_token() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let client = UpstreamClient::new(
        format!("http://{addr}/dummy-path-secret")
            .parse::<BindizrUrl>()
            .unwrap(),
        Some("dummy-api-token".to_string().into()),
        2,
        None,
    )
    .unwrap();
    let error = client.list_domains().await.unwrap_err();
    let UpstreamError::Unreachable(http_error) = &error else {
        panic!("expected a transport failure: {error}");
    };
    let source = http_error.source().unwrap();
    let source = source.downcast_ref::<reqwest::Error>().unwrap();
    assert!(source.url().is_none());

    let diagnostics = format!("{client:?} {client:#?} {error} {error:?} {error:#?} {source:?}");
    assert!(diagnostics.contains("bindizr is unreachable"));
    assert!(!diagnostics.contains("dummy-path-secret"));
    assert!(!diagnostics.contains("dummy-api-token"));
}
