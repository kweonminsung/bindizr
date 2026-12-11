use std::error::Error as _;

use bindizr_core::config::TlsFiles;
use rustls::pki_types::pem;

use super::*;
use crate::tls::TlsCertificate;

/// Verify that a TLS reload failure retains its read cause, error code, and message.
#[test]
fn tls_reload_failure_preserves_source_and_response() {
    let directory = tempfile::tempdir().unwrap();
    let cert_file = directory.path().join("missing-cert.pem");
    let key_file = directory.path().join("missing-key.pem");
    let source = TlsCertificate::load(TlsFiles {
        cert_file: cert_file.to_str().unwrap(),
        key_file: key_file.to_str().unwrap(),
    })
    .unwrap_err();
    let reload = ReloadError::from(source);
    let message = reload.to_string();

    let error = ServiceError::from(reload);

    assert_eq!(error.code(), ErrorCode::InvalidInput);
    assert_eq!(error.to_string(), message);
    let reload = error
        .source()
        .unwrap()
        .downcast_ref::<ReloadError>()
        .unwrap();
    let certificate = reload
        .source()
        .unwrap()
        .downcast_ref::<LoadCertificateError>()
        .unwrap();
    let read = certificate
        .source()
        .unwrap()
        .downcast_ref::<pem::Error>()
        .unwrap();
    assert!(matches!(read, pem::Error::Io(error) if error.kind() == io::ErrorKind::NotFound));
}

/// Verify that the supervisor can distinguish a stopped listener from its serving error.
#[test]
fn server_stopped_preserves_the_listener_error() {
    let failure = ServeError::from(io::Error::new(io::ErrorKind::BrokenPipe, "listener lost"));
    let error = server_stopped("API server", Ok(Err(failure)));
    let source = error
        .source()
        .unwrap()
        .source()
        .unwrap()
        .downcast_ref::<io::Error>()
        .unwrap();
    assert_eq!(source.kind(), io::ErrorKind::BrokenPipe);
    assert!(matches!(
        server_stopped("API server", Ok(Ok(()))),
        DaemonError::ServerStopped { name: "API server" }
    ));
}
