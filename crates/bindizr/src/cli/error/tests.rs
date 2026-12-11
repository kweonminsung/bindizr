use std::io;

use super::*;

/// Verify that exit codes separate the classes a script branches on.
#[test]
fn exit_codes_distinguish_failure_classes() {
    let code = |code| CliError::from_daemon(code, String::new()).exit_code();

    assert_eq!(code(ErrorCode::ZoneNotFound), EXIT_NOT_FOUND);
    assert_eq!(code(ErrorCode::RecordConflict), EXIT_CONFLICT);
    assert_eq!(code(ErrorCode::Forbidden), EXIT_DENIED);
    assert_eq!(code(ErrorCode::InvalidInput), EXIT_FAILURE);

    // LSB reserves 7 for NOTRUNNING and 6 for NOTCONFIGURED;
    // the systemd unit also depends on RestartPreventExitStatus=6.
    assert_eq!(
        CliError::daemon_unreachable(io::Error::other("connection refused")).exit_code(),
        7
    );
    assert_eq!(
        CliError::request("malformed response").exit_code(),
        EXIT_FAILURE
    );
    assert_eq!(
        CliError::configuration(io::Error::other("missing field `mname`")).exit_code(),
        6
    );
}

/// Verify that local rendering and transport failures retain an inspectable cause.
#[test]
fn local_failure_preserves_the_source() {
    use std::error::Error;

    let error = CliError::request_with_source(
        "failed to read the response",
        io::Error::new(io::ErrorKind::UnexpectedEof, "socket closed"),
    );

    assert_eq!(error.exit_code(), EXIT_FAILURE);
    let source = error.source().unwrap().downcast_ref::<io::Error>().unwrap();

    assert_eq!(source.kind(), io::ErrorKind::UnexpectedEof);
}
