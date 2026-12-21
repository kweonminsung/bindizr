use std::fs;
use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt;

use tokio::net::UnixListener;

use super::*;

/// Verify that a pathname with an unsafe parent is refused before using the stream.
#[tokio::test]
async fn connect_at_path_requires_a_private_directory() {
    let directory = tempfile::tempdir().unwrap();
    let socket_path = directory.path().join("bindizr.sock");
    let socket_path = socket_path.to_str().unwrap();
    let _listener = UnixListener::bind(socket_path).unwrap();
    for mode in [0o770, 0o707] {
        fs::set_permissions(directory.path(), Permissions::from_mode(mode)).unwrap();
        let error = connect_at_path(socket_path).await.unwrap_err();

        assert!(matches!(
            error,
            ConnectSocketPathError::UnsafeDirectory { .. }
        ));
        assert!(error.allows_fallback());
    }

    fs::set_permissions(directory.path(), Permissions::from_mode(0o700)).unwrap();
    assert!(connect_at_path(socket_path).await.is_ok());
}

/// Verify that a malformed candidate is not classified as an unavailable socket.
#[tokio::test]
async fn connect_at_path_rejects_parentless_path() {
    let error = connect_at_path("/").await.unwrap_err();

    assert!(matches!(error, ConnectSocketPathError::InvalidPath(_)));
    assert!(!error.allows_fallback());
}
