use super::*;

/// Verify that only the daemon's own user and root count as trusted peers.
#[test]
fn is_trusted_peer_admits_own_user_and_root() {
    assert!(is_trusted_peer(10001, 10001));
    assert!(is_trusted_peer(0, 10001));
    assert!(!is_trusted_peer(1000, 10001));
    // The daemon running as root admits root, and nobody else.
    assert!(is_trusted_peer(0, 0));
    assert!(!is_trusted_peer(1000, 0));
}

/// Verify that root's trust in another user's daemon stops at the primary socket.
#[test]
fn is_trusted_daemon_extends_root_to_the_primary_socket_only() {
    assert!(is_trusted_daemon(10001, 0, SOCKET_FILE_PATH));
    assert!(is_trusted_daemon(0, 0, FALLBACK_SOCKET_FILE_PATH));
    assert!(!is_trusted_daemon(10001, 0, FALLBACK_SOCKET_FILE_PATH));
    assert!(is_trusted_daemon(1000, 1000, FALLBACK_SOCKET_FILE_PATH));
    assert!(is_trusted_daemon(0, 1000, SOCKET_FILE_PATH));
    assert!(!is_trusted_daemon(10001, 1000, SOCKET_FILE_PATH));
    assert!(!is_trusted_daemon(10001, 1000, FALLBACK_SOCKET_FILE_PATH));
}
