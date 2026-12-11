use super::*;

/// Verify that the Docker fixture accepts only endpoints on the local host.
#[test]
fn compose_rejects_remote_engine_endpoints() {
    for endpoint in [
        "unix:///var/run/docker.sock",
        "tcp://127.0.0.1:2375",
        "tcp://[::1]:2375",
        "tcp://localhost:2375",
    ] {
        assert!(is_loopback_engine(endpoint), "{endpoint}");
    }
    for endpoint in ["tcp://192.0.2.4:2375", "ssh://host.example", ""] {
        assert!(!is_loopback_engine(endpoint), "{endpoint}");
    }
}
