use super::*;

/// Verify that cancelling readiness also stops and reaps the fixture process.
#[tokio::test]
async fn cancelling_startup_reaps_the_child() {
    let mut child = TestProcess::spawn(Command::new("/bin/sleep").arg("30")).unwrap();
    let pid = child.id().to_string();
    let startup = async move { child.wait_for_startup(|_| None::<()>).await };
    assert!(
        time::timeout(Duration::from_millis(50), startup)
            .await
            .is_err()
    );

    let remaining = Command::new("/bin/ps")
        .args(["-o", "pid=", "-p", &pid])
        .output()
        .unwrap();
    assert!(
        remaining.stdout.is_empty(),
        "process {pid} was left running"
    );
}
