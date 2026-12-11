//! Own locally spawned test processes from startup through cleanup.

use std::process::{Child, Command, Stdio};
use std::time::Duration;
use std::{env, fs, io};

use tempfile::NamedTempFile;
use tokio::time::{self, Instant};

/// Proxy exclusions for the listeners owned by locally spawned fixtures.
const LOOPBACK_NO_PROXY: &str = "127.0.0.1,::1,localhost";

/// A local test process with its diagnostic output, stopped and reaped on drop.
#[derive(Debug)]
pub(crate) struct TestProcess {
    child: Child,
    log: NamedTempFile,
}

impl TestProcess {
    /// Start from the fixture's own configuration and capture stderr to a file.
    pub(crate) fn spawn(command: &mut Command) -> io::Result<Self> {
        let log = NamedTempFile::new()?;
        for (key, _) in
            env::vars_os().filter(|(key, _)| key.as_encoded_bytes().starts_with(b"BINDIZR_"))
        {
            command.env_remove(key);
        }
        let child = command
            .env("NO_PROXY", LOOPBACK_NO_PROXY)
            .env("no_proxy", LOOPBACK_NO_PROXY)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(log.reopen()?))
            .spawn()?;
        Ok(Self { child, log })
    }

    /// Return the process id supplied by the operating system.
    pub(crate) fn id(&self) -> u32 {
        self.child.id()
    }

    /// Read the child's stderr without changing its write position.
    pub(crate) fn diagnostics(&self) -> io::Result<String> {
        let bytes = fs::read(self.log.path())?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    /// Poll readiness while the owned child is live, collecting startup errors.
    pub(crate) async fn wait_for_startup<T>(
        &mut self,
        mut ready: impl FnMut(&Self) -> Option<T>,
    ) -> Result<T, String> {
        let deadline = Instant::now() + Duration::from_secs(10);
        let failure = loop {
            match self.child.try_wait() {
                Ok(Some(status)) => break format!("test process exited during startup: {status}"),
                Ok(None) => {}
                Err(error) => break format!("could not check test process: {error}"),
            }

            if let Some(value) = ready(self) {
                return Ok(value);
            }
            if Instant::now() >= deadline {
                break "test process did not become ready".to_string();
            }
            time::sleep(Duration::from_millis(100)).await;
        };

        let diagnostics = self.diagnostics().unwrap_or_else(|error| error.to_string());
        Err(format!("{failure}\n{diagnostics}"))
    }
}

impl Drop for TestProcess {
    /// Clean up even when readiness fails or the caller drops its future.
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(test)]
mod tests {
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
}
