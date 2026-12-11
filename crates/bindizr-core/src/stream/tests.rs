use super::*;

/// A sink whose every write fails with one kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FailingSink(ErrorKind);

impl Write for FailingSink {
    /// Fail with this sink's kind.
    fn write(&mut self, _buffer: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(self.0, "sink failed"))
    }

    /// Return at once; nothing is buffered.
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Verify that a closed pipe is quiet while any other failure is kept.
#[test]
fn stream_write_accepts_broken_pipe_and_preserves_other_errors() {
    let closed = AtomicBool::new(false);
    write(&closed, &mut FailingSink(ErrorKind::BrokenPipe), "x");

    assert!(
        closed.load(Ordering::Relaxed),
        "the stream is done either way"
    );
    assert!(write_failure().is_none(), "the reader chose to stop");

    let closed = AtomicBool::new(false);
    write(&closed, &mut FailingSink(ErrorKind::StorageFull), "x");

    assert!(closed.load(Ordering::Relaxed));
    assert!(
        write_failure().is_some_and(|error| error.to_string().contains("sink failed")),
        "lost output must be reported: {:?}",
        write_failure()
    );
}
