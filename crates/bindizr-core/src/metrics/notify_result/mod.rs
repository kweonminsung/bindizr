/// How an outbound NOTIFY ended, as the NOTIFY counter labels it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotifyResult {
    Ok,
    Failed,
    /// Nothing was sent, so it is kept apart from the send failures it would
    /// otherwise inflate.
    ResolveFailed,
}

impl NotifyResult {
    pub(crate) const ALL: [Self; 3] = [Self::Ok, Self::Failed, Self::ResolveFailed];

    /// Return the canonical text representation.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Failed => "failed",
            Self::ResolveFailed => "resolve_failed",
        }
    }
}

#[cfg(test)]
mod tests;
