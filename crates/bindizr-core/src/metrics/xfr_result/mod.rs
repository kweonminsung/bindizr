/// How a zone transfer request ended, as the transfer counter labels it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XfrResult {
    Ok,
    Refused,
    NotAuth,
    /// An answer over UDP that leaves the requested transfer for TCP.
    Truncated,
    Failed,
}

impl XfrResult {
    pub(crate) const ALL: [Self; 5] = [
        Self::Ok,
        Self::Refused,
        Self::NotAuth,
        Self::Truncated,
        Self::Failed,
    ];

    /// Return the canonical text representation.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Refused => "refused",
            Self::NotAuth => "notauth",
            Self::Truncated => "truncated",
            Self::Failed => "failed",
        }
    }
}

#[cfg(test)]
mod tests;
