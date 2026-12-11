/// How an SOA query ended, as the SOA counter labels it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SoaResult {
    Ok,
    Refused,
    NotAuth,
    Truncated,
    Failed,
}

impl SoaResult {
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
