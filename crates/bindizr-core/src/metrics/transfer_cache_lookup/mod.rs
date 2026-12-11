/// Whether a transfer cache lookup found its entry, as the lookup counter labels it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TransferCacheLookup {
    Hit,
    Miss,
}

impl TransferCacheLookup {
    pub(crate) const ALL: [Self; 2] = [Self::Hit, Self::Miss];

    /// Return the canonical text representation.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Hit => "hit",
            Self::Miss => "miss",
        }
    }
}

#[cfg(test)]
mod tests;
