/// How a scheduler pass ended, as the scheduler counter labels it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedulerResult {
    Ok,
    Failed,
    /// The pass unwound; the scheduler itself survived.
    Panicked,
}

impl SchedulerResult {
    pub(crate) const ALL: [Self; 3] = [Self::Ok, Self::Failed, Self::Panicked];

    /// Return the canonical text representation.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Failed => "failed",
            Self::Panicked => "panic",
        }
    }
}

#[cfg(test)]
mod tests;
