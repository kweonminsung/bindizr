//! SOA REFRESH/RETRY/EXPIRE: unsigned wire fields stored below 2^31 in signed columns
//! (RFC 1035, Section 3.3.13).

use std::fmt;

use serde::{Deserialize, Serialize};
use sqlx::encode::IsNull;
use sqlx::error::BoxDynError;
use thiserror::Error;

/// An SOA interval outside the range both forms hold.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ConvertSoaIntervalError {
    /// Rows are stored as `i32`, so a negative one is corrupt data.
    #[error("invalid SOA interval: {secs}")]
    Negative { secs: i32 },
    /// Past 2^31 - 1, which the row form cannot hold.
    #[error("SOA interval {secs} exceeds the maximum of {}", i32::MAX)]
    TooLarge { secs: u32 },
}

/// An SOA interval in seconds, 0 through 2^31 - 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub struct SoaInterval(u32);

impl SoaInterval {
    /// The largest interval the row form holds.
    pub const MAX: Self = Self(i32::MAX as u32);

    /// Build an interval known to be in range, such as a literal; wire input goes
    /// through `TryFrom` instead.
    ///
    /// # Panics
    ///
    /// Past [`SoaInterval::MAX`].
    pub const fn from_secs(secs: u32) -> Self {
        assert!(secs <= Self::MAX.0, "SOA interval exceeds 2^31 - 1");
        Self(secs)
    }

    /// Return the interval in seconds, as the wire carries it.
    pub const fn as_secs(self) -> u32 {
        self.0
    }
}

impl TryFrom<u32> for SoaInterval {
    type Error = ConvertSoaIntervalError;

    /// Take a wire interval, refused past the maximum.
    fn try_from(value: u32) -> Result<Self, Self::Error> {
        if value > Self::MAX.0 {
            return Err(ConvertSoaIntervalError::TooLarge { secs: value });
        }
        Ok(Self(value))
    }
}

impl TryFrom<i32> for SoaInterval {
    type Error = ConvertSoaIntervalError;

    /// Read a row's interval; a negative one is corrupt data.
    fn try_from(value: i32) -> Result<Self, Self::Error> {
        u32::try_from(value)
            .map(Self)
            .map_err(|_| ConvertSoaIntervalError::Negative { secs: value })
    }
}

impl From<SoaInterval> for u32 {
    /// Convert to the wire form.
    fn from(interval: SoaInterval) -> Self {
        interval.0
    }
}

impl From<SoaInterval> for i32 {
    /// Convert to the row form; the range invariant makes it exact.
    fn from(interval: SoaInterval) -> Self {
        Self::try_from(interval.0).expect("SOA interval fits i32 by construction")
    }
}

impl fmt::Display for SoaInterval {
    /// Write the interval in seconds.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl<DB: sqlx::Database> sqlx::Type<DB> for SoaInterval
where
    i32: sqlx::Type<DB>,
{
    /// Return the SQL type used to store this value.
    fn type_info() -> DB::TypeInfo {
        <i32 as sqlx::Type<DB>>::type_info()
    }

    /// Return whether the SQL type can store this value.
    fn compatible(ty: &DB::TypeInfo) -> bool {
        <i32 as sqlx::Type<DB>>::compatible(ty)
    }
}

impl<'q, DB: sqlx::Database> sqlx::Encode<'q, DB> for SoaInterval
where
    i32: sqlx::Encode<'q, DB>,
{
    /// Encode this value using its database representation.
    fn encode_by_ref(
        &self,
        buffer: &mut <DB as sqlx::Database>::ArgumentBuffer,
    ) -> Result<IsNull, BoxDynError> {
        i32::from(*self).encode_by_ref(buffer)
    }
}

impl<'r, DB: sqlx::Database> sqlx::Decode<'r, DB> for SoaInterval
where
    i32: sqlx::Decode<'r, DB>,
{
    /// Read the row form; a negative column fails the row.
    fn decode(value: <DB as sqlx::Database>::ValueRef<'r>) -> Result<Self, BoxDynError> {
        Ok(Self::try_from(<i32 as sqlx::Decode<'r, DB>>::decode(
            value,
        )?)?)
    }
}
