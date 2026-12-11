//! Transfer log payloads.

use bindizr_core::dns::{DnsTransport, Serial};
use bindizr_core::model::transfer::{TransferKind, TransferLogWithZone, TransferResult};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

/// Query parameters of the transfer log listing: which transfers, their order,
/// and the page.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
#[serde(deny_unknown_fields)]
pub struct TransferLogFilter {
    /// Only transfers answered to the addresses this secondary resolves to now.
    pub secondary_name: Option<String>,
    /// Only transfers answered to this client IP address.
    pub client_ip: Option<String>,
    /// Only the transfers of this zone.
    pub zone_name: Option<String>,
    /// Only transfers that turned out this way: `ok`, `refused`, or `failed`. Values ignore case.
    #[param(value_type = Option<TransferResult>, inline)]
    pub result: Option<String>,
    /// Only transfers recorded at or after this time (RFC 3339).
    pub since: Option<DateTime<Utc>>,
    /// Only transfers recorded before this time (RFC 3339).
    pub until: Option<DateTime<Utc>>,
    /// `created_at` (the default), `client_ip`, `zone_name`, `kind`, or `result`.
    pub sort: Option<String>,
    /// `desc` (the default) or `asc`.
    pub order: Option<String>,
    /// Items per page; the HTTP API defaults it, the daemon socket does not.
    #[param(minimum = 1, maximum = 1000)]
    pub limit: Option<u32>,
    pub offset: Option<u64>,
}

/// One transfer Bindizr answered, refused, or failed for a client address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TransferLogResponse {
    /// The IP address of the client that requested the transfer.
    #[schema(example = "10.0.0.14")]
    pub client_ip: String,
    #[schema(example = "example.com")]
    pub zone_name: String,
    pub kind: TransferKind,
    /// Answered, refused, or allowed and then broken off by a failure.
    pub result: TransferResult,
    /// Plain TCP or TLS (XoT).
    #[schema(example = "tcp")]
    pub transport: DnsTransport,
    /// Whether the answer was a delta. An IXFR request with insufficient
    /// change history receives the full zone.
    #[schema(example = true)]
    pub incremental: bool,
    /// The serial the answer reached; absent when nothing was transferred.
    #[schema(inline)]
    pub serial: Option<Serial>,
    /// When the transfer result was recorded.
    pub created_at: DateTime<Utc>,
    /// A fixed error classification, excluding record values and detailed
    /// diagnostics; null when the transfer succeeded.
    #[schema(example = "DNS_ENCODING_FAILED")]
    pub error_code: Option<String>,
}

impl From<&TransferLogWithZone> for TransferLogResponse {
    /// Build the payload of one saved transfer.
    fn from(transfer: &TransferLogWithZone) -> Self {
        let log = &transfer.log;

        Self {
            client_ip: log.client_ip.clone(),
            zone_name: transfer.zone_name.to_string(),
            kind: log.kind,
            result: log.result,
            transport: log.transport,
            incremental: log.incremental,
            serial: log.serial,
            created_at: log.created_at,
            error_code: log.error_code.clone(),
        }
    }
}
