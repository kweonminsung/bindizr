//! DNSSEC policy payloads.

use bindizr_core::model::dnssec_key::DnssecAlgorithm;
use bindizr_core::model::dnssec_policy::{
    Days, DnssecDenial, DnssecKeyLayout, DnssecPolicy, PolicyId,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// Request body for creating a DNSSEC policy. The key layout, algorithm,
/// and denial mode are fixed once created. Omitted fields use the built-in
/// defaults, independent of edits to the policy named `default`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CreateDnssecPolicyRequest {
    #[schema(example = "strict")]
    pub name: String,
    /// Defaults to `ecdsap256sha256`; also accepts `ecdsap384sha384`,
    /// `ed25519`, `ed448`, `rsasha256`, and `rsasha512`.
    #[schema(example = "ecdsap256sha256")]
    pub algorithm: Option<String>,
    /// Denial-of-existence mode: `nsec3` (default, RFC 9276 parameters) or
    /// `nsec`, which leaves the zone's names walkable.
    #[schema(example = "nsec3")]
    pub denial: Option<String>,
    /// One combined signing key (`csk`, the default) or separate KSK/ZSK keys (`split`).
    #[serde(default = "default_key_layout")]
    #[schema(value_type = DnssecKeyLayout, default = "csk", example = "csk")]
    pub key_layout: String,
    /// Days a new signature stays valid (default 14).
    #[schema(example = 14)]
    pub signature_validity_days: Option<u32>,
    /// Re-sign when a signature has fewer than this many days left (default
    /// 5); must be below the validity.
    #[schema(example = 5)]
    pub signature_refresh_days: Option<u32>,
    /// Days before starting a scheduled ZSK rollover. A positive value
    /// requires `key_layout=split`. The default of 0 disables scheduled rolls.
    #[schema(example = 90)]
    pub zsk_lifetime_days: Option<u32>,
}

/// Supply the wire default when a policy request omits its key layout.
fn default_key_layout() -> String {
    DnssecKeyLayout::default().as_str().to_string()
}

/// Request body for editing a DNSSEC policy's timing; an omitted field keeps
/// its value. Takes effect on the next signing pass or scheduler scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, ToSchema)]
pub struct UpdateDnssecPolicyRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = 30)]
    pub signature_validity_days: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = 7)]
    pub signature_refresh_days: Option<u32>,
    /// Days before starting a scheduled ZSK rollover. A positive value
    /// requires a split-key policy. Set 0 to disable scheduled rolls.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = 90)]
    pub zsk_lifetime_days: Option<u32>,
}

/// API representation of a DNSSEC policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DnssecPolicyResponse {
    #[schema(example = 1, value_type = i32)]
    pub id: PolicyId,
    #[schema(example = "default")]
    pub name: String,
    /// Whether this is the built-in `default` policy, which cannot be deleted.
    #[schema(example = true)]
    pub builtin: bool,
    #[schema(example = "ecdsap256sha256")]
    pub algorithm: DnssecAlgorithm,
    pub denial: DnssecDenial,
    #[schema(example = "csk")]
    pub key_layout: DnssecKeyLayout,
    #[schema(example = 14, value_type = u32)]
    pub signature_validity_days: Days,
    #[schema(example = 5, value_type = u32)]
    pub signature_refresh_days: Days,
    /// 0 disables scheduled ZSK rollovers.
    #[schema(example = 0, value_type = u32)]
    pub zsk_lifetime_days: Days,
    pub created_at: DateTime<Utc>,
}

impl From<&DnssecPolicy> for DnssecPolicyResponse {
    /// Build public policy information from its stored settings.
    fn from(policy: &DnssecPolicy) -> Self {
        Self {
            id: policy.id,
            name: policy.name.clone(),
            builtin: policy.is_builtin(),
            algorithm: policy.algorithm,
            denial: policy.denial,
            key_layout: policy.key_layout,
            signature_validity_days: policy.signature_validity_days,
            signature_refresh_days: policy.signature_refresh_days,
            zsk_lifetime_days: policy.zsk_lifetime_days,
            created_at: policy.created_at,
        }
    }
}

/// A DNSSEC policy wrapped in a response envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SingleDnssecPolicyResponse {
    pub dnssec_policy: DnssecPolicyResponse,
}
