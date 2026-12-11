//! Request and response payloads, grouped by entity and re-exported as `types::X`.
//! HTTP and the daemon socket share this contract; CLI responses also need `Deserialize`.

mod access;
mod activity;
mod common;
mod dnssec;
mod dnssec_policy;
mod external_dns;
mod import;
mod pagination;
mod permission;
mod record;
mod role;
mod secondary;
mod sync;
mod token;
mod transfer;
mod tsig_key;
mod version;
mod zone;

pub use access::{AccessLogFilter, AccessLogResponse};
pub use activity::{
    ActivityLogEntryResponse, ActivityLogFilter, ActivityLogResponse, ActivityTargetResponse,
};
pub use common::{ErrorResponse, HealthResponse, HealthStatus, MessageResponse, Run};
pub use dnssec::{
    DnssecDelegationKeyResponse, DnssecDelegationResponse, DnssecDsResponse,
    DnssecKeyMaterialResponse, DnssecKeyResponse, DnssecStatusResponse, DsCheck, DsState,
    EnableDnssecRequest, ExportDnssecKeysResponse, Holddown, ImportDnssecKeyPair,
    ImportDnssecKeysRequest, StartDnssecRolloverRequest, UpdateDnssecSettingsRequest,
};
pub use dnssec_policy::{
    CreateDnssecPolicyRequest, DnssecPolicyResponse, SingleDnssecPolicyResponse,
    UpdateDnssecPolicyRequest,
};
pub use external_dns::{
    AdjustExternalDnsRecordsRequest, AdjustExternalDnsRecordsResponse,
    ApplyExternalDnsChangesRequest, ApplyExternalDnsChangesResponse, ExternalDnsRecord,
    ExternalDnsRecordUpdate, ListExternalDnsDomainsResponse, ListExternalDnsRecordsResponse,
};
pub use import::{
    ImportMode, ImportResult, ImportZoneRequest, ImportZoneResponse, ImportZoneSummaryResponse,
    ImportZonesItemResponse, ImportZonesRequest, ImportZonesResponse, ImportZonesSummaryResponse,
    ParseImportModeError,
};
pub use pagination::{PageRequest, PaginatedResponse, PaginationResponse};
pub use permission::{PermissionsResponse, PermittedActionsResponse, ZonePermissionsResponse};
pub(crate) use record::build_display_value;
pub use record::{
    BulkRecordItem, CreateBulkRecordsRequest, CreateBulkRecordsResponse, CreateRecordRequest,
    DeleteRecordsRequest, DeleteRecordsResponse, RecordFilter, RecordResponse, RecordValue,
    ServedRecordType, SingleRecordResponse, UpdateRecordRequest, WriteRecordResponse,
};
pub use role::{
    CreateRoleGrantRequest, CreateRoleRequest, RoleGrantResponse, RoleResponse,
    SingleRoleGrantResponse, SingleRoleResponse,
};
pub use secondary::{
    CheckNotifyResponse, CheckSecondariesResponse, CheckSecondaryResponse, CreateSecondaryRequest,
    SecondaryResponse, SecondaryTransferSummaryResponse, SingleSecondaryResponse,
    TransferSummaryResponse, UpdateSecondaryRequest,
};
pub use sync::{SyncLogFilter, SyncLogResponse};
pub use token::{
    ApiTokenFilter, ApiTokenResponse, CreateApiTokenRequest, CreateApiTokenResponse,
    SingleApiTokenResponse,
};
pub use transfer::{TransferLogFilter, TransferLogResponse};
pub use tsig_key::{CreateTsigKeyRequest, SingleTsigKeyResponse, TsigKeyFilter, TsigKeyResponse};
pub use version::{
    DiffZoneVersionsResponse, GetZoneVersionResponse, RecordChange, RecordDiffEntryResponse,
    RecordDiffResponse, RecordDiffSummaryResponse, RecordDiffValueResponse, RollbackZoneResponse,
    RollbackZoneSummaryResponse, VersionRecordResponse, ZoneVersionResponse,
};
pub use zone::{
    CreateZoneRequest, DeleteZoneResponse, ExportZoneFileResponse, NotifySerial, SecondaryStatus,
    SecondaryStatusResponse, SingleZoneResponse, UpdateZoneRequest, WriteZoneResponse, ZoneFilter,
    ZoneResponse, ZoneStatusResponse, ZoneView,
};
