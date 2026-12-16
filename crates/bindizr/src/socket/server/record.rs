use bindizr_core::model::record::RecordId;
use bindizr_service::authorization::Caller;
use bindizr_service::error::ServiceError;
use bindizr_service::types::{
    CreateBulkRecordsRequest, CreateBulkRecordsResponse, CreateRecordRequest, DeleteRecordsRequest,
    DeleteRecordsResponse, PaginatedResponse, RecordFilter, RecordResponse, Run,
    SingleRecordResponse, UpdateRecordRequest, WriteRecordResponse,
};
use bindizr_service::{Context, record, zone};

use crate::socket::types::DaemonResponse;

/// Get the requested record.
pub(crate) async fn get_record(
    cx: &Context,
    record_id: RecordId,
) -> Result<DaemonResponse<SingleRecordResponse>, ServiceError> {
    let response = record::get(cx, &Caller::socket(), record_id).await?;

    Ok(DaemonResponse {
        message: "Record retrieved successfully".to_string(),
        data: SingleRecordResponse { record: response },
    })
}

/// List records matching the request filters.
pub(crate) async fn list_records(
    cx: &Context,
    filter: &RecordFilter,
) -> Result<DaemonResponse<PaginatedResponse<RecordResponse>>, ServiceError> {
    let response = record::list_by_filter_with_zone(cx, &Caller::socket(), filter).await?;

    Ok(DaemonResponse {
        message: "Records retrieved successfully".to_string(),
        data: response,
    })
}

/// Create a record from the control request.
pub(crate) async fn create_record(
    cx: &Context,
    request: &CreateRecordRequest,
) -> Result<DaemonResponse<WriteRecordResponse>, ServiceError> {
    let response = record::create(cx, &Caller::socket(), request).await?;

    Ok(DaemonResponse {
        message: if response.dry_run {
            "Record would be created".to_string()
        } else {
            "Record created successfully".to_string()
        },
        data: response,
    })
}

/// Update the requested record.
pub(crate) async fn update_record(
    cx: &Context,
    record_id: RecordId,
    request: &UpdateRecordRequest,
) -> Result<DaemonResponse<WriteRecordResponse>, ServiceError> {
    let response = record::update(cx, &Caller::socket(), record_id, request).await?;

    Ok(DaemonResponse {
        message: if response.dry_run {
            "Record would be updated".to_string()
        } else {
            "Record updated successfully".to_string()
        },
        data: response,
    })
}

/// Update the one record at the requested owner name.
pub(crate) async fn update_record_by_name(
    cx: &Context,
    zone_name: &str,
    record_name: &str,
    request: &UpdateRecordRequest,
) -> Result<DaemonResponse<WriteRecordResponse>, ServiceError> {
    let response = record::update_by_name(
        cx,
        &Caller::socket(),
        &zone::normalize_name(zone_name)?,
        record_name,
        request,
    )
    .await?;

    Ok(DaemonResponse {
        message: if response.dry_run {
            "Record would be updated".to_string()
        } else {
            "Record updated successfully".to_string()
        },
        data: response,
    })
}

/// Preview or apply the requested batch of new records.
pub(crate) async fn create_bulk_records(
    cx: &Context,
    request: &CreateBulkRecordsRequest,
) -> Result<DaemonResponse<CreateBulkRecordsResponse>, ServiceError> {
    let response = record::create_bulk(cx, &Caller::socket(), request).await?;

    let message = if response.dry_run {
        format!(
            "Dry run: {} record(s) validated; nothing applied",
            response.records.len()
        )
    } else {
        format!("Added {} record(s)", response.added)
    };

    Ok(DaemonResponse {
        message,
        data: response,
    })
}

/// Delete the requested record. The payload is the body `DELETE
/// /records/{id}` answers with, so `--output json` prints the same one.
pub(crate) async fn delete_record(
    cx: &Context,
    record_id: RecordId,
    run: Run,
) -> Result<DaemonResponse<DeleteRecordsResponse>, ServiceError> {
    let response = record::delete(cx, &Caller::socket(), record_id, run).await?;

    Ok(DaemonResponse {
        message: if response.dry_run {
            format!("Record {record_id} would be deleted")
        } else {
            format!("Record {record_id} deleted successfully")
        },
        data: response,
    })
}

/// Delete records matching the requested owner, type, and value filters.
pub(crate) async fn delete_matching_records(
    cx: &Context,
    request: &DeleteRecordsRequest,
) -> Result<DaemonResponse<DeleteRecordsResponse>, ServiceError> {
    let response = record::delete_matching(cx, &Caller::socket(), request).await?;

    Ok(DaemonResponse {
        message: if response.dry_run {
            format!("{} record(s) would be deleted", response.deleted)
        } else {
            format!("{} record(s) deleted successfully", response.deleted)
        },
        data: response,
    })
}
