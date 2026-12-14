//! Authenticate an UPDATE request and hand its complete sections to the
//! service. Response signing stays at this boundary.

use bindizr_core::dns::message::OptRcode;
use bindizr_core::dns::name::ZoneName;
use bindizr_core::dns::nsupdate::parser::UpdateRequest;
use bindizr_core::dns::tsig::{ResponseSigner, TsigError};
use bindizr_core::model::tsig_key::TsigKey;
use bindizr_service::authorization::Caller;
use bindizr_service::error::ServiceError;
use bindizr_service::nsupdate;
use bindizr_service::nsupdate::{NsupdateError, Update};
use thiserror::Error;

use crate::dns::server::DnsContext;
use crate::dns::server::auth::{self, VerifyRequestTsigError};

/// Why an UPDATE was not applied, classified for the RCODE it answers.
#[derive(Debug, Error)]
pub(crate) enum UpdateError {
    /// Malformed OPT or unsupported EDNS version (RFC 6891, Section 6.1).
    #[error("unacceptable EDNS: {rcode}")]
    Edns { rcode: OptRcode },
    /// A zone name no zone can carry (RFC 2136, Section 3.1.2).
    #[error("{0}")]
    NotAuth(#[source] ServiceError),
    #[error("{0}")]
    Tsig(#[from] TsigError),
    #[error("{0}")]
    Nsupdate(#[from] NsupdateError),
    #[error("failed to load TSIG key: {0}")]
    LoadTsigKey(#[source] ServiceError),
}

impl From<VerifyRequestTsigError> for UpdateError {
    /// Keep key lookup and TSIG protocol failures distinct.
    fn from(error: VerifyRequestTsigError) -> Self {
        match error {
            VerifyRequestTsigError::LoadKey(source) => Self::LoadTsigKey(source),
            VerifyRequestTsigError::Tsig(error) => Self::Tsig(error),
        }
    }
}

/// Apply UPDATE and report whether data changed, retaining a verified signer
/// for any response and the key it verified for the access log.
pub(crate) async fn apply_update(
    dns_cx: &DnsContext,
    request: UpdateRequest,
    zone_name: Result<ZoneName, ServiceError>,
    query_data: &[u8],
) -> (
    Result<bool, UpdateError>,
    Option<ResponseSigner>,
    Option<TsigKey>,
) {
    let cx = dns_cx.daemon();
    let mut signer = None;
    let mut verified_tsig_key = None;

    let result = async {
        // A signature is verified first, whatever the listener's answer:
        // keys are zone-independent, and every refusal below is then signed.
        if let Some(tsig) = &request.tsig {
            let (tsig_key, verified) =
                auth::verify_request_tsig(dns_cx, query_data, &tsig.name).await?;
            signer = Some(verified);
            verified_tsig_key = Some(tsig_key);
        }

        // RFC 6891, Section 6.1.3: BADVERS precedes every policy refusal.
        if let Some(rcode) = request.edns.format_error() {
            return Err(UpdateError::Edns { rcode });
        }

        // Unsigned UPDATE admits every reachable client; the service refuses it
        // under `tsig_required` after the authority check (RFC 2136, Section 3.1.1).
        let caller = match &verified_tsig_key {
            Some(tsig_key) => Caller::authenticate_tsig_key(cx, tsig_key)
                .await
                .map_err(NsupdateError::from)?,
            None => Caller::unsigned_dns(),
        };

        // A name no zone can carry is not served (RFC 2136, Section 3.1.2).
        let zone_name = zone_name.map_err(UpdateError::NotAuth)?;

        let update = Update {
            zone_name,
            zone_class: request.zone_class,
            prerequisites: &request.prerequisites,
            updates: &request.updates,
            message: query_data,
        };

        Ok(nsupdate::apply(cx, &caller, update).await?)
    }
    .await;

    (result, signer, verified_tsig_key)
}

#[cfg(test)]
mod tests;
