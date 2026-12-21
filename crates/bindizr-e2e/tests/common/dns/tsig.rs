//! TSIG keys and request signing shared by DNS tests.

use std::fmt;

use aws_lc_rs::hmac;
use base64::Engine;
use base64::engine::general_purpose;
use domain::base::Message;
use domain::base::iana::Rtype;
use domain::base::message_builder::AdditionalBuilder;
use domain::rdata::tsig::{Time48, Tsig};
use domain::tsig::{Algorithm, ClientTransaction, Key, KeyName};
use serde_json::Value;

use crate::common::TestApp;

/// Request signing key returned by `tsig-key get`.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct SigningKey {
    pub(crate) name: String,
    pub(crate) secret: String,
    pub(crate) algorithm: Algorithm,
}

impl fmt::Debug for SigningKey {
    /// Format the key without revealing its secret.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SigningKey")
            .field("name", &self.name)
            .field("secret", &"[REDACTED]")
            .field("algorithm", &self.algorithm)
            .finish()
    }
}

impl SigningKey {
    /// Convert into the TSIG key `domain` signs and verifies with.
    pub(crate) fn to_tsig_key(&self) -> Result<Key, String> {
        self.to_tsig_key_with_mac_len(self.algorithm.native_len())
    }

    /// Construct a client key that emits the requested MAC length.
    pub(crate) fn to_tsig_key_with_mac_len(&self, mac_len: usize) -> Result<Key, String> {
        use std::str::FromStr;

        let secret = general_purpose::STANDARD
            .decode(&self.secret)
            .map_err(|error| format!("TSIG secret is not base64: {error}"))?;
        let key_name = KeyName::from_str(&self.name).map_err(|error| error.to_string())?;
        Key::new(self.algorithm, &secret, key_name, None, Some(mac_len))
            .map_err(|error| error.to_string())
    }
}

/// Return whether the response carries a TSIG record.
pub(crate) fn parse_tsig_presence(response: &Message<Vec<u8>>) -> Result<bool, String> {
    Ok(response
        .additional()
        .map_err(|error| error.to_string())?
        .any(|record| record.is_ok_and(|record| record.rtype() == Rtype::TSIG)))
}

/// Sign a request using a client transaction.
pub(crate) fn sign(
    request: &mut AdditionalBuilder<Vec<u8>>,
    key: &SigningKey,
) -> Result<(), String> {
    ClientTransaction::request(key.to_tsig_key()?, request, Time48::now())
        .map_err(|error| error.to_string())?;
    Ok(())
}

/// Verify a response MAC from its wire fields, including BADTIME Other Data.
pub(crate) fn verify_response_mac(
    query_data: &[u8],
    response: &Message<Vec<u8>>,
    key: &SigningKey,
) -> Result<(), String> {
    use domain::base::ToName;

    let query = Message::from_octets(query_data).map_err(|error| error.to_string())?;
    let request_tsig = query
        .additional()
        .map_err(|error| error.to_string())?
        .limit_to::<Tsig<_, _>>()
        .last()
        .ok_or("request has no TSIG")?
        .map_err(|error| error.to_string())?;
    let tsig = response
        .additional()
        .map_err(|error| error.to_string())?
        .limit_to::<Tsig<_, _>>()
        .last()
        .ok_or("response has no TSIG")?
        .map_err(|error| error.to_string())?;
    let expected_key = key.to_tsig_key()?;

    if !tsig.owner().name_eq(expected_key.name())
        || !tsig
            .data()
            .algorithm()
            .name_eq(&expected_key.algorithm().to_name())
    {
        return Err("response uses a different TSIG key or algorithm".to_string());
    }

    let mut records = response.additional().map_err(|error| error.to_string())?;
    let tsig_start = loop {
        let start = records.pos();
        let record = records
            .next()
            .ok_or("response has no TSIG")?
            .map_err(|error| error.to_string())?;

        if record.rtype() == Rtype::TSIG {
            break start;
        }
    };

    if records.next().is_some() {
        return Err("TSIG must be the last record".to_string());
    }

    let data = tsig.data();
    let mut unsigned = response.as_slice()[..tsig_start].to_vec();
    unsigned[..2].copy_from_slice(&data.original_id().to_be_bytes());
    unsigned[10..12].copy_from_slice(&(response.header_counts().arcount() - 1).to_be_bytes());
    let request_mac = request_tsig.data().mac();
    let mut digest = u16::try_from(request_mac.len())
        .map_err(|error| error.to_string())?
        .to_be_bytes()
        .to_vec();
    digest.extend_from_slice(request_mac);
    digest.extend_from_slice(&unsigned);
    let Ok(()) = tsig.owner().compose_canonical(&mut digest);
    digest.extend_from_slice(&tsig.class().to_int().to_be_bytes());
    digest.extend_from_slice(&tsig.ttl().as_secs().to_be_bytes());
    let Ok(()) = data.algorithm().compose_canonical(&mut digest);
    digest.extend_from_slice(&data.time_signed().into_octets());
    digest.extend_from_slice(&data.fudge().to_be_bytes());
    digest.extend_from_slice(&data.error().to_int().to_be_bytes());
    digest.extend_from_slice(
        &u16::try_from(data.other().len())
            .map_err(|error| error.to_string())?
            .to_be_bytes(),
    );
    digest.extend_from_slice(data.other());
    let secret = general_purpose::STANDARD
        .decode(&key.secret)
        .map_err(|error| error.to_string())?;
    let algorithm = match key.algorithm {
        Algorithm::Sha1 => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
        Algorithm::Sha256 => hmac::HMAC_SHA256,
        Algorithm::Sha384 => hmac::HMAC_SHA384,
        Algorithm::Sha512 => hmac::HMAC_SHA512,
    };
    let key = hmac::Key::new(algorithm, &secret);

    hmac::verify(&key, &digest, data.mac()).map_err(|_| "response MAC did not verify".to_string())
}

/// The role a test TSIG key authenticates into.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyRole {
    /// The built-in `admin` role, reaching all zones.
    Admin,
    /// A fresh role named after the key, holding no grants until the test adds them.
    Own,
}

/// Create a TSIG key through the CLI and read back the secret it printed.
pub(crate) async fn create_tsig_key(app: &TestApp, name: &str, role: KeyRole) -> SigningKey {
    let role_name = match role {
        KeyRole::Admin => "admin",
        KeyRole::Own => {
            app.run_cli_success(&["role", "create", name], None).await;
            name
        }
    };
    app.run_cli_success(&["tsig-key", "create", name, "--role", role_name], None)
        .await;
    let fetched = app
        .run_cli_success(&["tsig-key", "get", name, "--output", "json"], None)
        .await;
    let fetched: Value = serde_json::from_str(&fetched).expect("tsig-key get did not print JSON");

    SigningKey {
        name: name.to_string(),
        algorithm: Algorithm::Sha256,
        secret: fetched["secret"]
            .as_str()
            .expect("tsig-key get prints the secret")
            .to_string(),
    }
}
