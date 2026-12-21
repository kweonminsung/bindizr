use serde_json::json;

use super::*;
use crate::dns::SoaInterval;
use crate::dns::name::ZoneName;

/// Deviations from the base config TOML; the default renders a minimal valid
/// sqlite config.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TestConfigToml {
    api_listen_addr: &'static str,
    dns_listen_addr: &'static str,
    authentication_required: bool,
    /// Extra lines after the `[api]` keys, as `dns_extra` below.
    api_extra: &'static str,
    database_type: &'static str,
    /// Include the `[database.mysql]` / `[database.postgresql]` sections.
    unselected_databases: bool,
    /// Extra lines after the `[dns]` keys (newline-separated, no trailing
    /// newline); a `[dns.*]` sub-table header may open one there.
    dns_extra: &'static str,
    api_listen_port: u16,
    dns_listen_port: u16,
}

impl Default for TestConfigToml {
    /// Build a valid configuration fixture with default section values.
    fn default() -> Self {
        Self {
            api_listen_addr: "127.0.0.1",
            dns_listen_addr: "127.0.0.1",
            authentication_required: false,
            api_extra: "",
            database_type: "sqlite",
            unselected_databases: true,
            dns_extra: "",
            api_listen_port: 3000,
            dns_listen_port: 53,
        }
    }
}

impl TestConfigToml {
    /// Render the configuration fixture as TOML.
    fn render(self) -> String {
        let unselected_databases = if self.unselected_databases {
            "\n[database.mysql]\nurl = \"\"\n\n[database.postgresql]\nurl = \"\"\n"
        } else {
            ""
        };
        format!(
            r#"
[api]
listen_addr = "{api_listen_addr}"
listen_port = {api_listen_port}
authentication_required = {authentication_required}
{api_extra}
[database]
type = "{database_type}"

[database.sqlite]
file_path = "file::memory:?cache=shared"
{unselected_databases}
[dns]
listen_addr = "{dns_listen_addr}"
listen_port = {dns_listen_port}
{dns_extra}
[logging]
level = "debug"
"#,
            api_listen_addr = self.api_listen_addr,
            dns_listen_addr = self.dns_listen_addr,
            authentication_required = self.authentication_required,
            api_extra = self.api_extra,
            database_type = self.database_type,
            dns_extra = self.dns_extra,
            api_listen_port = self.api_listen_port,
            dns_listen_port = self.dns_listen_port
        )
    }
}

/// Parse a TOML configuration fixture.
fn parse_config(toml: TestConfigToml) -> Result<Config, ConfigError> {
    Config::from_toml(&toml.render(), |_| Ok(None))
}

/// Verify that `from_toml` accepts valid config.
#[test]
fn from_toml_accepts_valid_config() {
    let parsed = parse_config(TestConfigToml {
        dns_extra: r"[dns.nsupdate]
tsig_required = false

[dns.notify]
retries = 4
timeout_secs = 9

[sync_log]
interval_secs = 15
lag_grace_secs = 45
failure_threshold = 2
max_days = 30",
        ..Default::default()
    })
    .unwrap();

    assert_eq!(parsed.api.listen_addr.to_string(), "127.0.0.1");
    assert_eq!(parsed.dns.listen_addr.to_string(), "127.0.0.1");
    assert_eq!(parsed.database.database_type, DatabaseType::Sqlite);
    assert_eq!(parsed.api.listen_port, 3000);
    assert_eq!(parsed.dns.notify.retries, 4);
    assert_eq!(parsed.dns.notify.timeout_secs, 9);
    assert!(!parsed.dns.nsupdate.tsig_required);
    assert_eq!(parsed.sync_log.interval_secs, 15);
    assert_eq!(parsed.sync_log.lag_grace_secs, 45);
    assert_eq!(parsed.sync_log.failure_threshold.get(), 2);
    assert_eq!(parsed.sync_log.max_days, 30);
}

/// Verify that both front ends accept wildcard addresses as well as specific local addresses.
#[test]
fn dns_listener_accepts_wildcard_and_specific_addresses() {
    for addr in [
        "0.0.0.0",
        "::",
        "127.0.0.1",
        "::1",
        "192.0.2.10",
        "2001:db8::10",
    ] {
        parse_config(TestConfigToml {
            api_listen_addr: "0.0.0.0",
            dns_listen_addr: addr,
            ..Default::default()
        })
        .unwrap();
    }
}

/// Verify that `from_toml` defaults missing optional fields.
#[test]
fn from_toml_defaults_missing_optional_fields() {
    let parsed = parse_config(TestConfigToml::default()).unwrap();

    assert!(parsed.api.metrics_enabled);
    assert!(!parsed.api.external_dns_enabled);

    // 0 keeps NOTIFY ahead of the write's answer; only a window queues it.
    assert_eq!(parsed.dns.notify.batch_ms, 0);
    assert_eq!(parsed.dns.notify.retries, 3);
    assert_eq!(parsed.dns.notify.timeout_secs, 3);
    assert_eq!(parsed.dns.transfer.cache_max_records, 500_000);
    assert_eq!(parsed.database.tls, DatabaseTlsConfig::default());

    // The registered DNS over TLS port, and no certificate: the listener is off.
    assert_eq!(parsed.dns.tls.listen_port, 853);
    assert!(parsed.dns.tls.tls_files().is_none());
    assert!(parsed.dns.nsupdate.tsig_required);
    assert_eq!(parsed.dns.catalog_zone_name.as_str(), "catalog.bindizr");
    assert_eq!(parsed.dns.scheduler_interval_secs, 3600);
    assert_eq!(parsed.history.max_days, 365);
    assert_eq!(parsed.activity_log.max_days, 365);
    assert_eq!(parsed.access_log.save, SavedRequests::All);
    assert_eq!(parsed.access_log.max_days, 30);
    assert_eq!(parsed.sync_log.interval_secs, 60);
    assert_eq!(parsed.sync_log.lag_grace_secs, 300);
    assert_eq!(parsed.sync_log.failure_threshold.get(), 3);
    assert_eq!(parsed.sync_log.max_days, 90);
    assert_eq!(parsed.transfer_log.save, SavedTransfers::All);
    assert_eq!(parsed.transfer_log.max_days, 90);
    assert_eq!(parsed.logging.format, LogFormat::Text);
}

/// Verify that omitted fields and omitted sections produce the same listener and backend defaults.
#[test]
fn from_toml_defaults_listeners_backend_and_logging() {
    let minimal = "[database.sqlite]\nfile_path = \"file::memory:?cache=shared\"\n";
    let omitted = Config::from_toml(minimal, |_| Ok(None)).unwrap();
    let empty_sections = Config::from_toml(
        &format!("[api]\n[database]\n[dns]\n[history]\n[activity_log]\n[access_log]\n[sync_log]\n[transfer_log]\n[logging]\n{minimal}"),
        |_| Ok(None),
    )
    .unwrap();

    assert_eq!(omitted, empty_sections);
    assert_eq!(omitted.api.listen_addr.to_string(), "0.0.0.0");
    assert_eq!(omitted.api.listen_port, 3000);
    assert_eq!(omitted.dns.listen_addr.to_string(), "0.0.0.0");
    assert_eq!(omitted.dns.listen_port, 5300);
    assert_eq!(omitted.database.database_type, DatabaseType::Sqlite);
    assert_eq!(omitted.logging.level, LogLevel::Info);
    assert!(omitted.api.authentication_required);
    assert!(omitted.api.metrics_enabled);
    assert!(omitted.dns.nsupdate.tsig_required);
}

/// Verify that environment variables can supply omitted settings before validation, including the
/// database.
#[test]
fn from_toml_overrides_defaults_before_validation() {
    let parsed = Config::from_toml("", |name| {
        Ok(Some(
            match name {
                "BINDIZR_API_LISTEN_ADDR" => "127.0.0.1",
                "BINDIZR_API_LISTEN_PORT" => "8000",
                "BINDIZR_DNS_LISTEN_ADDR" => "::1",
                "BINDIZR_DNS_LISTEN_PORT" => "5353",
                "BINDIZR_DATABASE_TYPE" => "postgresql",
                "BINDIZR_DATABASE_URL" => "postgresql://localhost/bindizr",
                "BINDIZR_LOGGING_LEVEL" => "debug",
                _ => return Ok(None),
            }
            .to_string(),
        ))
    })
    .unwrap();

    assert_eq!(parsed.api.listen_addr.to_string(), "127.0.0.1");
    assert_eq!(parsed.api.listen_port, 8000);
    assert_eq!(parsed.dns.listen_addr.to_string(), "::1");
    assert_eq!(parsed.dns.listen_port, 5353);
    assert_eq!(parsed.database.database_type, DatabaseType::Postgres);
    assert_eq!(
        parsed.database.postgresql.url,
        "postgresql://localhost/bindizr"
    );
    assert_eq!(parsed.logging.level, LogLevel::Debug);
}

/// Verify that defaults do not turn an explicitly invalid value into a valid configuration.
#[test]
fn from_toml_rejects_empty_values_and_missing_database_location() {
    let base = "[database.sqlite]\nfile_path = \"file::memory:?cache=shared\"\n";

    for invalid in [
        "[api]\nlisten_addr = \"\"",
        "[api]\nlisten_port = \"\"",
        "[database]\ntype = \"\"",
        "[dns]\nlisten_addr = \"\"",
        "[dns]\nlisten_port = \"\"",
        "[logging]\nlevel = \"\"",
    ] {
        assert!(
            matches!(
                Config::from_toml(&format!("{invalid}\n{base}"), |_| Ok(None)),
                Err(ConfigError::Parse { .. })
            ),
            "{invalid}"
        );
    }

    assert!(matches!(
        Config::from_toml("", |_| Ok(None)),
        Err(ConfigError::EmptyDatabaseLocation {
            key: "database.sqlite.file_path",
            database_type: DatabaseType::Sqlite,
        })
    ));
}

/// Verify that `from_toml` defaults the fields of a sub-table left empty.
#[test]
fn from_toml_defaults_fields_of_an_empty_sub_table() {
    // The sample file keeps every sub-table header and comments out the
    // keys, so a header with nothing under it must read as the defaults.
    let parsed = parse_config(TestConfigToml {
        dns_extra: "[dns.notify]\n\n[dns.tls]\n\n[dns.transfer]\ncache_max_records = 10",
        ..Default::default()
    })
    .unwrap();

    assert_eq!(parsed.dns.notify, NotifyConfig::default());
    assert_eq!(parsed.dns.tls, DnsTlsConfig::default());
    assert_eq!(parsed.dns.transfer.cache_max_records, 10);
}

/// Verify that `from_toml` rejects a key it does not know.
#[test]
fn from_toml_rejects_an_unknown_key() {
    // A mistyped key would otherwise be dropped and the default applied.
    let error = parse_config(TestConfigToml {
        dns_extra: "listen_prot = 5300",
        ..Default::default()
    })
    .unwrap_err();

    assert!(
        error.to_string().contains("unknown field `listen_prot`"),
        "{error}"
    );
}

/// Verify that `from_toml` defaults unselected database sections.
#[test]
fn from_toml_defaults_unselected_database_sections() {
    let parsed = parse_config(TestConfigToml {
        unselected_databases: false,
        ..Default::default()
    })
    .unwrap();

    assert_eq!(
        parsed.database.sqlite.file_path,
        "file::memory:?cache=shared"
    );
    assert_eq!(parsed.database.mysql.url, "");
    assert_eq!(parsed.database.postgresql.url, "");
}

/// Verify that `from_toml` rejects invalid listen addr.
#[test]
fn from_toml_rejects_invalid_listen_addr() {
    let error = parse_config(TestConfigToml {
        api_listen_addr: "not-an-ip",
        ..Default::default()
    })
    .unwrap_err();

    assert!(error.to_string().contains("invalid Bindizr configuration"));
}

/// Verify that a TOML error keeps its line and typed cause without the file contents.
#[test]
fn from_toml_redacts_credentials_from_parse_errors() {
    let error = Config::from_toml(
        "[database.mysql]\nurl = \"mysql://user:private-fixture@localhost/bindizr\" junk\n",
        |_| Ok(None),
    )
    .unwrap_err();
    let source = std::error::Error::source(&error)
        .unwrap()
        .downcast_ref::<toml::de::Error>()
        .unwrap();

    assert!(error.to_string().contains("at line 2"));
    assert!(source.to_string().contains("expected newline"));
    assert!(!format!("{error:#?}\n{error}\n{source:#?}\n{source}").contains("private-fixture"));
}

/// Verify that `from_toml` rejects empty selected database url.
#[test]
fn from_toml_rejects_empty_selected_database_url() {
    let error = parse_config(TestConfigToml {
        database_type: "mysql",
        ..Default::default()
    })
    .unwrap_err();

    assert!(
        error
            .to_string()
            .contains("database.mysql.url must not be empty")
    );
}

/// Verify that `apply_env_overrides` replaces config values before validation.
#[test]
fn apply_env_overrides_replaces_config_values_before_validation() {
    let mut overridden = parse_config(TestConfigToml {
        authentication_required: true,
        ..Default::default()
    })
    .unwrap();

    overridden
        .apply_env_overrides(|name| {
            Ok(match name {
                "BINDIZR_API_LISTEN_ADDR" => Some("0.0.0.0".to_string()),
                "BINDIZR_API_LISTEN_PORT" => Some("8000".to_string()),
                "BINDIZR_API_AUTHENTICATION_REQUIRED" => Some("false".to_string()),
                "BINDIZR_API_METRICS_ENABLED" => Some("false".to_string()),
                "BINDIZR_API_EXTERNAL_DNS_ENABLED" => Some("true".to_string()),
                "BINDIZR_API_TLS_CERT_FILE" => Some("/tls/api.crt".to_string()),
                "BINDIZR_API_TLS_KEY_FILE" => Some("/tls/api.key".to_string()),
                "BINDIZR_DATABASE_TYPE" => Some("mysql".to_string()),
                "BINDIZR_DATABASE_URL" => {
                    Some("mysql://user:p#ss&word@mysql:3306/bindizr".to_string())
                }
                "BINDIZR_DATABASE_TLS_MODE" => Some("verify-full".to_string()),
                "BINDIZR_DATABASE_TLS_CA_FILE" => Some("/tls/db-ca.crt".to_string()),
                "BINDIZR_DNS_LISTEN_ADDR" => Some("127.0.0.2".to_string()),
                "BINDIZR_DNS_LISTEN_PORT" => Some("5353".to_string()),
                "BINDIZR_DNS_CATALOG_ZONE_NAME" => Some("catalog.staging".to_string()),
                "BINDIZR_DNS_NSUPDATE_TSIG_REQUIRED" => Some("false".to_string()),
                "BINDIZR_DNS_NOTIFY_BATCH_MS" => Some("50".to_string()),
                "BINDIZR_DNS_NOTIFY_RETRIES" => Some("7".to_string()),
                "BINDIZR_DNS_NOTIFY_TIMEOUT_SECS" => Some("11".to_string()),
                "BINDIZR_DNS_TLS_LISTEN_PORT" => Some("8853".to_string()),
                "BINDIZR_DNS_TLS_CERT_FILE" => Some("/tls/xot.crt".to_string()),
                "BINDIZR_DNS_TLS_KEY_FILE" => Some("/tls/xot.key".to_string()),
                "BINDIZR_DNS_SCHEDULER_INTERVAL_SECS" => Some("0".to_string()),
                "BINDIZR_DNS_ZONE_DEFAULTS_DEFAULT_TTL" => Some("600".to_string()),
                "BINDIZR_HISTORY_MAX_DAYS" => Some("0".to_string()),
                "BINDIZR_ACTIVITY_LOG_MAX_DAYS" => Some("30".to_string()),
                "BINDIZR_ACCESS_LOG_SAVE" => Some("denied".to_string()),
                "BINDIZR_ACCESS_LOG_MAX_DAYS" => Some("3".to_string()),
                "BINDIZR_SYNC_LOG_INTERVAL_SECS" => Some("0".to_string()),
                "BINDIZR_SYNC_LOG_LAG_GRACE_SECS" => Some("0".to_string()),
                "BINDIZR_SYNC_LOG_FAILURE_THRESHOLD" => Some("1".to_string()),
                "BINDIZR_SYNC_LOG_MAX_DAYS" => Some("0".to_string()),
                "BINDIZR_TRANSFER_LOG_SAVE" => Some("unserved".to_string()),
                "BINDIZR_TRANSFER_LOG_MAX_DAYS" => Some("7".to_string()),
                "BINDIZR_LOGGING_LEVEL" => Some("info".to_string()),
                "BINDIZR_LOGGING_FORMAT" => Some("json".to_string()),
                _ => None,
            })
        })
        .unwrap();

    assert_eq!(overridden.api.listen_addr.to_string(), "0.0.0.0");
    assert_eq!(overridden.api.listen_port, 8000);
    assert!(!overridden.api.authentication_required);
    assert!(!overridden.api.metrics_enabled);
    assert!(overridden.api.external_dns_enabled);
    assert_eq!(
        overridden.api.tls.cert_file.as_deref(),
        Some("/tls/api.crt")
    );
    assert_eq!(overridden.api.tls.key_file.as_deref(), Some("/tls/api.key"));
    assert_eq!(overridden.database.database_type, DatabaseType::MySql);
    assert_eq!(
        overridden.database.mysql.url,
        "mysql://user:p#ss&word@mysql:3306/bindizr"
    );
    assert_eq!(
        overridden.database.tls.mode,
        Some(DatabaseTlsMode::VerifyFull)
    );
    assert_eq!(
        overridden.database.tls.ca_file.as_deref(),
        Some("/tls/db-ca.crt")
    );
    assert_eq!(overridden.dns.listen_addr.to_string(), "127.0.0.2");
    assert_eq!(overridden.dns.listen_port, 5353);
    assert_eq!(overridden.dns.catalog_zone_name.as_str(), "catalog.staging");
    assert!(!overridden.dns.nsupdate.tsig_required);
    assert_eq!(overridden.dns.notify.batch_ms, 50);
    assert_eq!(overridden.dns.notify.retries, 7);
    assert_eq!(overridden.dns.notify.timeout_secs, 11);
    assert_eq!(overridden.dns.tls.listen_port, 8853);
    assert_eq!(
        overridden.dns.tls.cert_file.as_deref(),
        Some("/tls/xot.crt")
    );
    assert_eq!(overridden.dns.tls.key_file.as_deref(), Some("/tls/xot.key"));

    // 0 is the off switch, not a rejected value.
    assert_eq!(overridden.dns.scheduler_interval_secs, 0);
    assert_eq!(overridden.dns.zone_defaults.default_ttl.as_secs(), 600);
    assert_eq!(overridden.history.max_days, 0);
    assert_eq!(overridden.activity_log.max_days, 30);
    assert_eq!(overridden.access_log.save, SavedRequests::Denied);
    assert_eq!(overridden.access_log.max_days, 3);
    assert_eq!(overridden.sync_log.interval_secs, 0);
    assert_eq!(overridden.sync_log.lag_grace_secs, 0);
    assert_eq!(overridden.sync_log.failure_threshold.get(), 1);
    assert_eq!(overridden.sync_log.max_days, 0);
    assert_eq!(overridden.transfer_log.save, SavedTransfers::Unserved);
    assert_eq!(overridden.transfer_log.max_days, 7);
    assert_eq!(overridden.logging.level, LogLevel::Info);
    assert_eq!(overridden.logging.format, LogFormat::Json);
}

/// Verify that both configuration sources reject a zero failure threshold.
#[test]
fn sync_log_rejects_zero_failure_threshold() {
    let error = parse_config(TestConfigToml {
        dns_extra: "[sync_log]\nfailure_threshold = 0",
        ..Default::default()
    })
    .unwrap_err();
    assert!(matches!(error, ConfigError::Parse { .. }), "{error}");

    let env_key = "BINDIZR_SYNC_LOG_FAILURE_THRESHOLD";
    let error = Config::from_toml(&TestConfigToml::default().render(), |name| {
        Ok((name == env_key).then(|| "0".to_string()))
    })
    .unwrap_err();
    assert!(
        matches!(error, ConfigError::Env { name, .. } if name == env_key),
        "{error}"
    );
}

/// Verify that synchronization configuration rejects unknown keys.
#[test]
fn sync_log_rejects_unknown_keys() {
    for settings in [
        "[sync_log]\nauto_notify = true",
        "[sync_log.lag_grace_by_secondary]\nns2 = 60",
    ] {
        let error = parse_config(TestConfigToml {
            dns_extra: settings,
            ..Default::default()
        })
        .unwrap_err();
        assert!(
            matches!(error, ConfigError::Parse { .. }),
            "{settings}: {error}"
        );
    }
}

/// Verify that `apply_env_overrides` rejects invalid values.
#[test]
fn apply_env_overrides_rejects_invalid_values() {
    let mut overridden = parse_config(TestConfigToml {
        unselected_databases: false,
        ..Default::default()
    })
    .unwrap();

    let error = overridden
        .apply_env_overrides(|name| {
            Ok(match name {
                "BINDIZR_API_LISTEN_PORT" => Some("not-a-port".to_string()),
                _ => None,
            })
        })
        .unwrap_err();

    assert!(
        error
            .to_string()
            .contains("invalid BINDIZR_API_LISTEN_PORT environment variable")
    );
}

/// Verify that `resolve_config_path` prefers argument then env then default.
#[test]
fn resolve_config_path_prefers_argument_then_env_then_default() {
    let env =
        |name: &str| Ok((name == "BINDIZR_CONFIG_PATH").then(|| "/env/path.toml".to_string()));

    assert_eq!(
        resolve_config_path_with_env(Some("/arg/path.toml"), env).unwrap(),
        "/arg/path.toml"
    );
    assert_eq!(
        resolve_config_path_with_env(None, env).unwrap(),
        "/env/path.toml"
    );
    assert_eq!(
        resolve_config_path_with_env(None, |_| Ok(None)).unwrap(),
        DEFAULT_CONFIG_PATH
    );
}

/// Verify that `from_toml` rejects a database CA file no mode would check.
#[test]
fn from_toml_rejects_a_database_ca_file_without_a_verifying_mode() {
    let base = TestConfigToml::default().render();

    for mode in ["", "mode = \"require\"\n"] {
        let toml = format!("{base}\n[database.tls]\n{mode}ca_file = \"/tls/db-ca.crt\"\n");
        let error = Config::from_toml(&toml, |_| Ok(None)).unwrap_err();
        assert!(
            matches!(error, ConfigError::DatabaseTlsCaUnchecked),
            "mode={mode:?}: {error}"
        );
    }

    let toml =
        format!("{base}\n[database.tls]\nmode = \"verify-ca\"\nca_file = \"/tls/db-ca.crt\"\n");
    let parsed = Config::from_toml(&toml, |_| Ok(None)).unwrap();

    assert_eq!(parsed.database.tls.mode, Some(DatabaseTlsMode::VerifyCa));
}

/// Verify that `DatabaseTlsMode` has one spelling across `as_str`, serde, and `FromStr`.
#[test]
fn database_tls_mode_spells_itself_once() {
    for value in [
        DatabaseTlsMode::Disable,
        DatabaseTlsMode::Prefer,
        DatabaseTlsMode::Require,
        DatabaseTlsMode::VerifyCa,
        DatabaseTlsMode::VerifyFull,
    ] {
        assert_eq!(serde_json::to_value(value).unwrap(), json!(value.as_str()));
        assert_eq!(
            serde_json::from_value::<DatabaseTlsMode>(json!(value.as_str())).unwrap(),
            value
        );
        assert_eq!(value.as_str().parse::<DatabaseTlsMode>().unwrap(), value);
    }
}

/// Verify that `from_toml` rejects port zero.
#[test]
fn from_toml_rejects_port_zero() {
    // Port 0 binds an ephemeral one, somewhere no client could find.
    let error = parse_config(TestConfigToml {
        dns_listen_port: 0,
        ..Default::default()
    })
    .unwrap_err();

    assert!(
        error.to_string().contains("dns.listen_port must not be 0"),
        "{error}"
    );

    let error = parse_config(TestConfigToml {
        api_listen_port: 0,
        ..Default::default()
    })
    .unwrap_err();

    assert!(
        error.to_string().contains("api.listen_port must not be 0"),
        "{error}"
    );

    let error = parse_config(TestConfigToml {
        dns_extra: "[dns.tls]\nlisten_port = 0",
        ..Default::default()
    })
    .unwrap_err();

    assert!(
        error
            .to_string()
            .contains("dns.tls.listen_port must not be 0"),
        "{error}"
    );
}

/// Verify that `from_toml` keeps 853 for TLS and 53 for cleartext (RFC 7858,
/// Section 3.1), whether or not the TLS listener is on.
#[test]
fn from_toml_rejects_the_ports_rfc_7858_reserves() {
    let error = parse_config(TestConfigToml {
        dns_listen_port: 853,
        ..Default::default()
    })
    .unwrap_err();

    assert!(
        error
            .to_string()
            .contains("dns.listen_port must not be 853: it carries DNS over TLS"),
        "{error}"
    );

    let error = parse_config(TestConfigToml {
        dns_extra: "[dns.tls]\nlisten_port = 53",
        ..Default::default()
    })
    .unwrap_err();

    assert!(
        error
            .to_string()
            .contains("dns.tls.listen_port must not be 53: it carries cleartext DNS"),
        "{error}"
    );
}

/// Verify that `from_toml` rejects a TLS certificate without its key, and
/// the reverse, for the API and the DNS listener alike.
#[test]
fn from_toml_rejects_a_tls_half_pair() {
    let error = parse_config(TestConfigToml {
        api_extra: "[api.tls]\ncert_file = \"/tls/api.crt\"",
        ..Default::default()
    })
    .unwrap_err();

    assert!(
        error
            .to_string()
            .contains("api.tls.cert_file needs api.tls.key_file"),
        "{error}"
    );

    let error = parse_config(TestConfigToml {
        api_extra: "[api.tls]\nkey_file = \"/tls/api.key\"",
        ..Default::default()
    })
    .unwrap_err();

    assert!(
        error
            .to_string()
            .contains("api.tls.key_file needs api.tls.cert_file"),
        "{error}"
    );

    let error = parse_config(TestConfigToml {
        dns_extra: "[dns.tls]\ncert_file = \"/tls/xot.crt\"",
        ..Default::default()
    })
    .unwrap_err();

    assert!(
        error
            .to_string()
            .contains("dns.tls.cert_file needs dns.tls.key_file"),
        "{error}"
    );

    let error = parse_config(TestConfigToml {
        dns_extra: "[dns.tls]\nkey_file = \"/tls/xot.key\"",
        ..Default::default()
    })
    .unwrap_err();

    assert!(
        error
            .to_string()
            .contains("dns.tls.key_file needs dns.tls.cert_file"),
        "{error}"
    );
}

/// Verify that `from_toml` rejects listeners sharing a port.
#[test]
fn from_toml_rejects_listeners_sharing_a_port() {
    let error = parse_config(TestConfigToml {
        api_listen_port: 5353,
        dns_listen_port: 5353,
        ..Default::default()
    })
    .unwrap_err();

    assert!(
        error
            .to_string()
            .contains("api and dns cannot share port 5353"),
        "{error}"
    );
}

/// Verify that the TLS listener's port is checked against the others only
/// while the listener is on.
#[test]
fn from_toml_checks_the_tls_port_only_while_the_listener_is_on() {
    // Off, the port is never bound, so an API on 853 is fine.
    let parsed = parse_config(TestConfigToml {
        api_listen_port: 853,
        ..Default::default()
    })
    .unwrap();

    assert_eq!(parsed.dns.tls.listen_port, 853);

    let on = "[dns.tls]\ncert_file = \"/tls/xot.crt\"\nkey_file = \"/tls/xot.key\"";
    let error = parse_config(TestConfigToml {
        api_listen_port: 853,
        dns_extra: on,
        ..Default::default()
    })
    .unwrap_err();

    assert!(
        error
            .to_string()
            .contains("api and dns.tls cannot share port 853"),
        "{error}"
    );

    // The TLS listener shares the DNS address, so equal ports always collide.
    let error = parse_config(TestConfigToml {
        dns_listen_port: 8853,
        dns_extra: "[dns.tls]\nlisten_port = 8853\ncert_file = \"/tls/xot.crt\"\nkey_file = \"/tls/xot.key\"",
        ..Default::default()
    })
    .unwrap_err();

    assert!(
        error
            .to_string()
            .contains("dns and dns.tls cannot share port 8853"),
        "{error}"
    );
}

/// Verify that a reload refuses what a running process cannot adopt.
#[test]
fn reload_rejects_settings_that_require_restart() {
    // authentication_required is in the list because the router is built
    // once: a section is fixed whole, not field by field.
    let current = parse_config(TestConfigToml::default()).unwrap();

    let mut api_moved = current.clone();
    api_moved.api.listen_port += 1;

    assert_eq!(current.fixed_settings_changed(&api_moved), ["api"]);

    let mut auth_toggled = current.clone();
    auth_toggled.api.authentication_required = !current.api.authentication_required;

    assert_eq!(current.fixed_settings_changed(&auth_toggled), ["api"]);

    let mut db_moved = current.clone();
    db_moved.database.database_type = DatabaseType::MySql;

    assert_eq!(current.fixed_settings_changed(&db_moved), ["database"]);

    let mut dns_moved = current.clone();
    dns_moved.dns.listen_port += 1;

    assert_eq!(
        current.fixed_settings_changed(&dns_moved),
        ["dns.listen_port"]
    );

    let mut catalog_renamed = current.clone();
    catalog_renamed.dns.catalog_zone_name = ZoneName::parse("catalog.other").unwrap();

    assert_eq!(
        current.fixed_settings_changed(&catalog_renamed),
        ["dns.catalog_zone_name"]
    );

    // The TLS listener is bound and its certificate read at startup.
    let mut tls_moved = current.clone();
    tls_moved.dns.tls.listen_port += 1;

    assert_eq!(current.fixed_settings_changed(&tls_moved), ["dns.tls"]);
}

/// Verify that `from_toml` rejects a catalog zone name that is not a zone name.
#[test]
fn from_toml_rejects_an_unusable_catalog_zone_name() {
    // The name is served as a zone and copied into every secondary's
    // configuration, so it must fail at startup rather than on transfer.
    let error = parse_config(TestConfigToml {
        dns_extra: "catalog_zone_name = \"catalog bindizr\"",
        ..Default::default()
    })
    .unwrap_err();

    // The TOML error points at the line, so the setting and the reason are
    // both named.
    let message = error.to_string();

    assert!(
        message.contains("catalog_zone_name") && message.contains("whitespace"),
        "unexpected error: {error}"
    );
}

/// Verify that `is_catalog_zone` matches the configured name, ignoring case.
#[test]
fn is_catalog_zone_matches_the_configured_name_ignoring_case() {
    let parsed = parse_config(TestConfigToml {
        dns_extra: "catalog_zone_name = \"catalog.prod\"",
        ..Default::default()
    })
    .unwrap();

    // RFC 4343: a query name arrives in whatever case the client used.
    assert!(parsed.dns.is_catalog_zone("catalog.prod"));
    assert!(parsed.dns.is_catalog_zone("CATALOG.PROD"));
    assert!(!parsed.dns.is_catalog_zone("catalog.bindizr"));
    assert!(!parsed.dns.is_catalog_zone("catalog.prod.example"));
}

/// Verify that equivalent DNS escapes match without in-label dots being confused with boundaries.
#[test]
fn is_catalog_zone_compares_decoded_labels() {
    for (catalog_zone_name, question_zone_name, other_zone_name) in [
        (
            r"cat\046alog.example",
            r"CAT\.ALOG.EXAMPLE",
            "cat.alog.example",
        ),
        (
            r"cat\092alog.example",
            r"cat\\alog.example",
            "catalog.example",
        ),
        (
            r"cat\255alog.example",
            r"CAT\255ALOG.EXAMPLE",
            r"cat\254alog.example",
        ),
    ] {
        let dns = DnsConfig {
            catalog_zone_name: ZoneName::parse(catalog_zone_name).unwrap(),
            ..Default::default()
        };

        assert!(
            dns.is_catalog_zone(question_zone_name),
            "{catalog_zone_name} != {question_zone_name}"
        );
        assert!(
            !dns.is_catalog_zone(other_zone_name),
            "{catalog_zone_name} == {other_zone_name}"
        );
        assert!(!dns.is_catalog_zone("."), "catalog={catalog_zone_name}");
        assert!(!dns.is_catalog_zone(r"bad\"), "catalog={catalog_zone_name}");
    }
}

/// Verify that catalog names whose generated member owners exceed the DNS wire limit are rejected.
#[test]
fn from_toml_checks_catalog_member_owner_lengths_after_overrides() {
    for last_len in [22, 23, 53, 54, 61] {
        let catalog_zone_name = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(last_len)
        );

        assert_eq!(
            ZoneName::parse(&catalog_zone_name)
                .unwrap()
                .to_wire()
                .unwrap()
                .len(),
            194 + last_len
        );
        let text = format!(
            "{}\n[dns]\ncatalog_zone_name = '{catalog_zone_name}'\n",
            "[database]\ntype = 'sqlite'\n[database.sqlite]\nfile_path = ':memory:'"
        );
        let file = Config::from_toml(&text, |_| Ok(None));
        let overridden = Config::from_toml(&TestConfigToml::default().render(), |name| {
            Ok((name == "BINDIZR_DNS_CATALOG_ZONE_NAME").then(|| catalog_zone_name.clone()))
        });

        for (source, result) in ["file", "environment"].into_iter().zip([file, overridden]) {
            assert_eq!(
                result.is_ok(),
                last_len == 22,
                "{source}, wire length {}: {result:?}",
                194 + last_len
            );

            if let Err(error) = result {
                assert!(
                    error.to_string().contains("dns.catalog_zone_name"),
                    "{source}, last_label_len={last_len}: {error}"
                );
            }
        }
    }

    let escaped_zone_name = format!(
        "{}.{}.{}.{}",
        r"\255".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(22)
    );

    assert!(escaped_zone_name.len() > 255);
    assert!(
        Config::from_toml(&TestConfigToml::default().render(), |name| {
            Ok((name == "BINDIZR_DNS_CATALOG_ZONE_NAME").then(|| escaped_zone_name.clone()))
        })
        .is_ok()
    );
}

/// Verify that the catalog zone name is stored canonically, so an FQDN or a
/// padded spelling still matches a query name.
#[test]
fn from_toml_canonicalizes_catalog_zone_name() {
    for dns_extra in [
        "catalog_zone_name = \"catalog.Prod.\"",
        "catalog_zone_name = \" catalog.prod \"",
    ] {
        let parsed = parse_config(TestConfigToml {
            dns_extra,
            ..Default::default()
        })
        .unwrap();

        assert_eq!(
            parsed.dns.catalog_zone_name.as_str(),
            "catalog.prod",
            "{dns_extra}"
        );
        assert!(parsed.dns.is_catalog_zone("catalog.prod"), "{dns_extra}");
    }
}

/// Verify that a reload takes the settings read per use.
#[test]
fn reload_applies_settings_read_per_use() {
    let current = parse_config(TestConfigToml::default()).unwrap();

    let mut next = current.clone();
    next.dns.notify.retries = 9;
    next.sync_log.interval_secs = 15;
    next.logging.level = LogLevel::Warn;

    assert!(current.fixed_settings_changed(&next).is_empty());
    assert_eq!(
        current.changed_settings(&next),
        ["dns", "sync_log", "logging"]
    );
    assert!(current.changed_settings(&current).is_empty());
}

/// Verify that the catalog zone name override is parsed like the file's value.
#[test]
fn apply_env_overrides_rejects_an_unusable_catalog_zone_name() {
    let mut config = parse_config(TestConfigToml::default()).unwrap();

    let error = config
        .apply_env_overrides(|name| {
            Ok(match name {
                "BINDIZR_DNS_CATALOG_ZONE_NAME" => Some("catalog bindizr".to_string()),
                _ => None,
            })
        })
        .unwrap_err();

    assert!(
        matches!(error, ConfigError::CatalogZoneName(_)),
        "unexpected error: {error}"
    );
}

/// Verify that a zero zone default is refused when the configuration loads,
/// though a request may give zero for its own zone.
#[test]
fn dns_validate_rejects_a_zero_zone_default() {
    let mut parsed = parse_config(TestConfigToml::default()).unwrap();
    parsed.dns.zone_defaults.retry = SoaInterval::from_secs(0);

    let error = parsed.dns.validate().unwrap_err();

    assert!(
        matches!(error, ConfigError::ZoneDefaultZero { field: "retry" }),
        "unexpected error: {error}"
    );
}

/// Verify that `DatabaseType` has one spelling across `as_str`, serde, and `FromStr`.
#[test]
fn database_type_spells_itself_once() {
    for value in [
        DatabaseType::MySql,
        DatabaseType::Sqlite,
        DatabaseType::Postgres,
    ] {
        assert_eq!(serde_json::to_value(value).unwrap(), json!(value.as_str()));
        assert_eq!(
            serde_json::from_value::<DatabaseType>(json!(value.as_str())).unwrap(),
            value
        );
        assert_eq!(value.as_str().parse::<DatabaseType>().unwrap(), value);
    }
}

/// Verify that `SavedTransfers` has one spelling across `as_str`, serde, and `FromStr`.
#[test]
fn saved_transfers_spells_itself_once() {
    for value in [
        SavedTransfers::All,
        SavedTransfers::Unserved,
        SavedTransfers::None,
    ] {
        assert_eq!(serde_json::to_value(value).unwrap(), json!(value.as_str()));
        assert_eq!(
            serde_json::from_value::<SavedTransfers>(json!(value.as_str())).unwrap(),
            value
        );
        assert_eq!(value.as_str().parse::<SavedTransfers>().unwrap(), value);
    }
}

/// Verify that `SavedRequests` has one spelling across `as_str`, serde, and `FromStr`.
#[test]
fn saved_requests_spells_itself_once() {
    for value in [
        SavedRequests::All,
        SavedRequests::Denied,
        SavedRequests::None,
    ] {
        assert_eq!(serde_json::to_value(value).unwrap(), json!(value.as_str()));
        assert_eq!(
            serde_json::from_value::<SavedRequests>(json!(value.as_str())).unwrap(),
            value
        );
        assert_eq!(value.as_str().parse::<SavedRequests>().unwrap(), value);
    }
}

/// Verify that zone history reads `[history]` and each log its own `[<subject>_log]` table.
#[test]
fn from_toml_reads_history_and_log_tables() {
    let parsed = Config::from_toml(
        "[database.sqlite]\nfile_path = \"file::memory:?cache=shared\"\n\
         [history]\nmax_days = 30\n\
         [activity_log]\nmax_days = 0\n\
         [access_log]\nsave = \"denied\"\nmax_days = 7\n\
         [transfer_log]\nsave = \"unserved\"\nmax_days = 14\n",
        |_| Ok(None),
    )
    .unwrap();

    assert_eq!(parsed.history.max_days, 30);
    assert_eq!(parsed.activity_log.max_days, 0);
    assert_eq!(parsed.access_log.save, SavedRequests::Denied);
    assert_eq!(parsed.access_log.max_days, 7);
    assert_eq!(parsed.transfer_log.save, SavedTransfers::Unserved);
    assert_eq!(parsed.transfer_log.max_days, 14);
}

/// Verify that `LogFormat` has one spelling across `as_str`, serde, and `FromStr`.
#[test]
fn log_format_spells_itself_once() {
    for value in [LogFormat::Text, LogFormat::Json] {
        assert_eq!(serde_json::to_value(value).unwrap(), json!(value.as_str()));
        assert_eq!(
            serde_json::from_value::<LogFormat>(json!(value.as_str())).unwrap(),
            value
        );
        assert_eq!(value.as_str().parse::<LogFormat>().unwrap(), value);
    }
}

/// Verify that `LogLevel` has one spelling across `as_str`, serde, and `FromStr`.
#[test]
fn log_level_spells_itself_once() {
    for value in [
        LogLevel::Trace,
        LogLevel::Debug,
        LogLevel::Info,
        LogLevel::Warn,
        LogLevel::Error,
    ] {
        assert_eq!(serde_json::to_value(value).unwrap(), json!(value.as_str()));
        assert_eq!(
            serde_json::from_value::<LogLevel>(json!(value.as_str())).unwrap(),
            value
        );
        assert_eq!(value.as_str().parse::<LogLevel>().unwrap(), value);
    }
}

/// Verify that `dns.transfer.tls_required` needs the TLS listener the
/// transfers are sent to.
#[test]
fn from_toml_requires_the_tls_listener_to_tls_required() {
    let error = parse_config(TestConfigToml {
        dns_extra: "[dns.transfer]\ntls_required = true",
        ..Default::default()
    })
    .unwrap_err();

    assert!(
        error
            .to_string()
            .contains("dns.transfer.tls_required needs dns.tls.cert_file and dns.tls.key_file"),
        "{error}"
    );

    let parsed = parse_config(TestConfigToml {
        dns_extra: "[dns.tls]\ncert_file = \"/tls/xot.crt\"\nkey_file = \"/tls/xot.key\"\n\n[dns.transfer]\ntls_required = true",
        ..Default::default()
    })
    .unwrap();

    assert!(parsed.dns.transfer.tls_required);
}

/// Verify that the TCP limits and the `[dns.import]` block are read with their bounds and
/// their environment variables.
#[test]
fn from_toml_reads_the_tcp_limits_and_the_import_block() {
    let parsed = parse_config(TestConfigToml {
        dns_extra: "tcp_idle_timeout_secs = 60\ntcp_max_connections = 512\n\n[dns.import]\ntimeout_secs = 120\nmax_records = 1000000",
        ..Default::default()
    })
    .unwrap();

    assert_eq!(parsed.dns.tcp_idle_timeout_secs, 60);
    assert_eq!(parsed.dns.tcp_max_connections, 512);
    assert_eq!(parsed.dns.import.timeout_secs, 120);
    assert_eq!(parsed.dns.import.max_records, 1_000_000);

    // The keepalive option carries 16-bit deciseconds, so the idle timeout
    // is bounded above as well.
    for (extra, message) in [
        (
            "tcp_idle_timeout_secs = 6554",
            "dns.tcp_idle_timeout_secs must be between 1 and 6553",
        ),
        (
            "tcp_max_connections = 0",
            "dns.tcp_max_connections must be at least 1",
        ),
        (
            "[dns.import]\nmax_records = 0",
            "dns.import.max_records must be at least 1",
        ),
    ] {
        let error = parse_config(TestConfigToml {
            dns_extra: extra,
            ..Default::default()
        })
        .unwrap_err();
        assert!(error.to_string().contains(message), "{error}");
    }

    let mut overridden = parse_config(TestConfigToml::default()).unwrap();
    overridden
        .apply_env_overrides(|name| {
            Ok(match name {
                "BINDIZR_DNS_TCP_IDLE_TIMEOUT_SECS" => Some("45".to_string()),
                "BINDIZR_DNS_TCP_MAX_CONNECTIONS" => Some("256".to_string()),
                "BINDIZR_DNS_IMPORT_TIMEOUT_SECS" => Some("90".to_string()),
                "BINDIZR_DNS_IMPORT_MAX_RECORDS" => Some("5".to_string()),
                _ => None,
            })
        })
        .unwrap();

    assert_eq!(overridden.dns.tcp_idle_timeout_secs, 45);
    assert_eq!(overridden.dns.tcp_max_connections, 256);
    assert_eq!(overridden.dns.import.timeout_secs, 90);
    assert_eq!(overridden.dns.import.max_records, 5);
}
