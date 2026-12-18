# Configuration

Bindizr reads configuration from `/etc/bindizr/bindizr.conf.toml`, and every
option can also be set with an environment variable. The Compose examples use
environment variables; the Helm chart renders non-secret options into a
ConfigMap and supplies the database URL through a Secret.

The file path can be overridden with `-c <FILE>` on `start`, `doctor`, and
`config check`, or with the `BINDIZR_CONFIG_PATH` environment variable.
Environment variables are applied **after** the file is parsed, so they win
over anything the file sets.

```bash
bindizr config check            # validate a file without starting
bindizr config list             # show what the running daemon loaded
bindizr config reload           # re-read the file in the running daemon
```

## Reloading

Use `bindizr config reload`, `systemctl reload bindizr`, or `SIGHUP` to apply
reloadable settings. If any fixed setting changes, the entire reload is
rejected and the current configuration stays active.

| Settings | Reload behavior |
| --- | --- |
| `[logging]`, `[history]`, `[activity_log]`, `[access_log]`, `[transfer_log]`, `[sync_log]`, and `[dns]` except the settings below | Reloadable |
| `[api]`, `[database]`, `[dns.tls]`, `dns.listen_addr`, `dns.listen_port`, `dns.catalog_zone_name`, `dns.tcp_max_connections` | Restart required |
| The certificate and key files `[api.tls]` and `[dns.tls]` name | Re-read on reload, so a renewed pair serves without a restart; the paths stay fixed |

A reload names the sections it changed; a refusal names the settings that
would need a restart and leaves the running configuration alone.

## Configuration file

Packages install this file; create it manually for other installations.
Omitted keys and sections use defaults; an empty string (`""`) does not.
Environment variables override file values. The selected database needs a
file path or URL. Unknown keys are rejected by `config check`.

The Docker configuration uses API port `8000` and DNS port `53`.

`dns.listen_addr = "0.0.0.0"` accepts requests on all local IPv4 addresses;
`"::"` listens on IPv6. On Linux and macOS, UDP replies use the IP address
queried by the client, including with wildcard listeners (RFC 2181, Section 4.1).

```toml title="/etc/bindizr/bindizr.conf.toml"
# Uncomment to override defaults. Database URLs and TLS settings are examples.

[api]
# listen_addr = "0.0.0.0"
# listen_port = 3000
# authentication_required = true # true | false; true requires an API token, which `bindizr token create` makes first
# metrics_enabled = true        # true | false; Prometheus metrics at /metrics (unauthenticated)
# external_dns_enabled = false  # true | false; ExternalDNS provider API at /external-dns
# openapi_enabled = false       # true | false; OpenAPI document at /openapi.json and /openapi.yaml (unauthenticated)

[api.tls]                     # Set both files to serve HTTPS
# cert_file = "/etc/bindizr/tls/tls.crt"
# key_file = "/etc/bindizr/tls/tls.key"

[database]
# type = "sqlite"             # sqlite | mysql | postgresql

# [database.mysql]
# url = "mysql://user:password@hostname:port/database"

[database.sqlite]
file_path = "/var/lib/bindizr/bindizr.db"

# [database.postgresql]
# url = "postgresql://user:password@hostname:port/database"

[database.tls]                # TLS to the MySQL or PostgreSQL server; unset leaves it to the URL
# mode = "verify-full"        # disable | prefer | require | verify-ca | verify-full
# ca_file = "/etc/bindizr/db-ca.crt"  # A private issuer; needs verify-ca or verify-full

[dns]
# listen_addr = "0.0.0.0"
# listen_port = 5300            # UDP and TCP; 53 is left to BIND on the same host, 853 to TLS (RFC 7858)
# catalog_zone_name = "catalog.bindizr"  # RFC 9432 catalog zone the secondaries follow; fixed while running
# scheduler_interval_secs = 3600         # Seconds between signing, rollover, and pruning passes
# tcp_idle_timeout_secs = 30             # TCP/TLS idle seconds; advertised via edns-tcp-keepalive (RFC 7828)
# tcp_max_connections = 128              # Per-listener TCP/TLS connection limit; excess waits in the backlog

[dns.notify]                  # NOTIFY to the secondaries
# batch_ms = 0                # Window to batch a zone's NOTIFYs (0 = send before answering)
# retries = 3
# timeout_secs = 3            # Seconds to wait for each NOTIFY, SOA probe, and parent-NS query

[dns.nsupdate]                # nsupdate (RFC 2136)
# tsig_required = true          # true | false; false admits unsigned updates from anyone

[dns.tls]                     # Set both files to serve zone transfers over TLS (XoT, RFC 9103)
# listen_port = 853           # On dns.listen_addr; never 53 (RFC 7858, Section 3.1)
# cert_file = "/etc/bindizr/tls/xot.crt"
# key_file = "/etc/bindizr/tls/xot.key"

[dns.transfer]                # Zone transfers
# cache_max_records = 500000  # Total cached records; oversized zones bypass the cache (0 = disabled)
# tls_required = false         # true | false; true requires [dns.tls] for AXFR/IXFR; SOA queries remain available

[dns.import]                  # zone import --from-server: the AXFR Bindizr pulls
# timeout_secs = 30
# max_records = 200000        # A larger zone is refused

[dns.zone_defaults]           # Applied when a zone-creation request omits the field
# default_ttl = 3600                    # Default record TTL (seconds)
# refresh = 300                 # SOA refresh; fallback when NOTIFY is lost
# retry = 60                    # SOA retry
# expire = 3600000              # SOA expire
# minimum_ttl = 86400           # SOA minimum (negative-caching TTL)

[history]                     # Zone versions and record changes for diff, rollback, and IXFR
# max_days = 365              # Days kept (0 = forever)

# The logs read with `bindizr log <subject>` and GET /logs/<subject>; [logging] below is Bindizr's own output
[activity_log]                   # Committed DNS and management changes and recorded operation results
# max_days = 365              # Days kept (0 = forever)

[access_log]                  # The API requests and nsupdates answered, denied, or failed
# save = "all"                # all | denied | none; denied keeps 401/403, TSIG rejections and REFUSED alone
# max_days = 30               # Days kept (0 = forever)

[sync_log]                    # Scheduled SOA checks and synchronization incidents
# interval_secs = 60          # Seconds from the end of one SOA check round to the next (0 = pause)
# lag_grace_secs = 300        # Seconds of serial mismatch before an incident opens (0 = first mismatch)
# failure_threshold = 3       # Open an incident after this many consecutive failed SOA checks (minimum 1)
# max_days = 90               # Days to keep completed checks and closed incidents (0 = forever)

[transfer_log]                # The zone transfers each client was answered
# save = "all"                # all | unserved | none; unserved keeps refusals and failures alone
# max_days = 90               # Days kept (0 = forever); each client's last transfer of a zone stays

[logging]                     # Bindizr's own process log, not the logs above
# level = "info"              # error | warn | info | debug | trace
# format = "text"             # text | json; json writes one object per line
```

A reserved character in the user, password, or database of a database `url`
(`#`, `@`, `:`, `/`, `?`, a space) is percent-encoded, `p@ss` as `p%40ss`;
Bindizr decodes the components before connecting. The Helm chart encodes
the credentials it assembles from the bundled database's `auth` values.

`[database.tls]` is the connection to a MySQL or PostgreSQL server, which a
managed database usually requires over TLS. Without a `mode`, TLS is used
when the server offers it and the certificate is not checked; `require`
insists on TLS and checks nothing either. A server reached over a network
should be verified: `verify-full` checks the chain and the host name against
the system's roots, or against `ca_file` when the issuer is private, as the
certificate bundles of RDS and Cloud SQL are. The URL's own parameters
(`sslmode`, `ssl-mode`) still work; a set key overrides them, and `ca_file`
needs its verifying `mode` beside it rather than in the URL.

Use distinct catalog names for independent Bindizr deployments feeding the
same secondary. A catalog name must fit within 216 wire octets, including the
root label: the generated 32-character member ID and `zones` labels need the
remaining 39 octets of DNS's 255-octet name limit. Startup checks the effective
name after environment overrides; presentation escapes do not add wire octets.
Configure [TLS](http-api/index.md#tls) before exposing the API
off-host. Signing settings are managed per zone through [DNSSEC](dnssec/index.md).

## Environment variables

A variable is `BINDIZR_` plus the key's path in upper case with `_` for `.`:
`dns.notify.batch_ms` is `BINDIZR_DNS_NOTIFY_BATCH_MS`.

| Variable | Sets | Notes |
| --- | --- | --- |
| `BINDIZR_CONFIG_PATH` | configuration file path | Falls back to `/etc/bindizr/bindizr.conf.toml` |
| `BINDIZR_API_LISTEN_ADDR` | `api.listen_addr` | |
| `BINDIZR_API_LISTEN_PORT` | `api.listen_port` | |
| `BINDIZR_API_AUTHENTICATION_REQUIRED` | `api.authentication_required` | `true` or `false` |
| `BINDIZR_API_METRICS_ENABLED` | `api.metrics_enabled` | `true` or `false` |
| `BINDIZR_API_EXTERNAL_DNS_ENABLED` | `api.external_dns_enabled` | `true` or `false`; see [ExternalDNS](external-dns.md) |
| `BINDIZR_API_OPENAPI_ENABLED` | `api.openapi_enabled` | `true` or `false`; describes the whole API surface, off by default |
| `BINDIZR_API_TLS_CERT_FILE` | `api.tls.cert_file` | Empty clears it |
| `BINDIZR_API_TLS_KEY_FILE` | `api.tls.key_file` | Empty clears it |
| `BINDIZR_DATABASE_TYPE` | `database.type` | `mysql`, `postgresql`, or `sqlite` |
| `BINDIZR_DATABASE_URL` | the URL for the selected backend | Ignored when the type is `sqlite` |
| `BINDIZR_DATABASE_MYSQL_URL` | `database.mysql.url` | |
| `BINDIZR_DATABASE_POSTGRESQL_URL` | `database.postgresql.url` | |
| `BINDIZR_DATABASE_SQLITE_FILE_PATH` | `database.sqlite.file_path` | |
| `BINDIZR_DATABASE_TLS_MODE` | `database.tls.mode` | `disable`, `prefer`, `require`, `verify-ca`, or `verify-full`; empty leaves it to the URL |
| `BINDIZR_DATABASE_TLS_CA_FILE` | `database.tls.ca_file` | Empty clears it |
| `BINDIZR_DNS_LISTEN_ADDR` | `dns.listen_addr` | |
| `BINDIZR_DNS_LISTEN_PORT` | `dns.listen_port` | |
| `BINDIZR_DNS_CATALOG_ZONE_NAME` | `dns.catalog_zone_name` | every secondary names the same zone in its own configuration |
| `BINDIZR_DNS_NSUPDATE_TSIG_REQUIRED` | `dns.nsupdate.tsig_required` | `true` or `false`; `false` is testing only; see [nsupdate](cli/nsupdate.md#unsigned-requests) |
| `BINDIZR_DNS_SCHEDULER_INTERVAL_SECS` | `dns.scheduler_interval_secs` | `0` disables DNSSEC, zone history, and log maintenance on this instance |
| `BINDIZR_DNS_NOTIFY_BATCH_MS` | `dns.notify.batch_ms` | see [Batching NOTIFY](configuration/advanced.md#batching-notify) |
| `BINDIZR_DNS_NOTIFY_RETRIES` | `dns.notify.retries` | |
| `BINDIZR_DNS_NOTIFY_TIMEOUT_SECS` | `dns.notify.timeout_secs` | also bounds the SOA probes of `zone status` and the parent-NS queries of `dnssec check-ds` |
| `BINDIZR_DNS_TLS_LISTEN_PORT` | `dns.tls.listen_port` | |
| `BINDIZR_DNS_TLS_CERT_FILE` | `dns.tls.cert_file` | Empty clears it |
| `BINDIZR_DNS_TLS_KEY_FILE` | `dns.tls.key_file` | Empty clears it |
| `BINDIZR_DNS_TRANSFER_CACHE_MAX_RECORDS` | `dns.transfer.cache_max_records` | `0` caches nothing; see [Sizing the transfer cache](configuration/advanced.md#sizing-the-transfer-cache) |
| `BINDIZR_DNS_TRANSFER_TLS_REQUIRED` | `dns.transfer.tls_required` | `true` or `false`; `true` needs `[dns.tls]` |
| `BINDIZR_DNS_TCP_IDLE_TIMEOUT_SECS` | `dns.tcp_idle_timeout_secs` | 1 to 6553 |
| `BINDIZR_DNS_TCP_MAX_CONNECTIONS` | `dns.tcp_max_connections` | |
| `BINDIZR_DNS_IMPORT_TIMEOUT_SECS` | `dns.import.timeout_secs` | |
| `BINDIZR_DNS_IMPORT_MAX_RECORDS` | `dns.import.max_records` | |
| `BINDIZR_DNS_ZONE_DEFAULTS_DEFAULT_TTL` | `dns.zone_defaults.default_ttl` | answers an omitted `default_ttl` on zone creation |
| `BINDIZR_DNS_ZONE_DEFAULTS_REFRESH` | `dns.zone_defaults.refresh` | |
| `BINDIZR_DNS_ZONE_DEFAULTS_RETRY` | `dns.zone_defaults.retry` | |
| `BINDIZR_DNS_ZONE_DEFAULTS_EXPIRE` | `dns.zone_defaults.expire` | |
| `BINDIZR_DNS_ZONE_DEFAULTS_MINIMUM_TTL` | `dns.zone_defaults.minimum_ttl` | |
| `BINDIZR_HISTORY_MAX_DAYS` | `history.max_days` | `0` keeps zone versions and record changes forever |
| `BINDIZR_ACTIVITY_LOG_MAX_DAYS` | `activity_log.max_days` | `0` keeps the activity log forever |
| `BINDIZR_ACCESS_LOG_SAVE` | `access_log.save` | `all`, `denied`, or `none` |
| `BINDIZR_ACCESS_LOG_MAX_DAYS` | `access_log.max_days` | `0` keeps the access log forever |
| `BINDIZR_SYNC_LOG_INTERVAL_SECS` | `sync_log.interval_secs` | `0` pauses SOA monitoring |
| `BINDIZR_SYNC_LOG_LAG_GRACE_SECS` | `sync_log.lag_grace_secs` | `0` opens an incident on the first serial mismatch |
| `BINDIZR_SYNC_LOG_FAILURE_THRESHOLD` | `sync_log.failure_threshold` | Minimum `1` consecutive failed SOA check |
| `BINDIZR_SYNC_LOG_MAX_DAYS` | `sync_log.max_days` | `0` keeps completed checks and closed incidents indefinitely |
| `BINDIZR_TRANSFER_LOG_SAVE` | `transfer_log.save` | `all`, `unserved`, or `none` |
| `BINDIZR_TRANSFER_LOG_MAX_DAYS` | `transfer_log.max_days` | `0` keeps the transfer log forever |
| `BINDIZR_LOGGING_LEVEL` | `logging.level` | `error`, `warn`, `info`, `debug`, or `trace` |
| `BINDIZR_LOGGING_FORMAT` | `logging.format` | `text` or `json` |

`BINDIZR_DATABASE_URL` is a convenience for container deployments where the URL
arrives from one secret regardless of backend: it writes to whichever
backend `BINDIZR_DATABASE_TYPE` selected.

## Secondaries

The secondaries are not in this file. They are registered at runtime with
`bindizr secondary create` or `POST /secondaries`, stored beside the zones,
and take effect on the next NOTIFY or transfer — see
[Secondaries](cli/secondaries.md).

When to batch NOTIFY and how to size the transfer cache is in
[Advanced Configuration](configuration/advanced.md).

## Periodic maintenance

Replicas sharing a database coordinate four independent jobs in the `system`
table. DNSSEC, zone history, and log maintenance use `dns.scheduler_interval_secs`.
SOA monitoring uses `sync_log.interval_secs`. Use the same intervals and
`max_days` values across replicas participating in the same job.

## Secondary sync monitoring

Each enabled secondary uses the same grace period. The maintenance scheduler
applies `sync_log.max_days` from check completion or incident closure, including
while SOA monitoring is paused. It retains open incidents and the active
abnormal check used to continue tracking each affected zone and secondary.

Daemons sharing a database run one monitoring round at a time. A stopped
worker's lease expires after 45 seconds. The next round begins after the
configured interval has elapsed since the last round completed. The Helm values
for these settings are under `bindizr.syncLog`.
