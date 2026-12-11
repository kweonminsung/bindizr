# HTTP API

Manage zones, records, secondaries, access control, and DNSSEC over HTTP.
The packaged configuration listens on `0.0.0.0:3000` (all IPv4 addresses);
the Compose and Helm examples use port `8000`. Set
`api.listen_addr = "127.0.0.1"` for access from this host only.

[Open the full API reference :material-open-in-new:](https://kweonminsung.github.io/bindizr/api/){ .md-button .md-button--primary }

Download the [OpenAPI specification](../openapi.yaml) for client generation.

## Authentication

Create the first token with the CLI on the daemon host. For a package install:

```bash
sudo bindizr token create admin --role admin
```

In Docker or Kubernetes, run the same command inside the container or pod.
Save the secret when it is printed; it cannot be retrieved later. Use it in
an `Authorization` header:

```bash
export BINDIZR_TOKEN='<your-token>'
curl -H "Authorization: Bearer $BINDIZR_TOKEN" http://127.0.0.1:3000/zones
```

The `Bearer` scheme is case-insensitive and accepts one or more spaces before
the case-sensitive token. Every `401` response includes
`WWW-Authenticate: Bearer realm="bindizr"` and the usual JSON error body
(RFC 9110, Sections 11.1, 11.4 and 15.5.2); a token that was presented and
refused adds `error="invalid_token"` (RFC 6750, Section 3.1). With
`api.authentication_required = false` no token is presented, so
`GET /tokens/self` and `GET /tokens/self/grants` answer `404`. Browsers may
call the API from any origin: the preflight response names the request's
own headers, `Authorization` included.

Each token belongs to a [role](../cli/access-control.md). The built-in `admin`
role has full access; create narrower roles for applications. A token with
`access:manage` can create roles and further tokens through the API.
`GET /tokens/self` shows the caller's token metadata, and
`GET /tokens/self/grants` shows its grants.

If all administrator tokens are lost, create a replacement through the CLI.
`api.authentication_required = false` allows full access without a token;
use it only on a trusted network.

## TLS

For access off-host, configure HTTPS or use a TLS-terminating proxy. To serve
HTTPS directly, set both PEM file paths:

```toml
[api]
listen_addr = "0.0.0.0"

[api.tls]
cert_file = "/etc/bindizr/tls/tls.crt"
key_file = "/etc/bindizr/tls/tls.key"
```

Supplying only one file is rejected at startup. A renewed pair is re-read by
`bindizr config reload` (or `SIGHUP`); the `[api]` settings themselves require
a restart. With a proxy or Ingress terminating TLS, keep Bindizr's HTTP
listener on loopback or a private network.

## Listings

Paginated listings return `items` and a `pagination` object containing
`limit`, `offset`, and `total`. The API defaults to 50 items per page and
accepts at most 1000:

```bash
curl -H "Authorization: Bearer $BINDIZR_TOKEN" \
  'http://127.0.0.1:3000/zones?limit=20&offset=40'
```

`/zones` and `/records` also accept `sort` and `order`; tied values are ordered
by ID. CLI list commands use `--limit` and `--offset` and return all matching
items when `--limit` is omitted. An explicit limit must be 1–1000.

To include generated DNSSEC records, use
`GET /records?zone_name=example.com&include_dnssec=true`. They follow user records in
the same pagination. Name, type, and TTL filters apply to both; `search`
matches generated records by name only, `priority` excludes them, and
`value` cannot be combined with `include_dnssec=true`. Name, type, and TTL
sort each group. Generated records tie on priority and creation time and use
their stored row order in the requested direction.

## Request fields and errors

Most requests ignore unknown fields. Record and zone deletion, zone rollback,
and NOTIFY reject unknown query parameters. Zone imports, role grant creation,
and API token creation reject unknown JSON fields.

Errors normally return an object with `error` and `code`. Zone-import
validation errors return `422` with the import report, including per-record
errors; no changes are applied.

## Unauthenticated endpoints

- `GET /health` checks database availability.
- `GET /metrics` serves [Prometheus metrics](metrics.md) when
  `api.metrics_enabled` is on (the default).
- `GET /openapi.json` and `GET /openapi.yaml` serve the API specification when
  `api.openapi_enabled` is on (off by default).

These endpoints do not require an API token. The OpenAPI endpoints describe
the complete API surface; health and metrics expose no zone records.
