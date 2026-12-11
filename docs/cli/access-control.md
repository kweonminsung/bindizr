# Access Control

Bindizr separates **what a caller may do** from **who the caller is**:

**Roles**
:   A role holds rights, as a list of grants. One role serves any number of
    credentials, so taking a right away is one grant edit.

**Credentials**
:   An [API token](#api-tokens) (HTTP API) or a [TSIG key](#tsig-keys)
    (nsupdate, zone transfers, signed NOTIFY) only proves who is calling.
    Every token and every key names exactly one role and carries no rights of
    its own.

The CLI needs no credential: it runs on the daemon host as the daemon's user
and has full control. An HTTP API with `api.authentication_required = false`
is the same, which is why that setting belongs on a trusted network only.

```bash
# A role, one grant, and a token that authenticates into it
bindizr role create external-dns-prod
bindizr role grant external-dns-prod --zone example.com \
    --actions record:read,record:create,record:delete \
    --pattern '*.apps' --types A,AAAA,CNAME,TXT
bindizr token create cluster-a --role external-dns-prod

# The same role behind an RFC 2136 client
bindizr tsig-key create legacy-rfc2136 --role external-dns-prod
```

## Roles

```bash
# Create a role; it holds no grants yet
bindizr role create dns-admins --description 'Operators of the public zones'

# List roles with how many grants, tokens, and keys each has, or show one
bindizr role list
bindizr role get dns-admins

# The tokens and keys in one role
bindizr token list --role dns-admins
bindizr tsig-key list --role dns-admins
```

Delete an unused role with `bindizr role delete <name>`. Deletion is refused
while a token or TSIG key still belongs to it, and the refusal names them.

### The built-in admin role

The `admin` role exists from the first start: every action, in all zones,
including zones created later. It can be neither changed nor deleted. The
first token is created with it on the daemon host:

```bash
sudo bindizr token create admin --role admin
```

## Grants

A grant is a zone scope, a set of actions, and, for record actions, a name
pattern and a type list:

```bash
# All zones, including zones created later: leave out --zone
bindizr role grant dns-admins --actions zone:read,zone:update,record:read

# One zone, narrowed to TXT records at _acme-challenge
bindizr role create challenge-txt
bindizr role grant challenge-txt --zone example.com \
    --actions record:create,record:delete \
    --pattern '_acme-challenge' --types TXT

# List a role's grants, then revoke one by its ID
bindizr role grants challenge-txt
bindizr role revoke challenge-txt <GRANT_ID>
```

Revoking a grant, or deleting a token or TSIG key, waits for changes already
under way and refuses every one after it, a long import from another server
included. A read or zone transfer already under way finishes with what it could
read when it began.

`--pattern` is `*` (any name, the default), `@` (the apex), `*.sub` (`sub`
and every name under it), or an exact name relative to the zone. `--types` is
`*` (the default) or a comma-separated list. Both narrow the `record:*`
actions only; every other action in the same grant applies to the zone
whole.

An operation is allowed when one of the role's grants covers it; there are no
deny rules. How grants combine, and what each operation needs, is in
[Advanced Access Control](advanced.md).

### Actions

| Action | Allows |
| --- | --- |
| `zone:read` | `zone status` and the version list; a zone's details come with any grant reaching it |
| `zone:create` | Creating zones, including `zone import --create`, and with `zone:update` renaming one — needs all zones |
| `zone:update` | Zone settings (including nsupdate SOA), rollback (with whole-zone `record:read`, `record:create` and `record:delete`), NOTIFY; a rename also needs `zone:create` |
| `zone:delete` | Deleting zones |
| `zone:transfer` | A TSIG-signed AXFR/IXFR of the zone |
| `record:read` | Listing and reading records; export, version detail, diffs, and rollback |
| `record:create` | Adding records |
| `record:update` | Retiming records by nsupdate and changing existing records. A move or type change requires this action at both the original and resulting name and type. A caller without `record:read` must supply every field. |
| `record:delete` | Deleting records, found by id without `record:read`; also required for nsupdate CNAME, DNAME, or matching WKS replacement |
| `dnssec:read` | DNSSEC status, `dnssec check-ds`; listing DNSSEC policies |
| `dnssec:manage` | Parent nameserver settings, signing, keys and rollovers. Changing DNSSEC policies requires a grant in all zones. |
| `secondary:read` | Listing secondaries and their details — needs all zones |
| `secondary:manage` | Creating, updating, deleting, and checking secondaries — needs all zones |
| `access:manage` | Tokens, TSIG keys, and roles — needs all zones |
| `log:read` | Reading the [activity, access, transfer, and sync logs](#logs) — needs all zones |

A response carries only records the role can read. A write preview includes
the readable records it changes and the readable ones beside them. The regular
record endpoints and their preview results list the token's per-record
`actions`. Version details and ExternalDNS return records without `actions`.
A grant that writes without reading still learns what its write runs into
— that a record exists, the TTL its name and type share, how many a delete
matches — but never a value, and a change made by record id never names
the record behind it.

Actions marked "needs all zones" are carried only by a grant without
`--zone`. `access:manage` amounts to `admin` — see
[Actions that need all zones](advanced.md#actions-that-need-all-zones).

## API tokens

API tokens authenticate the [HTTP API](../http-api/index.md#authentication).
A token is identified by a unique name, fixed at creation, and its plaintext
secret is shown once, when it is created.

```bash
# Create a token in a role; the secret is printed here and never again
bindizr token create cluster-b --role external-dns-prod

# Create a token that expires
bindizr token create temp --role external-dns-prod --expires-in-days 30

# List tokens (with their roles), only one role's, or delete one
bindizr token list
bindizr token list --role external-dns-prod
bindizr token delete cluster-b
```

A lost token is replaced, not recovered. The CLI stays the recovery path: if
every token in a role with `access:manage` is lost, create a new one on the
daemon host.

Over HTTP, a token with `access:manage` can manage roles and tokens.
Any token can inspect itself with `GET /tokens/self` and its grants with
`GET /tokens/self/grants`; `GET /permissions` answers what those grants come
to, per zone, as a client deciding what to offer needs. See the
[API Reference](https://kweonminsung.github.io/bindizr/api/) for the endpoints.

## TSIG keys

TSIG keys authenticate [nsupdate](nsupdate.md), zone transfers, and
the NOTIFY Bindizr sends to a secondary registered with `--notify-tsig-key` — see
[Signed NOTIFY](secondaries.md#signed-notify). A key's name is what appears
on the wire.

New keys default to HMAC-SHA256. HMAC-SHA384 and HMAC-SHA512 are also supported;
HMAC-SHA1 is available for interoperability as required by RFC 8945, Section 6,
which discourages its use for new deployments.

Generated secrets match the HMAC output length: 20, 32, 48, or 64 bytes for
SHA1, SHA256, SHA384, or SHA512. RFC 8945, Section 8 recommends at least this
length for newly chosen secrets. Imports accept at least 16 decoded bytes for
any algorithm to retain the secret already shared with another DNS server.

```bash
# Create a key in a role; use `get` below to retrieve its secret later
bindizr tsig-key create update-key --role external-dns-prod

# Import an existing 32-byte base64 secret
bindizr tsig-key create legacy-key --role external-dns-prod --algorithm hmac-sha256 \
    --secret "bXktMzItYnl0ZS1pbXBvcnQtc2VjcmV0LWV4YW1wbGU="

# Generate a 64-byte secret for HMAC-SHA512
bindizr tsig-key create sha512-key --role external-dns-prod --algorithm hmac-sha512

# List keys (secrets are not shown), only one role's, or show one with its secret
bindizr tsig-key list
bindizr tsig-key list --role external-dns-prod
bindizr tsig-key get update-key

# Print the key as a BIND `key` block, to paste into a secondary's named.conf
bindizr tsig-key export update-key

# Delete a key (refused while it still signs a secondary's NOTIFY)
bindizr tsig-key delete update-key
```

Over HTTP the same is `/tsig-keys`, with the role in the body's `role_name`.

A key exercises `record:*` (for ordinary nsupdate records), `zone:update`
(for nsupdate SOA), and `zone:transfer` (for AXFR/IXFR); an empty role is enough to sign
NOTIFY. See
[Which actions each credential exercises](advanced.md#which-actions-each-credential-exercises)
and [Signing zone transfers](advanced.md#signing-zone-transfers).

## Logs

Read each log with `bindizr log <subject>` or `GET /logs/<subject>`. These
commands and the activity feed need `log:read`, which only a grant without
`--zone` carries. The logs list rows newest first. Filter choices such as `result=failed`,
`operation=zone.create`, and `status=lagging` accept mixed case.

| Log | What it holds | Kept |
| --- | --- | --- |
| `activity` | Committed DNS and management changes and recorded operation results | `activity_log.max_days`, 365 days |
| `access` | Management API requests and nsupdates: who asked what, from where, and how it ended | `access_log.max_days`, 30 days |
| `sync` | Scheduled SOA checks with incident details for zones with `zone:read` | `sync_log.max_days`, 90 days after check completion or incident closure |
| `transfer` | Zone transfers answered, refused, or failed — see [Secondaries](secondaries.md#transfer-log) | `transfer_log.max_days`, 90 days |

`bindizr log sync` and `GET /logs/sync` return one row per completed SOA check.
Time filters use the check's completion time. Rows linked to an incident include
its confirmation and closure details.

`--since` and `--until` take a span ago (`7d`, `12h`, `30m`), a date (midnight
UTC, as the times listed are), or an RFC 3339 timestamp; over HTTP they are
RFC 3339, beside `limit` and `offset`. `max_days = 0` keeps a log forever,
and the scheduler pass prunes what is older — see
[Configuration](../configuration.md).

### Activity log

Each activity log row identifies an operation, its target and result, the source,
the verified actor, and the time recorded. Management activity can include safe
change details such as `enabled true -> false`. Committed changes are logged in
the transaction that applies the change. The `changed` result selects changes.
Zone versions still support comparing and rolling back DNS data.

```bash
bindizr log activity --result changed
bindizr log activity --operation token.create --name cluster-a
bindizr log activity --operation record.create --zone example.com --since 7d
bindizr log activity --sort target --order asc
```

Use `GET /logs/activity` for the same paged listing. Filter by `operation`,
`result`, `name`, `zone_name`, `record_name`, `record_type`, `since`, or `until`.
`name` matches the target or zone name. Sort by `created_at` (when the activity
was recorded), `operation`, or `target`.

The HTTP response includes an `operations` array with the canonical operation
names for filters. An empty page still includes this array.

### Access log

Every management API request and every nsupdate leaves an entry once it is
answered. It records the source (`api` or `nsupdate`), the client IP, the method
and path (`GET /zones/example.com`) or `UPDATE` and the zone, and the
`response_code` (HTTP status code or DNS RCODE). The `actor` identifies the
verified token or TSIG key. The `error_code` holds a fixed classification such as
`FORBIDDEN`, `REFUSED`, or a transport failure code. The result is `ok`,
`denied` — HTTP 401 or 403, or an nsupdate whose
TSIG was rejected or that was `REFUSED` — or `failed` for any other error.
A zone a role may not see answers 404 and is `failed` like any other, so the
log tells a scope no more than the response did.

No query string, body, record value, or detailed client diagnostic is kept;
rejected input stays out of the error classification too. A token that did not
verify names no actor. The client IP is the connection's peer address: behind a
proxy, the proxy's. `/health`, `/metrics`, the OpenAPI document, and daemon
socket commands are not logged.

```bash
bindizr log access
bindizr log access --result denied --since 1d
bindizr log access --actor external-dns
bindizr log access --source nsupdate --client-ip 192.0.2.10 -o json
bindizr log access --sort response_code --order asc
```

`--sort` takes `requested_at` (the default), `source`, `target`, `response_code`,
`result`, or `client_ip`, and `--order` is `desc` (the default) or `asc`. Over
HTTP the same is `GET /logs/access`, with `source`, `result`, `actor_name`,
`client_ip`, `sort`, and `order`. Entries are written off the request path, so
a request never waits on its own; under a flood the queue drops what it
cannot hold and counts it in `bindizr_access_log_dropped_total`.
`access_log.save = "denied"` keeps denials alone, and `"none"` turns the
access log off.

## Examples

### ExternalDNS

The role at the top of this page grants the three actions ExternalDNS needs.
They may be in one grant or split across grants, provided their combined
rights cover the same name and a common record type that ExternalDNS writes.
See [ExternalDNS](../external-dns.md) for deployment and record-type constraints.

### An ACME DNS-01 client over nsupdate

cert-manager's RFC 2136 solver, or any other ACME client, adds and removes TXT
records at the challenge names and nothing else:

```bash
bindizr role create acme
bindizr role grant acme --zone example.com \
    --actions record:read,record:create,record:delete \
    --pattern '_acme-challenge' --types TXT
bindizr role grant acme --zone example.com \
    --actions record:read,record:create,record:delete \
    --pattern '_acme-challenge.www' --types TXT
bindizr tsig-key create acme-key --role acme
```

The challenge for `www.example.com` lives at `_acme-challenge.www`, so each
name a certificate covers gets its own grant; `record:read` lets the client's
prerequisites check what is there.

### Secondaries pulling over TSIG

A secondary that signs its transfers needs `zone:transfer` in all zones, so
it can pull the catalog zone and every member zone the catalog lists:

```bash
bindizr role create secondaries
bindizr role grant secondaries --actions zone:transfer
bindizr tsig-key create xfr-key --role secondaries
bindizr tsig-key export xfr-key      # paste into the secondary
```

A key that only signs NOTIFY to a secondary still needs a role; an empty one
will do:

```bash
bindizr role create notify-only
bindizr tsig-key create notify-key --role notify-only
```

### Read-only monitoring

A dashboard or an audit job that reads everything, the logs included, and
changes nothing:

```bash
bindizr role create monitoring
bindizr role grant monitoring \
    --actions zone:read,record:read,dnssec:read,secondary:read,log:read
bindizr token create grafana --role monitoring
```
