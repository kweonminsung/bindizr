# Zones and Records

Use `bindizr zone` and `bindizr record` to manage zones, records, imports,
and history. Run the CLI on the daemon host as its user or root; see
[CLI Commands](index.md). Commands that report results support `-o json`
and `-o yaml`; `zone export` writes zone-file text instead.

## Create a zone

```bash
bindizr zone create example.com --mname ns1.example.com --rname admin@example.com --default-ttl 3600
bindizr zone list
bindizr zone get example.com
```

`--mname` and `--rname` are required. The zone starts at serial 1 unless
`--serial` is given, and includes an apex `NS` record naming `--mname`. Serials
accept 0–4294967295 and advance modulo 2^32. Zone and record names accept DNS
octets with RFC 1035 escapes, including `\DDD` for arbitrary bytes.
The SOA primary name (`--mname`) accepts the root name `.`; the managed zone
name must still be a non-root name.
Use `--no-apex-ns` to create a disabled preparation zone. Add an apex NS record,
then explicitly enable it with `bindizr zone update example.com --enabled true`.
An enabled zone must retain at least one apex NS record; deletion, replace
imports, and rollbacks validate their final records before applying.

Add any other name servers and address records for names inside the zone.
Public delegation also needs matching glue at the parent for those names:

```bash
bindizr record create example.com @ --type NS --value ns2.example.com
bindizr record create example.com ns1 --type A --value 192.0.2.1
bindizr record create example.com ns2 --type A --value 192.0.2.2
```

## Add and update records

```bash
bindizr record create example.com www --type A --value 192.0.2.1 --ttl 300
bindizr record create example.com @ --type TXT --value "v=spf1 include:_spf.example.net ~all"
bindizr record create example.com @ --type CAA --value '0 issue ""'
bindizr record list example.com
bindizr record get example.com www
bindizr record update example.com www --value 192.0.2.2
```

Record TTLs accept 0–4294967295 seconds (RFC 8767, Section 4); an omitted
TTL defaults to the zone's TTL. The zone default remains 60–604800 seconds. Records sharing a name and type must share
one TTL. `record get` returns all records at a name; `record update` by name
requires exactly one. Use an ID from `record list` to select a specific record:

```bash
bindizr record get --id 42
bindizr record update --id 42 --value 192.0.2.2
```

Use the same TTL for a delegation's NS and DS sets, as recommended by
[RFC 4035, Section 2.4](https://www.rfc-editor.org/rfc/rfc4035.html#section-2.4).
Bindizr preserves different explicit TTLs so independently edited or imported
sets keep the operator's values; it enforces one TTL within each set.

Use `--new-name` to rename a record. A TXT value over 255 bytes is split into
segments automatically; repeat `--value` to choose the segments yourself.
Resolvers join them without inserting spaces. Zone-file imports preserve
arbitrary TXT octets, for example `txt IN TXT "\255\000"`. The HTTP API
also accepts `"value": {"presentation": "\"\\255\\000\""}`; ordinary strings
and arrays still represent raw text. Binary TXT responses use this explicit
presentation object so they can be sent back unchanged.

CAA values use `<flags> <tag> <value>`. An empty property value is written `""`;
binary octets use DNS decimal escapes such as `\000` and `\255`. Tags contain
1–255 ASCII letters or digits and retain their case. Management creation accepts
flags `0` or `128`; imports and DNS UPDATE preserve unknown flag bits
(RFC 8659, Section 4.1).

Supported user types are A, AAAA, CAA, CNAME, DNAME, DS, MX, NAPTR, TXT,
NS, SRV, PTR, SSHFP, TLSA, and WKS. Other types are rejected, including numeric
`TYPE<number>` values that do not resolve to a supported type.

NS, CNAME, PTR and DNAME targets accept the root name `.`; a literal dot label
uses a DNS escape. NS, MX, PTR and SRV targets cannot name a CNAME or a name
below an authoritative DNAME in the same zone. A DNAME's own name is allowed;
stored DNAME data below a delegation does not apply to the parent zone.

Supplied DS records store the child's digest; Bindizr does not generate it or
restrict its algorithm to the local signing policy. DS/CDS generated from
Bindizr's own keys use SHA-256. Variable-size record values are limited to
64,618 bytes of wire RDATA so they fit a signed EDNS transfer even with
maximum-length names and TCP keepalive.

WKS values use `<IPv4> <protocol> [ports...]`, for example
`--type WKS --value '192.0.2.1 TCP 22 80 443'`. Protocols accept an 8-bit number
or TCP/UDP; ports are numbers from 0 to 65535. An empty port list is allowed.
Imports and DNS UPDATE reject WKS bitmaps ending in a zero byte, as BIND does.

NAPTR flags may be empty or contain ASCII letters and digits. Their meaning
depends on the application; letter case is preserved (RFC 3403, Section 4.1).

## Filter records and change zone settings

```bash
bindizr record list example.com --sort ttl --order desc
bindizr zone list --min-serial 100 --dnssec-enabled true --sort created_at
bindizr zone update example.com --refresh 300 --retry 60
```

Updates change only the fields you pass. A disabled zone keeps its editable
records but leaves the catalog, stops serving transfers and sends no NOTIFY
(`notify --zone` refuses it), so secondaries remove it:

```bash
bindizr zone update example.com --enabled false --description "paused for migration"
bindizr zone list --enabled false
bindizr zone update example.com --enabled true
```

## Export, NOTIFY, and secondary status

```bash
# Export a BIND zone file; --include-dnssec includes generated DNSSEC records
bindizr zone export example.com > db.example.com

# Send NOTIFY for one zone, or for all enabled zones
bindizr notify --zone example.com
bindizr notify

# Advance the SOA serial before sending to the zone's enabled secondaries
bindizr notify --zone example.com --bump-serial

# Re-notify a single secondary with an open lagging incident
bindizr notify --zone example.com --secondary ns2

# Compare each secondary's serial with Bindizr's
bindizr zone status example.com
```

Use `POST /notify` to send NOTIFY over HTTP. `zone_name` selects one zone and
`secondary_name` narrows delivery to a secondary with a current lagging
incident for that zone. With both parameters omitted, Bindizr notifies all
enabled secondaries about all enabled zones. Use `bump_serial=true` to advance
the SOA serial before sending to all enabled secondaries.

## Import and bulk changes

For bulk creation, save an array of records as `records.json`:

```json title="records.json"
[
  {"name": "api", "type": "A", "value": "192.0.2.3", "ttl": 300}
]
```

Preview bulk changes or an import with `--dry-run`; the `+`/`-`/`~` diff
shows additions, deletions, and updates without applying them:

```bash
bindizr record bulk-create example.com records.json --dry-run
bindizr zone import example.com db.example.com --mode replace --dry-run
```

Choose an import mode explicitly when replacing existing data:

| Mode | Effect |
| --- | --- |
| `append` (default) | Add records without replacing existing records |
| `upsert` | Replace records at the names and types present in the input |
| `replace` | Make the zone's records match the input, removing records absent from it |

`--from-server` imports over AXFR instead of reading a file. With `--create`,
a missing zone is created from the source SOA, preserving its timers, zero
values included, and using its serial as the starting value across the full
unsigned 32-bit range. Applying record changes advances it once modulo 2^32,
passing over zero (RFC 2136, Section 7.11). `[dns.import]` bounds the pull,
30 seconds and 200,000 records by default; a bulk import reuses one TCP
connection for every zone it pulls (RFC 9103, Section 6.3.1). See
[Migrating an Existing Primary](../deployment/migrating.md).

```bash
bindizr zone import example.com --from-server 192.0.2.1:53 --mode replace --create --dry-run
```

Validation errors and unsupported record types reject the whole import;
no records or serial changes are applied. Zone-file TTLs must be decimal seconds. Convert BIND time units such
as `1h` with `named-compilezone -o zone.txt example.com source.zone` first.
A `$TTL` directive governs the records after it (RFC 2308, Section 4); in a
file without one, every record that omits its TTL takes the zone's default
TTL, where BIND would repeat the last explicit TTL (RFC 1035, Section 5.1).
`$INCLUDE` is refused, since the file arrives over HTTP with nothing to
include. A known type spelled as generic `\#` RDATA (RFC 3597, Section 5) is
read as that type. A DS algorithm is written as a number or a mnemonic such
as `ECDSAP256SHA256` through the API; a zone file must spell the number.

Over HTTP, `POST /zones/{name}/import` accepts either `content` (zone-file text)
or `from_server`, with the same `mode` and `dry_run` options.

Several zones move from one server in one run. `--zones` names them in a
file (one per line, `-` for stdin), and `--from-catalog` takes every member
of a catalog zone (RFC 9432) the server serves, which needs the mode's record
actions in all zones. The catalog must contain its apex NS and schema-2
version before any member is fetched or changed. Each zone is imported as the single form above would,
in its own transaction, so one that is rejected or fails leaves the others
standing; the table lists each zone's result, and the command exits non-zero
when any was not imported.

```bash
bindizr zone import --from-server 192.0.2.1:53 --zones zones.txt --mode replace --create --dry-run
bindizr zone import --from-server 192.0.2.1:53 --from-catalog catalog.example --mode replace --create
```

Over HTTP the same is `POST /import`, with `from_server` and either
`zone_names` or `from_catalog`. See
[Moving every zone in one run](../deployment/migrating.md#moving-every-zone-in-one-run).

## Zone history

Each serial has a saved version. Versions outside the unambiguous RFC 1982
half-range behind the current serial are retired with their record changes. Rollback restores the selected version's records
and SOA fields while advancing the serial, so secondaries receive the change:

```bash
bindizr zone version list example.com
bindizr zone version diff example.com <FROM_SERIAL> [<TO_SERIAL>]
bindizr zone version get example.com <SERIAL>
bindizr zone version rollback example.com <SERIAL> --dry-run
```

Omit `TO_SERIAL` to compare with the current version. Versions record
`source` (`api`, `socket`, `nsupdate`, or `system`) and `actor`
(the API token or TSIG key's kind and name). That identity survives credential
deletion. CLI commands, unauthenticated requests, and background work have no
named credential, shown as `null` in JSON and `-` in a table.

## Delete records or a zone

Preview deletion first, then omit `--dry-run` to apply it:

```bash
bindizr record delete example.com www --type A --dry-run
bindizr record delete --id 42 --dry-run
bindizr zone delete example.com --dry-run
```

Deleting by name without `--type` removes every type at that name; use
`--type` and `--value` together to select one value. Deleting a zone removes
its records and saved versions as well.
