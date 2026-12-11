# Secondaries

Register each secondary so it receives NOTIFY, may transfer zones unsigned
from its address, and appears in `zone status` and `doctor`. Changes take
effect on the next NOTIFY or transfer without a reload.

```bash
# Register a secondary by name and host[:port]; 53 is the port when left out
bindizr secondary create ns2 --address 10.0.0.14
bindizr secondary create ns3 --address ns3.example.net:53

# List them, disabled ones included
bindizr secondary list

# Show one
bindizr secondary get ns2

# Move it, or stop feeding it without forgetting it
bindizr secondary update ns2 --address 10.0.0.15
bindizr secondary update ns2 --enabled false

# Ask one what it serves and whether it takes a NOTIFY
bindizr secondary check ns2

# Forget it
bindizr secondary delete ns2
```

A secondary that is not registered receives no NOTIFY and cannot transfer
unsigned. Check registration first when a new server does not pick up a zone;
see [Troubleshooting](../troubleshooting.md#secondaries).

## Addresses

Use `host[:port]`, such as `192.0.2.7`, `[2001:db8::7]:53`, or
`ns2.example.net:53`. Port 53 is the default. Equivalent addresses cannot be
registered twice under different names.

A hostname is resolved when used, not when registered, so a changed address
is picked up on its own, within a minute. Where the address is not stable, a
Kubernetes pod or a DHCP lease, register the secondary by a name that follows
it; a name that no longer resolves to it refuses its next transfer.

## Signed transfers

The address authorizes a secondary by where it connects from, which is all a
loopback pair needs. A transfer signed with a TSIG key is authorized by the
key instead — see [Signing zone transfers](advanced.md#signing-zone-transfers) — but
NOTIFY still goes only to the registered secondaries, so a keyed secondary is
registered all the same.

## Signed NOTIFY

NOTIFY goes out unsigned unless the secondary is registered with a key:

```bash
bindizr secondary create ns2 --address 10.0.0.14 --notify-tsig-key notify-key
bindizr secondary update ns2 --notify-tsig-key notify-key
bindizr secondary update ns2 --notify-tsig-key ""        # unsigned again
```

Every NOTIFY to that server is then signed with the key and the signature on
its answer checked, so a server that accepts NOTIFY only under a key can be
fed: `allow-notify { key notify-key; }` in BIND, `allow-notify: 10.0.0.5
notify-key` in NSD, a `notify` ACL with the key in Knot. The key is a TSIG
key like any other — see [Access Control](access-control.md#tsig-keys) — and
its role needs no grant, since a NOTIFY carries no zone data; the same key may also sign the
transfers. A key a secondary signs with cannot be deleted until the
secondary is moved off it.

## Disabled secondaries

`--enabled false` keeps the row and stops everything else: no NOTIFY, no
unsigned transfer, no probe. It is the switch for a server under maintenance,
or one being replaced whose address should stay on record.

## Checking a secondary

`bindizr secondary check <name>` checks address resolution, catalog
synchronization, and NOTIFY acceptance. It also works on a disabled secondary,
so you can check one before enabling it again:

```text
$ bindizr secondary check ns2
Secondary ns2: ns2.example.net:53 (enabled, NOTIFY signed with notify-key)
Resolves to: 10.0.0.14:53
Catalog zone catalog.bindizr: in sync at serial 42
NOTIFY to 10.0.0.14:53: accepted
Transfers: 12 zones: 11 IXFR delta, 0 IXFR full, 1 AXFR, 0 refused, 0 failed
```

The catalog status compares the two serials: `in sync`, `lagging`, `ahead`,
or `unreachable`. A secondary that answers with a serial Bindizr cannot compare
it with, because Bindizr's listener did not answer or the two lie exactly half
the serial space apart (RFC 1982, Section 3.2), is reported as `reachable`.
Only `in sync` passes, here and in `bindizr doctor`. The check sends a real catalog
NOTIFY, signed when a key is configured. Transfer counts summarize
[what it pulled](#transfer-log); they do not determine the check result.

The command exits non-zero when any line fails, so a script can branch on
it; `-o json` carries the same fields.

## Transfer log

Bindizr logs every transfer it answered each client address over TCP or
TLS, refusals and failures included. An IXFR answered with the current SOA
alone, the secondary already up to date, moved nothing and leaves no entry,
and neither does a refusal over UDP: a datagram's source address can be
forged, so only the metrics count it. `bindizr log transfer` lists them newest first;
`--secondary` narrows them to the addresses a secondary resolves to now,
`zone status` shows each zone's last transfer in its `LAST-TRANSFER` column,
and `secondary check` and `doctor` print a summary per secondary:

```text
$ bindizr log transfer --secondary ns2
ZONE            TRANSFER TYPE  RESPONSE  RESULT   TRANSPORT  SERIAL  CLIENT IP  AT                    ERROR CODE
example.com     IXFR           delta     ok       TLS        42      10.0.0.14  2026-09-28T09:41:05Z  -
example.net     AXFR           full      ok       TLS        7       10.0.0.14  2026-09-28T09:40:58Z  -
internal.test   AXFR           -         refused  TCP        -       10.0.0.14  2026-09-28T09:40:58Z  REFUSED
example.com     IXFR           delta     ok       TLS        41      10.0.0.14  2026-09-28T09:12:31Z  -
```

`TRANSFER TYPE` is the client's request type. A `full` response to an IXFR
contains the whole zone. The `refused` and `failed` results carry a fixed
classification in `ERROR CODE`, such as `REFUSED` or
`DNS_ENCODING_FAILED`. Stored entries exclude record values and detailed
diagnostics; the process log retains failure details for troubleshooting.
An equal- or newer-serial IXFR receives only the current SOA, including for
catalogs (RFC 1995, Section 2).
UDP IXFRs return the current SOA. Serial comparisons follow RFC 1982, Section 3.2.
`TRANSPORT` says whether the request came over plain TCP or TLS, and `zone
status` marks a TLS transfer with `over TLS`.

Without `--secondary` the log covers every client, so a refusal to an address
no secondary has — a server probing for zones — shows up too; `--client-ip`
selects one. `--zone` and `--result` (`ok`, `refused`, `failed`) narrow the
list, `--since` and `--until` bound it in time (a span ago such as `7d`, a
UTC date, or RFC 3339), and `--limit` and `--offset` page it. Newest first
by default. `--sort` takes `created_at`, `client_ip`, `zone_name`, `kind`, or
`result`, and `--order` takes `desc` or `asc`. A transfer of
a zone Bindizr does not have leaves no row, and neither does a transfer of
the catalog zone, which is virtual: a check's catalog status has no last
transfer. The rows are in the database, so
a restart keeps them and deleting a zone drops them. Reading the log needs
`log:read`, like the [other logs](access-control.md#logs).

The log keeps `transfer_log.max_days` of transfers (90 by default; `0`
keeps them forever), and each client's last transfer of a zone beyond that.
`transfer_log.save = "unserved"` logs refusals and failures alone, so the
summary and `LAST-TRANSFER` then show no successful transfer, and `"none"`
logs nothing, leaving them empty — see [Configuration](../configuration.md).

Secondaries are also manageable over the HTTP API (`/secondaries`, with
`POST /secondaries/{name}/check` for the check; the transfer log is
`GET /logs/transfer?secondary_name={name}`) — see the
[API Reference](https://kweonminsung.github.io/bindizr/api/).

## Monitoring synchronization

Bindizr periodically queries the authoritative SOA of every enabled user zone on each
enabled secondary. A hostname represents one registered target. The first address
returning a valid authoritative SOA supplies its observation.

```bash
bindizr log sync
bindizr log sync --zone example.com --secondary ns2
bindizr log sync --secondary ns2 --status unreachable --since 7d
bindizr zone status example.com
bindizr notify --zone example.com --secondary ns2
```

A serial mismatch opens one incident after the configured grace period. A persistent
SOA lookup failure opens one after the configured number of consecutive failures.
A check can carry forward the previous completed round's failure
streak or grace period. The gap is measured from that round's completion to
the current round's start.
Only an authoritative match closes it as recovered. Disabling a target, renaming
its zone, or changing its configured secondary address closes the incident as withdrawn.
Deleting the zone or secondary removes its monitoring data. An observation gap
interrupts a pending failure count. Open incidents survive restarts.

Each completed check records the endpoint, completion time, expected serial,
observed serial, status, and any lookup error. Valid matching and differing SOAs
and failed checks each produce a row. The expected serial comes from the zone
used to start the check.

The check that reaches the incident threshold and later abnormal checks in the same
incident share an `incident_id`. Their incident details include the first abnormal
observation, confirmation time, the most recent targeted NOTIFY attempt, and
closure with the recovered serial.
The NOTIFY outcome is `pending`, `accepted`, or `failed`. A failed attempt includes a
diagnostic in `notify_error`.

`GET /logs/sync` accepts `zone_name`, `secondary_name`, `status`, `since`,
`until`, `limit`, and `offset`. It lists checks newest first by completion time.
Use `status=unreachable` to find checks that received no valid authoritative SOA.
Reading the log needs global `log:read` and returns checks for zones the caller can read.

For a live check of one zone, use `GET /zones/{name}/status`. To re-notify one
secondary, send `POST /notify?zone_name=example.com&secondary_name=ns2` with the
`zone:update` permission. The current incident must have a fresh lagging
observation. This operation preserves the SOA serial. A request without
`secondary_name` sends NOTIFY to the zone's enabled secondaries.

See [Configuration](../configuration.md#secondary-sync-monitoring) for the thresholds.
