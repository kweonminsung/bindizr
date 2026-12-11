# DNSSEC Policies

How a zone is signed is described by a **DNSSEC policy**, a named bundle of
signing parameters that zones reference — the same shape as BIND's
`dnssec-policy` and Knot's `policy`. A `default` policy is seeded at
startup; create others when zones need a different algorithm, denial mode,
key layout, or timing.

```sh
bindizr dnssec policy list
bindizr dnssec policy create strict --algorithm ed25519 --denial nsec3 \
    --signature-validity-days 7 --signature-refresh-days 3
bindizr dnssec policy get strict
bindizr dnssec policy update strict --signature-refresh-days 2
```

Also `GET`/`POST /dnssec-policies` and `GET`/`PUT`/`DELETE
/dnssec-policies/{name}`. A policy carries:

`algorithm`
:   `ecdsap256sha256` (default), `ecdsap384sha384`, `ed25519`, `ed448`,
    `rsasha256`, or `rsasha512`. RFC 8624 recommends against signing with
    `rsasha512`; it is offered for a zone that must stay on it. Every DS and
    CDS carries a SHA-256 digest, the one a delegation must accept.

`denial`
:   `nsec3` (default, RFC 9276 parameters) or `nsec`. NSEC lets anyone walk
    the zone's names; NSEC3 hashes them.

`key_layout`
:   `csk` (the default) uses one combined signing key. `split` uses a KSK/ZSK pair: the KSK is the only key the parent DS
    names, so the ZSK rolls without touching the parent. A CSK is simpler
    otherwise.

`signature_validity_days` / `signature_refresh_days`
:   How long a new signature stays valid (default 14) and how many days
    before expiry it is renewed (default 5). The refresh window must be
    shorter than the validity.

The algorithm, denial mode, and key layout are fixed once a policy exists
(move a zone to another policy to change them);
the timing fields can be edited in place and apply to all zones under the
policy from its next signing pass or scheduler scan. A policy in use
cannot be deleted, and neither can `default`: edit it to change the
installation's defaults.

## Signature refresh

Signatures are valid for the policy's `signature_validity_days` (default 14)
and renewed once fewer than `signature_refresh_days` (default 5) remain; the
DNSSEC scheduler handles this automatically. Replicas sharing a database
coordinate each run and take over when its lease expires. Keep
`dns.scheduler_interval_secs` positive on the replicas that should participate.
`bindizr dnssec sign example.com` forces a full re-sign.

Use `bindizr dnssec status example.com` to inspect the policy currently
applied to a zone. Remove an unused custom policy with
`bindizr dnssec policy delete <name>`.

Start [key rollovers](rollover.md) with `bindizr dnssec rollover start` or
`POST /zones/{name}/dnssec/rollover`. An external scheduler can call these
operations at the interval required by your key management policy.
