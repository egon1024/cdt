# flux filters and presets

Filters decide **which DNS observations enter the aggregator**. They do not change capture interfaces or window size. While a filter is active, the header and event summaries show how many observations matched vs were seen on the wire.

## Flag filters (dig-style)

Any observation field exposed by the flux model can become `+field=value` on the command line. Syntax mirrors dig-style tools in the CDT bundle:

- Multiple `+field` flags **AND** together.
- Comma-separated values on one flag **OR** within that field.
- `+no<field>` negates **filter fields only** (do not use it to disable `+events`; flux has no `+noevents`).

Examples:

```bash
FX=/tmp/flux-fixtures
flux watch -r $FX/udp-basic.pcap +rcode=3 +views=src
flux watch -r $FX/edns-ede.pcap +ede=18 +qr=response +views=ede
flux watch -r $FX/udp-basic.pcap +qname=suffix:.example +latency>100ms +views=latency-src
```

`+qr=query|response|both` controls whether queries, responses, or both contribute counts (default behavior depends on view mix; pairing/latency often needs `+qr=both` or `+qr=response`).

Endpoint shortcuts `+initiator=`, `+responder=`, `+src=`, and `+dst=` accept IPs, CIDRs, or names resolved at startup.

## Presets

`+preset=NAME` loads built-in bundles (for example error-focused rcode sets) without maintaining a YAML file. Presets still respect your `+views=` selection — they narrow **which messages count**, not which tables print.

```bash
flux watch -r $FX/udp-basic.pcap +preset=errors +views=rcode
```

`+tld-list=PATH` overrides the embedded IANA TLD list used by preset logic when you need a custom public-suffix policy.

## Saved filters (YAML)

Named filters live under:

`$XDG_CONFIG_HOME/cdt/flux/filters/<NAME>.yaml`

Reference them with `+filter=NAME` or an explicit path via `+filter-file=PATH`. Documents use `all` / `any` / `not` trees of predicates — the same fields as CLI flags, composed for reuse across operators and hosts.

```bash
flux watch -r capture.pcap +filter=my-leaks +views=src
flux watch -r capture.pcap +filter-file=/etc/cdt/flux/leaks.yaml
```

## Validate offline

Check YAML before deploy or in CI:

```bash
flux validate ~/.config/cdt/flux/filters/my-leaks.yaml
flux validate filters/*.yaml
```

`flux validate` parses each file, reports `file:line: message` on stderr, and exits non-zero on the first failure. It does not load pcaps or touch the network.

## TUI filter picker

During live capture, press **`f`** to open the filter picker (presets and saved filters). Selected filters show in the header with match counts.