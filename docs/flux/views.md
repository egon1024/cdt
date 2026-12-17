# flux views

Views are the **dimensions** flux aggregates into top-N tables: sources, query types, qname labels, response codes, EDE codes, latency buckets, enrichment keys, and custom map groups. The same `+views=` list drives:

- batch tables on replay or `+no-tui` live,
- the live TUI view cycle,
- NDJSON `view` lines when `+events` is enabled.

## Selecting views

`+views=` is a comma-separated list. Common names:

| Name | Shows |
|------|--------|
| `src`, `dst` | Client or server address |
| `qtype`, `qclass` | DNS query metadata |
| `1` … `9` | QNAME at that label depth (public suffix style) |
| `rcode`, `ede` | Response status / extended DNS error |
| `latency-src`, `latency-dst`, … | Pairing latency histograms |
| `client-asn`, `server-country`, … | Enrichment (needs MMDB) |
| `group:mapname` | Custom CIDR/CSV map label |

Default views: **`src,qtype,2`** (source IP, query type, qname level 2).

The live TUI cycles views with letter keys documented in **`?`** help. Qname depth uses **`1`–`9`** directly; press **`l`** to type another level. There is no `+levels` CLI flag — depth is per-digit in `+views=` or via TUI keys.

```bash
flux watch -r capture.pcap +views=src,qtype,3,rcode
sudo flux watch -i lo +views=src,ede
```

## Limits and sorting

`+limit=N` (default 50) bounds rows per view. `+key-cap=N` stops new distinct keys after N, rolling extras into an **other** row.

`+sort=count|rate` orders the table. High-volume replays often use `+sort=rate` with `+rate=tick` to highlight spikes.

## Rate column

Count tables include a **Rate** column (approximate QPS):

| Mode | Meaning |
|------|---------|
| `+rate=window` (default) | Count ÷ **effective** window seconds (respects shrink) |
| `+rate=tick` | Delta since previous TUI refresh (live) or event snapshot (replay) |

Press **`R`** in the live TUI to toggle window vs tick without restarting. The status line and `?` help show the active mode.

```bash
FX=/tmp/flux-fixtures
flux watch -r $FX/large.pcap +views=src +rate=window
flux watch -r $FX/large.pcap +views=src +rate=tick +sort=rate
```

## Latency and pairing views

Latency views need **`+pairing=on`** (and responses present in the filter). Use `+qr=both` or `+qr=response` when your filter would otherwise count queries only.

Unanswered queries accumulate in latency **`unans`** columns. Pair timeout and pair table size are controlled with `+pair-timeout=` and `+pair-max=` (see [options](options.md)).

## Events and views

Each `+events` snapshot emits one `view` JSON object per active view name, sharing `seq` and `ts` with the following `summary` line. Changing `+views=` changes which `view` events appear — consumers should treat unknown view names as forward-compatible.

See [events](events.md) for field shapes and stability rules.