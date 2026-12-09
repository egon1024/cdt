# flux views

## Selecting views

`+views=` accepts comma-separated names (`src`, `qtype`, `2` for qname level 2, `latency-src`, `client-asn`, `group:name`, …). The live TUI cycles views with number keys and letters documented in the `?` help overlay.

## Rate column

Count tables include **Rate** (QPS):

- `+rate=window` — count ÷ effective window seconds (default).
- `+rate=tick` — delta since last TUI refresh (live) or between event snapshots (replay).

Press **`R`** in the live TUI to toggle window vs tick; help shows the active mode.

```bash
FX=/tmp/flux-fixtures
flux watch -r $FX/large.pcap +views=src +rate=window
flux watch -r $FX/large.pcap +views=src +rate=tick +sort=rate
```

## Latency and pairing

Latency views require `+pairing=on` and responses in the filter (`+qr=response` or `+qr=both` when needed). Unanswered queries appear in latency `unans` columns.