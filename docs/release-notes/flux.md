# flux release notes

Operator-facing changes for the `flux` utility. Newest version first.

For the full guide, see [docs/flux.md](../flux.md).

## Unreleased

## 1.0.0-alpha.2

### Fixed

- Config now shows the effective `qr` selection used by Stats and filtering, including default query and automatic response selections.

## 1.0.0-alpha.1

### New

- **`flux watch`** — live DNS observer with rolling-window top-N views (sources, qtypes, qname levels, EDE, latency, enrichment dimensions) on Linux, plus pcap replay on any host.
- **`flux validate`** — offline validation of saved filter YAML and data-source references.
- **`+events`** — NDJSON **snapshots** (per-view rows and a closing summary, then `complete`); optional `+events=<path>` alongside the TUI; off by default (omit the flag).
- **No `+noevents`** — flux rejects `+noevents` as an unknown option. Delve trace may use `+noevents` to turn machine output off; on flux, omit `+events` instead.
- **No `+levels`** — removed unused flag; use TUI keys `1`–`9` or `+views=` digits for qname depth.
- **`+rate=window|tick`** and TUI **`R`** — switch rate column between window-average and tick QPS.
- **Enrichment** — ASN/geo via MMDB (MaxMind and IPinfo Lite drivers), CIDR/CSV maps, shared enrichment cache writes.
- **Multi-listener live capture** — all selected interfaces and fanout threads feed one pipeline.

