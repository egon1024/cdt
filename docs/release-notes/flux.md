# flux release notes

Operator-facing changes for the `flux` utility. Newest version first.

For the full guide, see [docs/flux.md](../flux.md).

## Unreleased

### New

- **`flux watch`** — live DNS observer with rolling-window top-N views (sources, qtypes, qname levels, EDE, latency, enrichment dimensions) on Linux, plus pcap replay on any host.
- **`flux validate`** — offline validation of saved filter YAML and data-source references.
- **`+events`** — NDJSON **snapshots** (per-view rows and a closing summary, then `complete`); optional `+events=<path>` alongside the TUI; off by default (omit the flag).
- **`+rate=window|tick`** and TUI **`R`** — switch rate column between window-average and tick QPS.
- **Enrichment** — ASN/geo via MMDB (MaxMind and IPinfo Lite drivers), CIDR/CSV maps, shared enrichment cache writes.
- **Multi-listener live capture** — all selected interfaces and fanout threads feed one pipeline.