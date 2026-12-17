# flux NDJSON events

`+events` turns on **snapshots** of windowed views and counters — not one line per DNS message.

**Default:** snapshots are **off**. Without `+events`, you get the TUI (on a terminal) or batch tables (non-TTY / `+no-tui`). There is no `+noevents` flag on flux (unlike `delve trace`, which uses `+noevents` to negate `+events`). Future releases may add event-type selection; v1 emits the same `view`, `summary`, and `complete` lines whenever events are enabled.

## Destinations

| Form | Effect |
|------|--------|
| `+events`, `+events=`, `+events=-` | NDJSON on stdout; uses headless live capture (no ratatui) |
| `+events=/path/to/file` | Snapshots to file; on a TTY the live TUI still runs |

## Snapshot shape

Each snapshot has:

1. One `view` line per selected view (`+views=`, `+limit=`, sort, rate mode).
2. One `summary` line with window bounds, filter stats, pipeline counters, overload, self-measurement.

All lines in a snapshot share `seq` and `ts` (RFC 3339 UTC capture time at interval end). A run ends with a final snapshot and one `complete` line (`reason`, `snapshots`, totals).

## Cadence

- **Live:** default `+events-interval=1s` wall time (heartbeats when idle); independent of `+tui-hz`.
- **Replay:** final snapshot only unless `+events-interval` is set; then boundaries follow capture time from the first packet; empty intervals are skipped.

```bash
FX=/tmp/flux-fixtures
flux watch -r $FX/udp-basic.pcap +views=src,qtype +events | jq -c '{event,seq,view}'
flux watch -r $FX/large.pcap +views=src +events +events-interval=1000s | jq 'select(.event=="summary") | .seq'
```

## Stability

Field names are snake_case; durations use `*_secs` numbers. Lines carry no schema version. New fields may be added; consumers should ignore unknown keys. Breaking renames are called out in [release notes](../release-notes/flux.md).