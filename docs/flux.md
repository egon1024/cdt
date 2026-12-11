# flux

`flux` is a live DNS traffic observer: dnstop-style top-N views over a rolling time window, with filters, pairing and latency, enrichment, and optional NDJSON snapshots for automation.

Use flux when you need to see **what** DNS traffic is on the wire or in a capture, **who** is talking to whom, and **how much** — not a full message log.

## Quick start

```bash
FX=/tmp/flux-fixtures
cargo run -p flux --example make-fixtures -- $FX

flux watch -r $FX/udp-basic.pcap +views=src,qtype
flux watch -r $FX/udp-basic.pcap +events | jq -c .event
sudo flux watch -i lo                    # live TUI (Linux, CAP_NET_RAW)
```

Installed packages ship `man flux`, `man flux-watch`, and `man flux-validate`, plus this guide at `/usr/share/doc/cdt/docs/flux.md`. The man pages use the same option reference as `flux watch --help`, with longer DESCRIPTION sections sourced from `docs/flux/man/*.txt` in the repository.

## Documentation

| Guide | Contents |
|-------|----------|
| [Feature guide](flux/feature-guide.md) | What each subsystem does (help/man narrative) |
| [Concepts](flux/concepts.md) | Pipeline model, windows, snapshots vs pcaps |
| [Options reference](flux/options.md) | `+` flags with section intros and examples |
| [Filters and presets](flux/filters.md) | Flags, saved YAML, `flux validate` |
| [Views and keys](flux/views.md) | View list, rate modes, TUI keys |
| [Events](flux/events.md) | NDJSON snapshot lines, cadence, stability |
| [Capture](flux/capture.md) | Interfaces, privileges, replay |
| [Enrichment](flux/enrichment.md) | ASN/geo databases and maps |
| [Listeners and tuning](flux/listeners.md) | Multi-interface, overload, dedup |
| [Release notes](release-notes/flux.md) | Operator-facing changes |

## At a glance

- **Watch** — `flux watch -i …` live or `flux watch -r capture.pcap` replay.
- **Views** — sources, qtypes, qname levels, EDE, latency, enrichment dimensions; `+views=` and TUI keys (`?`, `f`, `R`).
- **Filters** — dig-style `+` fields, presets, saved filters; `flux validate` checks YAML offline.
- **Events** — off by default; `+events` enables periodic **snapshots** (view rows + summary), not one line per message.
- **Enrichment** — optional MaxMind/IPinfo MMDB and CIDR/CSV maps; shared enrichment cache with delve.

## Integration

Typical workflow: capture with `tcpdump -w` (or live `flux watch -i`), analyze with `flux watch -r`, drill into odd qnames with `delve trace`. See the CDT suite notes in your meta docs checkout for cross-tool plans.