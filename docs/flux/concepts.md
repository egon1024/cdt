# flux concepts

## Not a message log

flux aggregates DNS observations into rolling windows and top-N views. It does **not** write one NDJSON line per DNS message on the hot path.

Operators who need message-level or wire-level records should capture a pcap (`tcpdump -w`, `tshark`, …) and replay it through `flux watch -r` for statistics, or inspect the pcap directly.

Without `+events`, output is human-oriented (TUI or batch tables). With `+events`, flux emits **snapshots** of the current windowed state (view tables + summary counters), suitable for dashboards and CI — see [events](events.md). Snapshots are opt-in; flux does not provide `+noevents` (delve trace does).

## Pipeline mental model

Traffic moves through composable stages:

1. **Capture** — read frames from interfaces or a pcap; decode L2–L4; select DNS ports.
2. **Flow** — defragment UDP, frame TCP DNS, pair queries to responses, compute latency on observations.
3. **Enrich** — decorate IP addresses (ASN, country, city, CIDR/CSV maps, shared cache).
4. **Aggregate** — apply filters and maintain one-second slices inside `+window`; merge into view counts and latency histograms.

The TUI and batch tables read **snapshots** of the aggregator; capture threads do not block on the screen.

## Windows and slices

flux counts into one-second **slices** keyed by packet timestamp. A **rolling window** (`+window=30s` live default) drops slices older than the window. Replay without an explicit window uses `+window=all` so one batch run summarizes the whole capture.

Late records arriving after a slice is sealed follow `+late=correct|drop` within `+late-grace`.

## Live vs replay

- **Live** (`-i`) needs Linux `CAP_NET_RAW` (or root). Default attaches all up interfaces unless narrowed with `-i` or `+exclude-iface`.
- **Replay** (`-r`) is deterministic for a given pcap and options; use fixtures from `cargo run -p flux --example make-fixtures`.