# flux watch feature guide

This page is the narrative half of `flux watch --help` and **flux-watch(1)**. It explains *what* each part of flux does before you read flag syntax. The exact text ships in `docs/flux/man/watch-features-guide.txt`; option lines with defaults are in `docs/flux/man/watch-options-detailed.txt`.

Settings use dig-style `+flags` (for example `+window=30s`), not GNU `--long-options`.

## Capture and listeners

`flux watch` needs a packet source: live Linux interfaces (`-i`) or a capture file (`-r`). It decodes Ethernet or IP frames, selects traffic on UDP/TCP `+port=` after decode in userspace (live capture does not use a kernel BPF filter in v1), and hands DNS messages to the aggregation pipeline. You cannot combine `-i` and `-r`.

Live capture uses `AF_PACKET`. You need `CAP_NET_RAW` or root. If you omit `-i`, flux attaches every interface that is up (including loopback) except names matched by `+exclude-iface`. On mirrors with many bridge ports, narrow `-i` or exclude `docker*` / `veth*` interfaces to avoid duplicate work.

Per-interface fanout (`-i eth0:threads=4`) spreads one NIC across capture threads when the kernel supports `PACKET_FANOUT`. Scale parsing separately with `+workers` and `+flow-threads` when CPU allows.

More: [capture](capture.md), [listeners](listeners.md).

## Rolling windows and time

flux does not print a single lifetime total on live capture. It maintains one-second **slices** keyed by packet timestamp and keeps only the last `+window` (30s by default on live). Tables and events describe the *current* window, so counts drop off as traffic ages out.

Replay (`-r`) defaults to `+window=all` unless you set a window, so one run summarizes the entire pcap. Use `+start=` and `+end=` to clip replay by capture unix time. Late records arriving after a slice is sealed follow `+late=` and `+late-grace=`.

More: [concepts](concepts.md#windows-and-slices).

## Views, tables, and the TUI

A **view** is a breakdown dimension: sources, qtypes, qname labels, rcodes, EDE codes, latency histograms, ASN/country when enriched, and custom map groups. `+views=` selects which tables appear in the TUI, batch stdout, and event snapshots.

Default views are `src`, `qtype`, and qname level `2`. Press `?` in the TUI for key bindings; `1`–`9` jump qname depth; `R` toggles rate mode (`+rate=window` vs `tick`). `+limit=` and `+key-cap=` bound row counts. `+no-tui` forces batch tables during live capture.

More: [views](views.md).

## Filters and presets

Filters decide which observations count. They do not change capture interfaces. Command-line `+field=value` flags AND together; comma lists OR within one flag. `+qr=` limits query vs response counting. `+preset=` loads built-ins; `+filter=` loads YAML from `$XDG_CONFIG_HOME/cdt/flux/filters/`. Run `flux validate` on YAML before deploy.

More: [filters](filters.md).

## Pairing, latency, and flow

`+pairing=on` matches queries to responses so `latency-*` views and `+latency>` filters work. Pairing needs responses in the traffic (often `+qr=both`). `+defrag=` and `+tcp=` control how flux reassembles UDP fragments and TCP DNS streams before pairing.

`+flow-buckets`, `+flow-threads`, and related flags tune sharding of flow state for high volume. Use when status shows capture or parse pressure, not on first try.

## Enrichment

Optional MMDB files (`+asn-db`, `+geo-db`) and CIDR/CSV maps (`+cidr-map`, `+csv-map`) decorate IP addresses before aggregation. Enrichment views stay empty without databases. `+enrich-cache=` shares lookups with other CDT tools. Miss labels use `+enrich-miss-default=`.

More: [enrichment](enrichment.md).

## Event snapshots (`+events`)

Events are **off** by default. `+events` enables periodic NDJSON snapshots of view tables and summary counters — not one line per DNS message. Use stdout forms (`+events`, `+events=`, `+events=-`) for pipes; `+events=/path` to log while keeping the TUI. `+events-interval=` sets cadence (1s live default; replay uses a final snapshot unless interval is set). stderr stays diagnostics; stdout carries snapshots when configured.

More: [events](events.md).

## Overload and memory

`+mem=` sets a memory budget. When exceeded, `+overload=` chooses shrink, drop, sample, or compact behavior. Overload counters appear in the TUI, status lines, and event summaries.

## stderr vs stdout

stderr carries version notices, opened interfaces, enrichment warnings, overload lines, and errors. stdout carries human tables, the TUI (on a terminal), or NDJSON when `+events` targets stdout. Redirect stdout for automation; keep stderr for operator context.

## Detailed option syntax

Flag-by-flag syntax and defaults: [options reference](options.md) and `flux watch --help` (section **DETAILED OPTIONS REFERENCE**). The troff **CAPTURE AND LISTENERS** through **OVERLOAD AND PERFORMANCE** sections in `man flux-watch` repeat this guide with per-flag `.TP` blocks.