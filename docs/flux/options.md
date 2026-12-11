# flux watch options

`flux watch` takes GNU-style `-i` / `-r` switches plus trailing **dig-style** `+options`. There is no `flux watch --window=30s`; use `+window=30s`.

- **New operators:** start with the [feature guide](feature-guide.md), then return here for syntax.
- Short usage: `flux watch -h` (synopsis only).
- Full text: `flux watch --help` — **FEATURE GUIDE**, narrative DESCRIPTION, **DETAILED OPTIONS REFERENCE**, same material as **flux-watch(1)** (including troff sections *CAPTURE AND LISTENERS*, *EVENT SNAPSHOTS*, and others with multi-line `.TP` entries per flag).

Source files in the repo: `docs/flux/man/watch-features-guide.txt`, `watch-options-detailed.txt`, `watch-sections.roff`.

The sections below combine feature explanations with flags and examples. For every parser key and default in one place, scroll to **DETAILED OPTIONS REFERENCE** in `flux watch --help`.

## Address family and ports

`+family=auto|v4|v6|both` chooses which IP addresses flux decodes (default **auto**). `-4` and `-6` are aliases for `+family=v4` and `+family=v6`.

`+port=53,5353` limits DNS to UDP/TCP ports (default **53**). Non-DNS traffic is ignored before aggregation.

```bash
flux watch -r capture.pcap -6
flux watch -i eth0 +family=both +port=53,5353
```

## Capture and listeners

Live capture uses `-i` with optional `:threads=N` per interface for Linux `PACKET_FANOUT`. When `-i` is omitted, flux attaches every interface that is **up** (including loopback) except names matched by `+exclude-iface` globs.

`+promisc` requests promiscuous mode on live listeners. Replay uses `-r` (or `-` for stdin); **do not** combine `-i` and `-r`.

```bash
sudo flux watch -i eth0,lo
flux watch -i eth0:threads=4 +flow-threads=8
flux watch -r /tmp/flux-fixtures/udp-basic.pcap
```

See [capture](capture.md) and [listeners](listeners.md) for privileges, bonds/bridges, and dedup.

## Window and timing

flux counts into one-second **slices** keyed by packet time. `+window=30s` (live default) drops slices older than the window. `+window=all` summarizes the entire replay unless you override it.

`+late-grace` and `+late=` control records that arrive after a slice is sealed. `+start=` / `+end=` bound replay by capture unix time.

```bash
flux watch -r large.pcap +window=7s +late=drop
flux watch -r capture.pcap +start=1700000000 +end=1700003600
```

## Views, limits, and rate

`+views=` selects which top-N tables appear in the TUI, batch output, and event snapshots (`src`, `qtype`, qname depth digits `1`–`9`, `latency-*`, enrichment views, `group:mapname`, …). Default: `src,qtype,2`.

`+limit=` and `+key-cap=` bound row counts (with an **other** bucket when capped). `+sort=count|rate` orders rows. `+rate=window|tick` chooses the Rate column denominator; press **`R`** in the live TUI to toggle window vs tick.

`+tui-hz=` sets live TUI refresh rate. `+no-tui` forces batch tables on stdout during live capture (no ratatui).

```bash
flux watch -r capture.pcap +views=src,ede,latency-src +limit=20 +sort=rate +rate=tick
sudo flux watch -i lo +no-tui
```

Details: [views](views.md).

## Events (NDJSON snapshots)

Events are **off** unless you pass `+events`. flux does not implement `+noevents` (that flag exists on `delve trace` only).

| Form | Behavior |
|------|----------|
| `+events`, `+events=`, `+events=-` | Snapshots on **stdout**; headless live (no TUI); batch tables suppressed |
| `+events=/path` | Append snapshots to a file; TUI still runs on an interactive terminal |
| `+events-interval=DUR` | Live default **1s**; replay emits a final snapshot unless interval set |

Snapshots contain `view` and `summary` lines per interval, then `complete` — not one NDJSON line per DNS message. See [events](events.md).

```bash
flux watch -r capture.pcap +views=src,qtype +events | jq -c .event
sudo flux watch -i eth0 +events=/var/log/flux.ndjson +events-interval=10s
```

## Filters and presets

Observation predicates use `+field=value` (AND across flags, OR within comma lists). `+no<field>` negates filter fields only. `+qr=` chooses query vs response vs both for counting.

`+preset=` applies built-in bundles; `+filter=` / `+filter-file=` load saved YAML from `$XDG_CONFIG_HOME/cdt/flux/filters/`. Validate files with `flux validate` before production use.

```bash
flux watch -r capture.pcap +rcode=3 +views=src
flux watch -r capture.pcap +preset=errors +views=rcode
flux validate ~/.config/cdt/flux/filters/my-leaks.yaml
```

Details: [filters](filters.md).

## Enrichment

Optional MMDB paths (`+asn-db`, `+geo-db`) and `+mmdb-driver=` decorate IPs for ASN/country/city views. `+enrich-cache=` shares results with other CDT tools. `+cidr-map=` / `+csv-map=` add label dimensions.

```bash
flux watch -r enrichment-geo.pcap +views=client-asn,server-country \
  +asn-db=/path/to/GeoLite2-ASN.mmdb +geo-db=/path/to/GeoLite2-City.mmdb
```

Details: [enrichment](enrichment.md).

## Flow, pairing, dedup, and overload

`+flow-buckets`, `+flow-threads`, and `+workers` scale parsing and flow tracking. `+mem=` and `+overload=` define degradation when memory pressure hits (`shrink`, `drop`, `sample`, `compact`).

`+pairing=on` enables query/response latency (views need responses in the filter). `+dedup` fingerprints packets across listeners when the same query might be seen twice.

```bash
flux watch -i eth0 +workers=4 +queue=drop +overload=shrink
flux watch -r capture.pcap +pairing=on +qr=both +views=latency-src
```

## Complete option list

For every accepted `+` key with defaults, run:

```bash
flux watch --help
```

A completeness test in the flux crate ensures each parser key appears in that reference so help, man, and docs stay aligned.