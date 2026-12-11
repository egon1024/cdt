# flux enrichment

Enrichment decorates IP addresses on DNS observations with ASN, geography, and custom labels **before** aggregation. It is optional: without database paths, flux still counts sources and destinations by address; enrichment views simply stay empty or use miss labels.

## MMDB (ASN and geo)

Point flux at MaxMind-style or IPinfo Lite databases:

```bash
FX=/tmp/flux-fixtures
flux watch -r $FX/enrichment-geo.pcap \
  +views=client-asn,server-country,server-city \
  +asn-db=/path/to/GeoLite2-ASN.mmdb \
  +geo-db=/path/to/GeoLite2-City.mmdb
```

`+mmdb-driver=auto|maxmind|ipinfo-lite` selects how files are opened when both kinds might be present.

Lookup results can be written to the shared CDT enrichment cache (`+enrich-cache=on`, default). Other tools in the bundle may reuse cached rows.

| Option | Purpose |
|--------|---------|
| `+enrich-miss-default=TEXT` | Label when ASN/geo lookup misses |
| `+enrich-show-unknown` | Surface unmatched keys in views |
| `+ede-show-no-ede` | Include a “no EDE” row in EDE views (default off) |

Miss and cache behavior appears in the status block and in `summary` event lines when `+events` is on.

## CIDR and CSV maps

DNSConduit-format maps attach arbitrary group labels to address ranges or rows:

```bash
flux watch -r capture.pcap \
  +cidr-map=offices:/etc/cdt/maps/offices.csv \
  +views=group:offices,src
```

Repeat `+cidr-map=name:path` / `+csv-map=name:path` for multiple dimensions. View names use the `group:mapname` prefix.

## Config panel (live TUI)

Press **`c`** in the TUI to open the config panel. The enrichment section appears only when you configured MMDB paths, maps, or a non-default miss label — keeping the panel short on replay laptops without databases installed.

## Lab fixtures

Developer fixture `enrichment-geo.pcap` (from `make-fixtures`) uses public resolver IPs suitable for real MMDB smoke tests in lab G6.

## Performance notes

MMDB lookups run on the hot path but are cached per process (and optionally persisted). Heavy views (`client-asn`, `server-country`, many simultaneous maps) increase aggregation cardinality — pair with `+key-cap` or filters when mirroring high-QPS resolvers.

Full flag list: [options](options.md#enrichment).