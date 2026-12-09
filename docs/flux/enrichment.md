# flux enrichment

ASN and geo come from MMDB files (`+asn-db`, `+geo-db`) with optional `+mmdb-driver=`. Results can be written to the shared CDT enrichment cache (`+enrich-cache=on` default).

```bash
FX=/tmp/flux-fixtures
flux watch -r $FX/enrichment-geo.pcap +views=client-asn,server-country \
  +asn-db=/path/to/GeoLite2-ASN.mmdb +geo-db=/path/to/GeoLite2-City.mmdb
```

CIDR and CSV maps use DNSConduit-style files:

```bash
flux watch -r $FX/udp-basic.pcap +cidr-map=offices:/path/to/offices.csv +views=group:offices
```

Miss labels: `+enrich-miss-default=unknown`; counters appear in status and event summaries.