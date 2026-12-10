# flux watch options

`flux watch` accepts `-i` / `-r` plus trailing dig-style `+options`. Short usage: `flux watch -h`. Full grouped reference: `flux watch --help` (same text as `flux(1)`).

Address family:

```bash
flux watch -r capture.pcap -6
flux watch -r capture.pcap +family=both
```

Window and views:

```bash
flux watch -r capture.pcap +window=30s +views=src,ede +limit=20
flux watch -r capture.pcap +rate=tick +sort=rate
```

Events (default **off** — pass `+events` to enable NDJSON snapshots; see [events](events.md)):

```bash
flux watch -r capture.pcap +events
flux watch -i eth0 +events=/tmp/flux.ndjson +events-interval=10s
```

For the complete list with defaults, run:

```bash
flux watch --help
```