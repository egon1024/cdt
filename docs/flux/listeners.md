# flux listeners and tuning

## Default interfaces

Omit `-i` to capture every **up** interface (including loopback) minus `+exclude-iface` globs. Startup lists attached listeners on stderr.

## Scale and overload

```bash
flux watch -i eth0 +workers=4 +flow-threads=4 +queue=drop
flux watch -r capture.pcap +mem=64MiB +overload=shrink
```

The live TUI listeners panel shows per-interface rates, drops, and overlap hints when duplicate paths see the same packets (`+dedup` optional).

## Duplicate capture

Topology hints warn about bonds, bridges, and VLAN parents. Overlap sampling estimates duplicate fractions between listeners — see `flux watch --help` under tuning.