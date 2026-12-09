# flux capture and replay

## Replay

```bash
FX=/tmp/flux-fixtures
cargo run -p flux --example make-fixtures -- $FX
flux watch -r $FX/udp-basic.pcap
flux watch -r - < $FX/udp-basic.pcap +views=src
```

`-i` and `-r` cannot be combined.

## Live capture (Linux)

```bash
sudo flux watch -i lo
flux watch -i eth0,lo +flow-threads=4
```

Without `CAP_NET_RAW`, flux exits non-zero and names the missing capability. Use replay on non-Linux hosts.

## Privileges

Promiscuous mode: `+promisc`. Per-interface fanout: `-i eth0:threads=4` when the kernel supports `PACKET_FANOUT`.