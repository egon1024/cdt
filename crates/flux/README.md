# flux

Live DNS traffic observer for the CDT bundle (v0.1.0, phase 1 foundation).

## Developer fixtures

```zsh
FX=/tmp/flux-fixtures
cargo run -p flux --example make-fixtures -- $FX
ls $FX
```

The lab gate **G1** uses `udp-basic.pcap` from that directory. **G6** enrichment
checks use `enrichment-geo.pcap` (public resolver IPs for real MMDB lookups).

## Batch replay (no TTY)

```zsh
cargo build -p flux
cargo run -p flux -- watch -r $FX/udp-basic.pcap '+views=src,qtype,2'
```

## Live capture (G1 step 4)

```zsh
cargo build -p flux
sudo ./target/debug/flux watch -i lo
```

Generate DNS in another terminal (e.g. `dig @127.0.0.53 example.com`). The TUI drains
`AF_PACKET` on each frame; status `packets=` should increase. Loopback often delivers
IP frames without Ethernet — decode tries `from_ip` when `from_ethernet` fails.

## Tests

```zsh
cargo test -p flux
```

## Replay benchmark

```zsh
make bench-flux
make bench-flux BENCH_ARGS="--packets 500000 --runs 5"
```

Builds release `flux`, writes a deterministic synthetic capture (query/response pairs from 1024 clients to 4 servers over 60 seconds, about 5% NXDOMAIN), and reports median replay time and packets per second for the default options, a lean flow configuration, many views, and a filtered run. `--pcap PATH` reuses (or creates and keeps) a capture; `--keep` keeps the generated one.