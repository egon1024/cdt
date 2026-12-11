# flux listeners and tuning

Live `flux watch -i …` can attach one or many **listeners**. Each listener is an interface (and optional fanout threads) feeding a shared pipeline. Replay ignores this page except where overload and memory options still apply.

## Default interface selection

When you omit `-i`, flux queries the host interface table and opens every interface that is **up**, including **lo**, unless the name matches `+exclude-iface` (repeatable, comma-separated globs).

```bash
flux watch                          # all up ifaces (needs sudo)
flux watch +exclude-iface=docker*,veth*
flux watch -i eth0                  # narrow to one NIC
```

stderr lists attached listeners at startup (`flux: opened interfaces: …`). Use that line to confirm you are not accidentally capturing on dozens of bridge ports.

## Per-interface threads and fanout

`-i eth0:threads=4` creates four capture threads sharing one interface via Linux `PACKET_FANOUT`. `+flow-threads` and `+max-flow-threads` cap flow-sharding across the process.

If fanout is unavailable, flux exits with a message suggesting `-i eth0:threads=1` and raising `+flow-threads` / `+workers` instead.

## Workers, queues, and memory

Parsing and aggregation can scale with `+workers=N` (default 1). When workers fall behind, `+queue=block|drop` defines whether capture blocks or drops pending work.

`+mem=LIMIT` sets an approximate memory budget (default about 512 MiB). When exceeded, `+overload=` chooses how to degrade:

| Policy | Operator-visible effect |
|--------|-------------------------|
| `shrink` | Refuse new keys; compact accounting (default) |
| `drop` | Drop new observations |
| `sample` | Sample under pressure |
| `compact` | Aggressive key compaction |

The live TUI and event `summary` lines surface overload counters when policies engage. Replay can reproduce shrink behavior with large pcaps and tight `+mem=`.

```bash
flux watch -i eth0 +workers=4 +queue=drop
flux watch -r large.pcap +mem=64MiB +overload=shrink
```

## Duplicate paths and dedup

On bonds, bridges, or mirrored taps the same DNS query may arrive on two listeners. Flux can estimate overlap and optionally deduplicate with `+dedup` and `+dedup-window=`.

The TUI listeners panel shows per-interface rates and drop hints when duplicate paths are likely. Topology warnings mention parent/child relationships (bridge member vs bridge itself).

For lab validation of multi-listener capture, see the OpenSpec G7 manual in your CursorAssets checkout.

## When to tune

Start with defaults on a single `-i`. Add threads or workers when status shows sustained capture drops or CPU headroom on a busy resolver mirror. Tighten `+mem` only when you intentionally want overload policy visible (labs, regression tests).

Option defaults and spelling: [options](options.md) and `flux watch --help`.