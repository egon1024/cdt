# flux capture and replay

flux always consumes **either** live frames from the kernel **or** packets from a file — never both at once.

## Replay (all platforms)

Replay is the primary mode on developer laptops and in CI. It does not need raw sockets.

```bash
FX=/tmp/flux-fixtures
cargo run -p flux --example make-fixtures -- $FX

flux watch -r $FX/udp-basic.pcap
flux watch -r $FX/udp-basic.pcap +views=src,rcode +window=30s
flux watch -r - < $FX/udp-basic.pcap +events | jq -c .event
```

Unless you set `+window=`, replay defaults to **`+window=all`**: one aggregated summary over the entire capture. That differs from live capture, which defaults to a **30s** rolling window.

Replay never starts the ratatui TUI. Output is batch tables on stdout (unless `+events` sends NDJSON instead). Diagnostics still go to stderr.

## Live capture (Linux)

Live mode attaches `AF_PACKET` listeners on selected interfaces, decodes frames, applies `+port=` in **userspace** after L2–L4 decode (there is no kernel BPF filter in v1), and updates the aggregator on counted DNS observations.

```bash
cargo build -p flux
sudo ./target/debug/flux watch -i lo
sudo flux watch -i eth0,lo +flow-threads=4
```

Generate DNS in another terminal (`dig`, browser, systemd-resolved on loopback). Status lines should show increasing packet counts.

Without `CAP_NET_RAW`, flux exits non-zero and names the missing capability. Non-Linux builds support **replay only**; use `-r` there.

### Choosing interfaces

| Pattern | Meaning |
|---------|---------|
| (no `-i`) | All **up** interfaces, minus `+exclude-iface` |
| `-i lo` | Loopback only |
| `-i eth0,eth1` | Explicit list |
| `-i eth0:threads=4` | Four fanout threads on `eth0` (needs kernel fanout) |

Startup prints `flux: opened interfaces: …` on stderr. With many interfaces the TUI header shows `interfaces: N` instead of a long comma list.

### TUI vs headless live

| Condition | Typical output |
|-----------|------------------|
| stdout is a TTY, no `+events` to stdout | ratatui TUI |
| stdout redirected, or `+no-tui`, or `+events` / `+events=` | Headless **batch** tables or NDJSON |
| `+events=/path` | TUI on terminal **and** snapshots appended to file |

Redirecting stdout (for example `> file`) makes stdout non-TTY. With `+events`, flux uses the headless live loop and writes NDJSON snapshots. Rebuild from source if an older binary prints `live capture requires a TTY` — current flux routes that case to headless capture.

## Privileges and promiscuous mode

- **CAP_NET_RAW** or root for live `-i`.
- `+promisc` asks the kernel for promiscuous mode when useful on physical interfaces.
- Loopback often delivers IP frames without Ethernet headers; decoders fall back from L2 to L3 when needed.

## Relationship to pcaps

flux is an **observer**, not a recorder. Typical workflow:

1. `tcpdump -w dns.pcap …` or mirror port span.
2. `flux watch -r dns.pcap +views=…` for top-N statistics.
3. `delve trace` when a specific qname needs delegation-path detail.

Message-level inspection stays in Wireshark, tshark, or delve — not in flux NDJSON (see [events](events.md)).