//! Printed after `flux watch --help` and embedded in `flux(1)`.

/// Every non-filter `+` setting key flux documents (used by the completeness test).
pub fn watch_setting_option_keys() -> &'static [&'static str] {
    &[
        "family",
        "window",
        "late-grace",
        "late",
        "flow-buckets",
        "flow-threads",
        "max-flow-threads",
        "port",
        "exclude-iface",
        "promisc",
        "no-tui",
        "workers",
        "queue",
        "mem",
        "overload",
        "levels",
        "views",
        "limit",
        "tui-hz",
        "events",
        "events-interval",
        "noevents",
        "rate",
        "sort",
        "preset",
        "filter",
        "filter-file",
        "qr",
        "initiator",
        "responder",
        "src",
        "dst",
        "start",
        "end",
        "key-cap",
        "tld-list",
        "defrag",
        "tcp",
        "pairing",
        "pair-timeout",
        "pair-max",
        "dedup",
        "dedup-window",
        "asn-db",
        "geo-db",
        "mmdb-driver",
        "enrich-miss-default",
        "enrich-show-unknown",
        "ede-show-no-ede",
        "enrich-cache",
        "cidr-map",
        "csv-map",
    ]
}

pub const WATCH_OPTIONS_HELP: &str = "\
Capture and listeners:
  -i IFACE[,IFACE…]     Live capture (default: all up interfaces except +exclude-iface)
  -i eth0:threads=4     Per-interface PACKET_FANOUT threads (Linux)
  -r FILE               Replay pcap/pcapng (- for stdin)
  +exclude-iface=GLOB    Exclude interfaces (repeatable, comma-separated)
  +promisc               Enable promiscuous mode on live capture
  +port=53,5353          UDP/TCP DNS ports (default: 53)
  +family=auto|v4|v6|both Address family (default: auto)
  -4 / -6                Aliases for +family=v4 / +family=v6

Window and timing:
  +window=30s|all        Rolling window (default: 30s live, all for -r replay)
  +late-grace=250ms      Grace after slice seal before late policy (default: 250ms)
  +late=correct|drop     Late records after seal (default: correct)
  +start=SECS +end=SECS  Replay-only capture-time bounds (unix seconds)

Views and output:
  +views=src,qtype,2     Views for TUI cycle, batch tables, and +events (default: src,qtype,2)
  +limit=N               Top-N rows per view (default: 50)
  +levels=N              QName level depth for qname views (default: 3)
  +key-cap=N             Cap distinct keys with an \"other\" row (default: 50)
  +rate=window|tick      Rate column basis (default: window); TUI key R toggles live
  +sort=count|rate        Sort top-N by count or rate (default: count)
  +tui-hz=N              Live TUI refresh rate Hz (default: 1)
  +no-tui                Live batch tables on stdout (no ratatui)

Events (NDJSON snapshots, not a per-message log):
  +events / +events= / +events=-
                        Write snapshots to stdout; suppress TUI and batch tables
  +events=PATH           Append snapshots to PATH; terminal output unchanged
  +noevents              Turn events off (last +events / +noevents wins)
  +events-interval=DUR   Snapshot interval (default: 1s live; final only on replay)

Filters and presets:
  +tld-list=PATH        Override embedded IANA TLD list for presets
  +preset=NAME           Built-in filter preset
  +filter=NAME           Saved filter from $XDG_CONFIG_HOME/cdt/flux/filters/
  +filter-file=PATH      Load a saved filter YAML
  +qr=query|response|both Which messages to count (default: query unless auto)
  +initiator= / +responder= / +src= / +dst=
                        Endpoint filters (IP, CIDR, or name expanded at startup)
  Observation fields as +field=value (AND across flags, OR within comma lists);
  +no<field> negates. Examples: +qname=suffix:.example +rcode=3 +latency>100ms
  Run flux validate on saved filter files.

Enrichment:
  +asn-db=PATH +geo-db=PATH   MaxMind or IPinfo Lite MMDB paths
  +mmdb-driver=auto|maxmind|ipinfo-lite
  +enrich-cache=on|off        Write lookups to shared enrichment DB (default: on)
  +enrich-miss-default=TEXT   Label when ASN/geo lookup misses
  +enrich-show-unknown        Show unmatched enrichment keys in views
  +ede-show-no-ede            Include \"no EDE\" row in EDE views (default: off)
  +cidr-map=name:path +csv-map=name:path   DNSConduit-format maps

Tuning and overload:
  +flow-buckets=N +flow-threads=N +max-flow-threads=N
  +workers=N             Parse worker count (default: 1)
  +queue=block|drop      Parse queue policy when workers are full
  +mem=LIMIT             Memory budget (default: ~512MiB)
  +overload=shrink|drop|sample|compact   Degrade when over budget
  +defrag=on|off +tcp=off|simple|full
  +pairing=on|off +pair-timeout=5s +pair-max=N
  +dedup +dedup-window=5ms   Fingerprint dedup across listeners

Output:
  Progress, warnings, and status go to stderr. With +events to stdout, NDJSON
  snapshots (view lines, summary, complete) go to stdout for piping.

Examples:
  flux watch -r capture.pcap +views=src,qtype
  flux watch -r capture.pcap +events > flux.ndjson
  flux watch -i eth0 +events=/tmp/flux.ndjson
  flux watch -i eth0,lo +flow-threads=4 +pairing=on
  flux watch -r capture.pcap +preset=errors +rate=tick
";
