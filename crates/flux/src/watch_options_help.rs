//! Printed after `flux watch --help` and embedded in `flux-watch(1)`.

pub const WATCH_FEATURES_GUIDE: &str =
    include_str!("../../../docs/flux/man/watch-features-guide.txt");

/// Detailed multi-line option reference (completeness test requires every parser key).
pub const WATCH_OPTIONS_HELP: &str =
    include_str!("../../../docs/flux/man/watch-options-detailed.txt");

/// troff sections inserted into `flux-watch.1` between DESCRIPTION and OPTIONS.
pub const WATCH_MAN_SECTIONS_ROFF: &str =
    include_str!("../../../docs/flux/man/watch-sections.roff");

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
        "views",
        "limit",
        "tui-hz",
        "events",
        "events-interval",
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
