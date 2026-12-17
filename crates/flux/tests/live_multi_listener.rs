#![cfg(target_os = "linux")]

use flux::capture::ListenerSpec;
use flux::options::FluxOptions;
use flux::pipeline::live_capture::{PerListenerLiveStats, plan_live_sockets};

#[test]
fn split_capture_when_multi_listener_or_fanout() {
    let opts = FluxOptions::default();
    let one = vec![ListenerSpec {
        iface: "eth0".into(),
        capture_threads: 1,
    }];
    assert!(!opts.uses_split_capture(&one));

    let multi = vec![
        ListenerSpec {
            iface: "eth0".into(),
            capture_threads: 1,
        },
        ListenerSpec {
            iface: "lo".into(),
            capture_threads: 1,
        },
    ];
    assert!(opts.uses_split_capture(&multi));

    let fanout = vec![ListenerSpec {
        iface: "eth0".into(),
        capture_threads: 4,
    }];
    assert!(opts.uses_split_capture(&fanout));
}

#[test]
fn live_listener_counters_per_iface() {
    let mut stats = PerListenerLiveStats::default();
    stats.record_frame("eth0");
    stats.record_frame("lo");
    stats.record_drop("eth0");
    assert_eq!(stats.frames_on_iface("eth0"), 1);
    assert_eq!(stats.frames_on_iface("lo"), 1);
    assert_eq!(stats.drops.get("eth0"), Some(&1));
}

#[test]
fn live_open_plan_matches_listener_specs() {
    let listeners = vec![
        ListenerSpec {
            iface: "a".into(),
            capture_threads: 2,
        },
        ListenerSpec {
            iface: "b".into(),
            capture_threads: 1,
        },
    ];
    let plan = plan_live_sockets(&listeners);
    assert_eq!(plan.len(), 3);
    assert!(plan.iter().any(|p| p.iface == "a" && p.fanout_slot == 1));
}

#[test]
fn live_multi_iface_integration_gated() {
    if std::env::var("FLUX_LIVE_MULTI_IFACE_TEST").ok().as_deref() != Some("1") {
        return;
    }
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("live_multi_iface_integration_gated: skipping without root");
        return;
    }
    let table = flux::capture::host_interface_table();
    let up: Vec<_> = table.all_up_sorted();
    let second = up.iter().find(|n| *n != "lo").cloned();
    let listeners = if let Some(iface) = second {
        vec![
            ListenerSpec {
                iface: "lo".into(),
                capture_threads: 1,
            },
            ListenerSpec {
                iface,
                capture_threads: 1,
            },
        ]
    } else {
        vec![
            ListenerSpec {
                iface: "lo".into(),
                capture_threads: 1,
            },
            ListenerSpec {
                iface: "lo".into(),
                capture_threads: 1,
            },
        ]
    };
    let opts = FluxOptions::default();
    let source = flux::pipeline::live_capture::LivePacketSource::open(&listeners, &opts)
        .expect("open multi-interface capture");
    assert!(source.socket_count() >= 2);
}
