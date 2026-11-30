mod decode;
mod file;
pub mod iface_spec;
pub mod l3;
pub mod listeners;
#[cfg(target_os = "linux")]
pub mod live;
mod ports;
pub mod topology;

pub use decode::{DecodedDns, FrameError, decode_frame};
pub use file::{
    CaptureError, PacketSource, iter_packets, iter_packets_multi, open_packet_source, sniff_format,
    write_pcap_file, write_pcapng_dup,
};
pub use iface_spec::{IfaceSpecError, ListenerSpec, parse_interface_args};
pub use l3::{DnsL3Payload, L3Error, L3Transport, parse_l3};
pub use listeners::{
    InterfaceTable, ListenerError, NetInterface, host_interface_table, opened_interfaces_message,
    resolve_listeners,
};
pub use ports::{PortParseError, PortSet, initiator_is_src};
pub use topology::{
    LinuxSysTopology, MockTopology, NetTopology, TopologySource, discover_topology,
    topology_duplicate_hints,
};

#[cfg(target_os = "linux")]
pub use live::{LiveCapture, LiveCaptureError, LiveCaptureOpts, fanout_available, open_live};

#[derive(Debug, Clone)]
pub struct RawPacket {
    pub data: Vec<u8>,
    pub timestamp_secs: u64,
    pub timestamp_subsec_ns: u32,
    pub iface: IfaceName,
}

/// Interned capture interface name: packets and records carry this `Copy` handle instead of
/// an owned string. Each distinct name is stored once for the life of the process; the set
/// is bounded by host interfaces and pcapng interface blocks.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IfaceName(&'static str);

impl IfaceName {
    pub fn new(name: &str) -> Self {
        use std::collections::HashSet;
        use std::sync::{Mutex, OnceLock};
        static NAMES: OnceLock<Mutex<HashSet<&'static str>>> = OnceLock::new();
        let mut names = NAMES
            .get_or_init(|| Mutex::new(HashSet::new()))
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = names.get(name) {
            return Self(existing);
        }
        let leaked: &'static str = Box::leak(name.to_string().into_boxed_str());
        names.insert(leaked);
        Self(leaked)
    }

    pub fn as_str(&self) -> &'static str {
        self.0
    }
}

impl From<&str> for IfaceName {
    fn from(name: &str) -> Self {
        Self::new(name)
    }
}

impl From<&String> for IfaceName {
    fn from(name: &String) -> Self {
        Self::new(name)
    }
}

impl std::ops::Deref for IfaceName {
    type Target = str;
    fn deref(&self) -> &str {
        self.0
    }
}

impl PartialEq<str> for IfaceName {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for IfaceName {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl std::fmt::Debug for IfaceName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(self.0, f)
    }
}

impl std::fmt::Display for IfaceName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl RawPacket {
    pub fn timestamp_nanos(&self) -> u128 {
        u128::from(self.timestamp_secs) * 1_000_000_000 + u128::from(self.timestamp_subsec_ns)
    }

    pub fn slice_second(&self) -> u64 {
        self.timestamp_secs
    }
}
