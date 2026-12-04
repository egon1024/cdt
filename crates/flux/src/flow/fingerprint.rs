use std::hash::{BuildHasher, Hash, Hasher};

use ahash::RandomState;

use crate::capture::{DnsL3Payload, RawPacket};

/// Fixed keys: `AHasher::default()` draws random keys per process, which made overlap
/// sampling (and therefore replay output) differ between runs of the same capture.
static FINGERPRINT_KEYS: RandomState = RandomState::with_seeds(
    0x243f_6a88_85a3_08d3,
    0x1319_8a2e_0370_7344,
    0xa409_3822_299f_31d0,
    0x082e_fa98_ec4e_6c89,
);

/// Forwarding-invariant fingerprint: L3 endpoints, protocol, ports, IPv4 ID, payload.
pub fn packet_fingerprint(_pkt: &RawPacket, l3: &DnsL3Payload) -> u64 {
    let mut hasher = FINGERPRINT_KEYS.build_hasher();
    l3.src_ip[..l3.src_ip_len as usize].hash(&mut hasher);
    l3.dst_ip[..l3.dst_ip_len as usize].hash(&mut hasher);
    l3.src_port.hash(&mut hasher);
    l3.dst_port.hash(&mut hasher);
    l3.protocol.hash(&mut hasher);
    l3.payload.hash(&mut hasher);
    if let Some(key) = &l3.fragment_key {
        key.ip_id.hash(&mut hasher);
    }
    hasher.finish()
}
