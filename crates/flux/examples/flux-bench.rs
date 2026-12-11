//! Replay throughput benchmark: writes a deterministic synthetic capture and times
//! `flux watch -r` over it for several feature sets.
//!
//! Usage: `flux-bench [--packets N] [--runs R] [--flux PATH] [--pcap PATH] [--keep]`
use std::fs::File;
use std::io::BufWriter;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::str::FromStr;
use std::time::{Duration, Instant};

use etherparse::PacketBuilder;
use hickory_proto::op::{Message, MessageType, Query, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use pcap_file::pcap::{PcapPacket, PcapWriter};

const CLIENTS: u32 = 1024;
const SERVERS: u32 = 4;
const NAMES: usize = 2000;
const CAPTURE_SECS: u64 = 60;

const SCENARIOS: &[(&str, &[&str])] = &[
    ("default", &[]),
    ("lean", &["+pairing=off", "+defrag=off", "+tcp=off"]),
    (
        "many-views",
        &["+views=src,dst,qtype,rcode,2,3,latency-dst", "+qr=both"],
    ),
    ("filtered", &["+rcode=NXDOMAIN", "+qr=response"]),
];

struct Args {
    packets: usize,
    runs: usize,
    flux: PathBuf,
    pcap: Option<PathBuf>,
    keep: bool,
}

fn parse_args() -> Args {
    let mut args = Args {
        packets: 120_000,
        runs: 3,
        flux: default_flux_path(),
        pcap: None,
        keep: false,
    };
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        let mut value = || {
            it.next()
                .unwrap_or_else(|| usage(&format!("{a} needs a value")))
        };
        match a.as_str() {
            "--packets" => args.packets = parse_num(&value()),
            "--runs" => args.runs = parse_num::<usize>(&value()).max(1),
            "--flux" => args.flux = value().into(),
            "--pcap" => args.pcap = Some(value().into()),
            "--keep" => args.keep = true,
            "-h" | "--help" => usage(""),
            other => usage(&format!("unknown argument {other}")),
        }
    }
    args
}

fn parse_num<T: FromStr>(s: &str) -> T {
    s.replace('_', "")
        .parse()
        .unwrap_or_else(|_| usage(&format!("not a number: {s}")))
}

fn usage(err: &str) -> ! {
    if !err.is_empty() {
        eprintln!("flux-bench: {err}");
    }
    eprintln!("usage: flux-bench [--packets N] [--runs R] [--flux PATH] [--pcap PATH] [--keep]");
    std::process::exit(if err.is_empty() { 0 } else { 2 });
}

/// The `flux` binary built alongside this example (`target/<profile>/flux`).
fn default_flux_path() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| Some(p.parent()?.parent()?.join("flux")))
        .unwrap_or_else(|| "flux".into())
}

fn qname(i: usize) -> String {
    const ZONES: [&str; 6] = ["com", "net", "org", "example", "test", "arpa"];
    let zone = ZONES[i % ZONES.len()];
    match i % 3 {
        0 => format!("host{i}.zone{}.{zone}.", i % 97),
        1 => format!("www.site{}.{zone}.", i % 251),
        _ => format!("a{i}.b{}.svc{}.{zone}.", i % 13, i % 41),
    }
}

fn dns_pair(id: u16, name: &str, qtype: RecordType, rcode: ResponseCode) -> (Vec<u8>, Vec<u8>) {
    let name = Name::from_ascii(name).expect("qname");
    let mut q = Message::new(id, MessageType::Query, hickory_proto::op::OpCode::Query);
    q.metadata.recursion_desired = true;
    q.add_query(Query::query(name.clone(), qtype));
    let query = q.to_vec().expect("query");
    let mut r = q.clone();
    r.metadata.message_type = MessageType::Response;
    r.metadata.recursion_available = true;
    r.metadata.response_code = rcode;
    if rcode == ResponseCode::NoError && qtype == RecordType::A {
        r.answers.push(Record::from_rdata(
            name,
            300,
            RData::A(A(Ipv4Addr::new(198, 51, 100, (id % 250) as u8))),
        ));
    }
    (query, r.to_vec().expect("response"))
}

fn udp_frame(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, dns: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(42 + dns.len());
    PacketBuilder::ethernet2([0; 6], [0; 6])
        .ipv4(src, dst, 64)
        .udp(sport, dport)
        .write(&mut buf, dns)
        .expect("frame");
    buf
}

/// `packets` frames (query/response pairs) spread evenly over [`CAPTURE_SECS`], with
/// 1–40 ms response latency and about 5% NXDOMAIN.
fn write_capture(path: &Path, packets: usize) -> std::io::Result<()> {
    let file = BufWriter::new(File::create(path)?);
    let mut w = PcapWriter::new(file).map_err(std::io::Error::other)?;
    let pairs = packets.div_ceil(2);
    let base = Duration::from_secs(1_700_000_000);
    let step_ns = CAPTURE_SECS * 1_000_000_000 / pairs.max(1) as u64;
    let qtypes = [
        RecordType::A,
        RecordType::A,
        RecordType::AAAA,
        RecordType::A,
        RecordType::MX,
        RecordType::TXT,
        RecordType::A,
        RecordType::PTR,
    ];
    let mut written = 0usize;
    for i in 0..pairs {
        let c = (i as u32).wrapping_mul(2_654_435_761) % CLIENTS;
        let client = [10, 0, (c >> 8) as u8, c as u8];
        let server = [192, 0, 2, 53 + (i as u32 % SERVERS) as u8];
        let sport = 20_000 + (i % 40_000) as u16;
        let rcode = if i % 20 == 7 {
            ResponseCode::NXDomain
        } else {
            ResponseCode::NoError
        };
        let (q, r) = dns_pair(i as u16, &qname(i % NAMES), qtypes[i % qtypes.len()], rcode);
        let t = base + Duration::from_nanos(i as u64 * step_ns);
        let latency = Duration::from_millis(1 + (i as u64 * 7) % 40);
        for (ts, frame) in [
            (t, udp_frame(client, server, sport, 53, &q)),
            (t + latency, udp_frame(server, client, 53, sport, &r)),
        ] {
            if written == packets {
                break;
            }
            let len = frame.len() as u32;
            w.write_packet(&PcapPacket::new_owned(ts, len, frame))
                .map_err(std::io::Error::other)?;
            written += 1;
        }
    }
    Ok(())
}

fn time_replay(flux: &Path, pcap: &Path, extra: &[&str]) -> Duration {
    let start = Instant::now();
    let out = Command::new(flux)
        .args(["watch", "-r"])
        .arg(pcap)
        .args(extra)
        .output()
        .unwrap_or_else(|e| usage(&format!("cannot run {}: {e}", flux.display())));
    let elapsed = start.elapsed();
    if !out.status.success() {
        eprintln!("{}", String::from_utf8_lossy(&out.stderr));
        usage(&format!("flux failed for {extra:?}"));
    }
    elapsed
}

fn main() -> std::io::Result<()> {
    let args = parse_args();
    let generated = args.pcap.is_none();
    let pcap = args
        .pcap
        .clone()
        .unwrap_or_else(|| std::env::temp_dir().join(format!("flux-bench-{}.pcap", args.packets)));
    if generated || !pcap.exists() {
        write_capture(&pcap, args.packets)?;
    }
    println!(
        "flux-bench: {} packets, {} runs per scenario, {}",
        args.packets,
        args.runs,
        args.flux.display()
    );
    println!("capture: {}", pcap.display());
    println!(
        "{:<12} {:>10} {:>10} {:>12}  options",
        "scenario", "median s", "min s", "packets/s"
    );
    for (name, extra) in SCENARIOS {
        let mut times: Vec<Duration> = (0..args.runs)
            .map(|_| time_replay(&args.flux, &pcap, extra))
            .collect();
        times.sort();
        let median = times[times.len() / 2].as_secs_f64();
        let min = times[0].as_secs_f64();
        let pps = args.packets as f64 / median.max(1e-9);
        println!(
            "{name:<12} {median:>10.3} {min:>10.3} {pps:>12.0}  {}",
            extra.join(" ")
        );
    }
    if generated && !args.keep {
        let _ = std::fs::remove_file(&pcap);
    }
    Ok(())
}
