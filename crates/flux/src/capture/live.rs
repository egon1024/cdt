//! Linux live capture (phase 1 uses `AF_PACKET` `SOCK_RAW`; `TPACKET_V3` fanout in phase 4).

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum LiveCaptureError {
    #[error("live capture requires CAP_NET_RAW (try sudo or replay a pcap with -r)")]
    Privilege,

    #[error("io error: {0}")]
    Io(#[from] io::Error),

    #[error("interface error: {0}")]
    Interface(String),

    #[error("per-interface capture threads > 1 require Linux PACKET_FANOUT support ({detail})")]
    FanoutUnavailable { detail: String },
}

#[derive(Debug)]
pub struct LiveCapture {
    fd: OwnedFd,
    iface: super::IfaceName,
    pub fanout_group: Option<u32>,
    pub fanout_slot: Option<u32>,
}

#[derive(Debug, Clone, Copy)]
pub struct LiveCaptureOpts {
    pub promisc: bool,
    pub fanout_group: u32,
    pub fanout_slot: u32,
    pub fanout_threads: u32,
}

impl LiveCapture {
    pub fn open(iface: &str) -> Result<Self, LiveCaptureError> {
        Self::open_with(
            iface,
            LiveCaptureOpts {
                promisc: false,
                fanout_group: 0,
                fanout_slot: 0,
                fanout_threads: 1,
            },
        )
    }

    pub fn open_with(iface: &str, opts: LiveCaptureOpts) -> Result<Self, LiveCaptureError> {
        let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, libc::ETH_P_ALL.to_be()) };
        if fd < 0 {
            let err = io::Error::last_os_error();
            if is_privilege_os_error(err.raw_os_error()) {
                return Err(LiveCaptureError::Privilege);
            }
            return Err(LiveCaptureError::Io(err));
        }
        let ifindex = iface_ifindex(iface)?;
        let mut addr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        addr.sll_family = libc::AF_PACKET as u16;
        addr.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
        addr.sll_ifindex = ifindex;
        let ret = unsafe {
            libc::bind(
                fd,
                &addr as *const libc::sockaddr_ll as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_ll>() as u32,
            )
        };
        if ret != 0 {
            let err = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            if is_privilege_os_error(err.raw_os_error()) {
                return Err(LiveCaptureError::Privilege);
            }
            return Err(LiveCaptureError::Io(err));
        }
        attach_dns_bpf(fd)?;
        if opts.promisc {
            set_promisc(fd, iface, true)?;
        }
        let fanout_group = if opts.fanout_threads > 1 {
            let fanout = packet_fanout_setsockopt_arg(opts.fanout_group, libc::PACKET_FANOUT_HASH);
            if unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_PACKET,
                    libc::PACKET_FANOUT,
                    &fanout as *const _ as *const libc::c_void,
                    std::mem::size_of::<u32>() as u32,
                )
            } != 0
            {
                let err = io::Error::last_os_error();
                unsafe { libc::close(fd) };
                return Err(LiveCaptureError::FanoutUnavailable {
                    detail: err.to_string(),
                });
            }
            Some(opts.fanout_group)
        } else {
            None
        };
        Ok(Self {
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
            iface: super::IfaceName::new(iface),
            fanout_group,
            fanout_slot: if opts.fanout_threads > 1 {
                Some(opts.fanout_slot)
            } else {
                None
            },
        })
    }

    pub fn iface(&self) -> &'static str {
        self.iface.as_str()
    }

    pub fn recv_one(&self, buf: &mut [u8]) -> Result<usize, LiveCaptureError> {
        let n = unsafe {
            libc::recv(
                self.fd.as_raw_fd(),
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                0,
            )
        };
        if n < 0 {
            return Err(LiveCaptureError::Io(io::Error::last_os_error()));
        }
        Ok(n as usize)
    }

    pub fn set_nonblocking(&self) -> Result<(), LiveCaptureError> {
        let fd = self.fd.as_raw_fd();
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL, 0) };
        if flags < 0 {
            return Err(LiveCaptureError::Io(io::Error::last_os_error()));
        }
        if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(LiveCaptureError::Io(io::Error::last_os_error()));
        }
        Ok(())
    }

    /// Block up to `timeout_ms` waiting for readability (used by capture threads when idle).
    pub fn poll_readable(&self, timeout_ms: i32) -> Result<bool, LiveCaptureError> {
        let mut pfd = libc::pollfd {
            fd: self.fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if rc < 0 {
            return Err(LiveCaptureError::Io(io::Error::last_os_error()));
        }
        Ok(rc > 0 && (pfd.revents & libc::POLLIN) != 0)
    }

    pub fn try_recv_packet(&self) -> Result<Option<super::RawPacket>, LiveCaptureError> {
        let mut buf = [0u8; 65_535];
        match self.recv_one(&mut buf) {
            Ok(n) => {
                let ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default();
                Ok(Some(super::RawPacket {
                    data: buf[..n].to_vec(),
                    timestamp_secs: ts.as_secs(),
                    timestamp_subsec_ns: ts.subsec_nanos(),
                    iface: self.iface,
                }))
            }
            Err(LiveCaptureError::Io(e))
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.raw_os_error() == Some(libc::EAGAIN) =>
            {
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }
}

pub fn open_live(iface: &str) -> Result<LiveCapture, LiveCaptureError> {
    LiveCapture::open(iface)
}

/// Probe whether `PACKET_FANOUT` works the same way as live open (socket bound to `lo`).
pub fn fanout_probe_error() -> Option<String> {
    let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, libc::ETH_P_ALL.to_be()) };
    if fd < 0 {
        let err = io::Error::last_os_error();
        return Some(err.to_string());
    }
    let bind_err = bind_loopback(fd);
    if let Err(e) = bind_err {
        unsafe { libc::close(fd) };
        return Some(e.to_string());
    }
    let fanout = packet_fanout_setsockopt_arg(1, libc::PACKET_FANOUT_HASH);
    let ok = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_PACKET,
            libc::PACKET_FANOUT,
            &fanout as *const _ as *const libc::c_void,
            std::mem::size_of::<u32>() as u32,
        ) == 0
    };
    if !ok {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Some(err.to_string());
    }
    unsafe { libc::close(fd) };
    None
}

pub fn fanout_available() -> bool {
    fanout_probe_error().is_none()
}

/// `setsockopt(PACKET_FANOUT, …)` value matching Linux `struct fanout_args`.
///
/// The kernel reads a native-endian `u32` as `id` (fanout group) in the low 16 bits
/// and `type_flags` (mode and flags) in the high 16 bits. This matches
/// `linux/if_packet.h` on both little- and big-endian hosts.
fn packet_fanout_setsockopt_arg(group: u32, type_flags: u32) -> u32 {
    let group = u16::try_from(group).expect("per-interface fanout group id must fit in 16 bits");
    let type_flags =
        u16::try_from(type_flags).expect("PACKET_FANOUT type_flags must fit in 16 bits");
    u32::from(group) | (u32::from(type_flags) << 16)
}

fn bind_loopback(fd: RawFd) -> Result<(), io::Error> {
    let ifindex = iface_ifindex("lo").map_err(io::Error::other)?;
    let mut addr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    addr.sll_family = libc::AF_PACKET as u16;
    addr.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
    addr.sll_ifindex = ifindex;
    let ret = unsafe {
        libc::bind(
            fd,
            &addr as *const libc::sockaddr_ll as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_ll>() as u32,
        )
    };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn set_promisc(fd: RawFd, iface: &str, on: bool) -> Result<(), LiveCaptureError> {
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    for (i, b) in iface.bytes().take(libc::IFNAMSIZ - 1).enumerate() {
        req.ifr_name[i] = b as libc::c_char;
    }
    let flags = unsafe {
        if libc::ioctl(
            fd,
            libc::SIOCGIFFLAGS,
            &mut req as *mut libc::ifreq as *mut _,
        ) != 0
        {
            return Err(LiveCaptureError::Io(io::Error::last_os_error()));
        }
        req.ifr_ifru.ifru_flags
    };
    if on {
        req.ifr_ifru.ifru_flags = flags | (libc::IFF_PROMISC as i16);
    } else {
        req.ifr_ifru.ifru_flags = flags & !(libc::IFF_PROMISC as i16);
    }
    if unsafe {
        libc::ioctl(
            fd,
            libc::SIOCSIFFLAGS,
            &req as *const libc::ifreq as *mut libc::c_void,
        )
    } != 0
    {
        return Err(LiveCaptureError::Io(io::Error::last_os_error()));
    }
    Ok(())
}

fn is_privilege_os_error(code: Option<i32>) -> bool {
    matches!(code, Some(libc::EPERM) | Some(libc::EACCES))
}

fn iface_ifindex(iface: &str) -> Result<i32, LiveCaptureError> {
    let path = format!("/sys/class/net/{iface}/ifindex");
    let s =
        std::fs::read_to_string(&path).map_err(|e| LiveCaptureError::Interface(e.to_string()))?;
    s.trim()
        .parse()
        .map_err(|_| LiveCaptureError::Interface(format!("invalid ifindex for {iface}")))
}

/// Kernel classic BPF for DNS ports and IP fragments (cdt issue #80).
///
/// v1: not implemented — `+port=` is applied in userspace in `parse_l3`.
fn attach_dns_bpf(fd: RawFd) -> Result<(), LiveCaptureError> {
    let _ = fd;
    Ok(())
}

#[cfg(target_os = "linux")]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_fanout_setsockopt_arg_hash_group_one() {
        let arg = super::packet_fanout_setsockopt_arg(1, libc::PACKET_FANOUT_HASH);
        assert_eq!(arg, 1, "hash group 1: id=1 type_flags=0");
        assert_ne!(
            arg,
            1_u32 << 16,
            "must not use legacy wrong (group << 16) encoding"
        );
    }

    #[test]
    fn packet_fanout_setsockopt_arg_lb_group_one() {
        let arg = super::packet_fanout_setsockopt_arg(1, libc::PACKET_FANOUT_LB);
        assert_eq!(arg, 1_u32 | (libc::PACKET_FANOUT_LB << 16));
    }

    #[test]
    fn packet_fanout_setsockopt_arg_matches_fanout_args_layout() {
        let group = 9u16;
        let type_flags = libc::PACKET_FANOUT_HASH as u16;
        let arg = super::packet_fanout_setsockopt_arg(u32::from(group), u32::from(type_flags));
        #[cfg(target_endian = "little")]
        #[repr(C)]
        struct FanoutArgs {
            id: u16,
            type_flags: u16,
        }
        #[cfg(target_endian = "big")]
        #[repr(C)]
        struct FanoutArgs {
            type_flags: u16,
            id: u16,
        }
        let packed = FanoutArgs {
            id: group,
            type_flags,
        };
        let expect =
            u32::from_ne_bytes(unsafe { std::mem::transmute::<FanoutArgs, [u8; 4]>(packed) });
        assert_eq!(arg, expect);
    }

    #[test]
    fn fanout_parse_threads_request() {
        let err = LiveCaptureOpts {
            promisc: false,
            fanout_group: 1,
            fanout_slot: 2,
            fanout_threads: 4,
        };
        assert_eq!(err.fanout_threads, 4);
    }

    #[test]
    fn unprivileged_open_fails() {
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let err = LiveCapture::open("lo").unwrap_err();
        assert!(matches!(err, LiveCaptureError::Privilege));
    }
}
