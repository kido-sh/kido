pub mod egress;
mod poll;
pub mod tcp_migrate;
pub mod unix;

#[allow(unused_imports)]
pub use egress::{DomainIpSnapshotEntry, EgressMode, EgressPolicy};
#[allow(unused_imports)]
pub use tcp_migrate::{
    AnchoredTcpFlowSnapshot, AnchoredTcpSnapshotBundle, AnchoredTcpState, TcpAnchorRestoreMode,
};
pub use unix::validate_net_unix_path;
use egress::{
    extract_dns_query_id_and_qnames, extract_dns_reply_id_and_qnames, filter_dns_query,
    inspect_http_request_with_framing, inspect_l7_initial_stream, is_plaintext_http_l7,
    process_dns_reply, BandwidthPacer, ConnRateLimiter, DnsFilterDecision, DnsReplyOutcome,
    DomainIpCache, HttpBodyFraming, HttpInspectOutcome, L7InspectDecision, MAX_L7_INSPECT_BYTES,
};

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::CString;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::num::{NonZeroU16, NonZeroUsize};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant as StdInstant};

use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{
    Checksum, ChecksumCapabilities, Device, DeviceCapabilities, Medium, PacketMeta, RxToken,
    SegmentationCapabilities, TxToken,
};
use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer as TcpSocketBuffer, State};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    ArpOperation, ArpPacket, ArpRepr, EthernetAddress, EthernetFrame, EthernetProtocol,
    EthernetRepr, HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpProtocol, Ipv4Address,
    Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr, UdpPacket, UdpRepr,
};

use crate::boot::read_urandom_seed;
use crate::net::poll::{PollEvent, Poller, Wakeup, Waker, EV_READ, EV_WRITE};
use crate::virtio::net::{
    NetChannel, NetPacket, VirtioNetHdr, VIRTIO_NET_F_GUEST_CSUM, VIRTIO_NET_F_GUEST_TSO4,
    VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_ECN, VIRTIO_NET_HDR_GSO_NONE,
    VIRTIO_NET_HDR_GSO_TCPV4, VIRTIO_NET_MAX_FRAME, VIRTIO_NET_MAX_GSO_FRAME,
};

pub const DEFAULT_GUEST_MAC: [u8; 6] = [0x02, 0xdc, 0x72, 0x00, 0x00, 0x01];
pub const ROUTER_MAC: [u8; 6] = [0x52, 0x55, 0x0a, 0x00, 0x02, 0x02];

pub const GUEST_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 15);
pub const GATEWAY_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);
pub const DNS_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 3);
pub const AGENT_PORT: u16 = 1023;
const SUBNET_BCAST_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 255);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrafficClass {
    /// Outbound public internet traffic (billable egress/ingress).
    OutboundPublic,
    /// Outbound non-public or configured internal CIDR traffic (zero-ratable).
    OutboundInternal,
    /// Inbound port-forward traffic (excluding host-to-guest loopback agent channel).
    InboundForward,
    /// Host-to-guest loopback agent control-plane channel (excluded from billing bytes).
    AgentLoopback,
}

#[inline]
fn classify_inbound_forward(spec: &ForwardSpec) -> TrafficClass {
    if (spec.proto == ForwardProto::Unix || spec.host_ip.is_loopback())
        && spec.guest_port == AGENT_PORT
    {
        TrafficClass::AgentLoopback
    } else {
        TrafficClass::InboundForward
    }
}

/// Lock-free, cache-line-aligned network telemetry counters updated on the NetEngine fast path.
#[repr(C, align(64))]
#[derive(Debug, Default)]
pub struct NetMetrics {
    pub tx_bytes_public: AtomicU64,
    pub rx_bytes_public: AtomicU64,
    pub tx_bytes_internal: AtomicU64,
    pub rx_bytes_internal: AtomicU64,
    pub inbound_tx_bytes: AtomicU64,
    pub inbound_rx_bytes: AtomicU64,
    pub tx_packets: AtomicU64,
    pub rx_packets: AtomicU64,
    pub blocked_conns: AtomicU64,
    pub dns_refused: AtomicU64,
    pub active_tcp: AtomicU64,
    pub active_udp: AtomicU64,
}

/// Point-in-time non-blocking snapshot of [`NetMetrics`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NetMetricsSnapshot {
    pub tx_bytes_public: u64,
    pub rx_bytes_public: u64,
    pub tx_bytes_internal: u64,
    pub rx_bytes_internal: u64,
    pub inbound_tx_bytes: u64,
    pub inbound_rx_bytes: u64,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub blocked_conns: u64,
    pub dns_refused: u64,
    pub active_tcp: u64,
    pub active_udp: u64,
}

impl NetMetrics {
    pub fn snapshot(&self) -> NetMetricsSnapshot {
        NetMetricsSnapshot {
            tx_bytes_public: self.tx_bytes_public.load(Ordering::Relaxed),
            rx_bytes_public: self.rx_bytes_public.load(Ordering::Relaxed),
            tx_bytes_internal: self.tx_bytes_internal.load(Ordering::Relaxed),
            rx_bytes_internal: self.rx_bytes_internal.load(Ordering::Relaxed),
            inbound_tx_bytes: self.inbound_tx_bytes.load(Ordering::Relaxed),
            inbound_rx_bytes: self.inbound_rx_bytes.load(Ordering::Relaxed),
            tx_packets: self.tx_packets.load(Ordering::Relaxed),
            rx_packets: self.rx_packets.load(Ordering::Relaxed),
            blocked_conns: self.blocked_conns.load(Ordering::Relaxed),
            dns_refused: self.dns_refused.load(Ordering::Relaxed),
            active_tcp: self.active_tcp.load(Ordering::Relaxed),
            active_udp: self.active_udp.load(Ordering::Relaxed),
        }
    }

    #[inline]
    fn record_tx(&self, class: TrafficClass, bytes: u64) {
        if bytes == 0 {
            return;
        }
        match class {
            TrafficClass::OutboundPublic => {
                self.tx_bytes_public.fetch_add(bytes, Ordering::Relaxed);
            }
            TrafficClass::OutboundInternal => {
                self.tx_bytes_internal.fetch_add(bytes, Ordering::Relaxed);
            }
            TrafficClass::InboundForward => {
                self.inbound_tx_bytes.fetch_add(bytes, Ordering::Relaxed);
            }
            TrafficClass::AgentLoopback => {}
        }
    }

    #[inline]
    fn record_rx(&self, class: TrafficClass, bytes: u64) {
        if bytes == 0 {
            return;
        }
        match class {
            TrafficClass::OutboundPublic => {
                self.rx_bytes_public.fetch_add(bytes, Ordering::Relaxed);
            }
            TrafficClass::OutboundInternal => {
                self.rx_bytes_internal.fetch_add(bytes, Ordering::Relaxed);
            }
            TrafficClass::InboundForward => {
                self.inbound_rx_bytes.fetch_add(bytes, Ordering::Relaxed);
            }
            TrafficClass::AgentLoopback => {}
        }
    }

    #[inline]
    fn inc_tx_packet(&self) {
        self.tx_packets.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    fn add_rx_packets(&self, count: u64) {
        self.rx_packets.fetch_add(count, Ordering::Relaxed);
    }

    #[inline]
    fn inc_blocked_conn(&self) {
        self.blocked_conns.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    fn inc_dns_refused(&self) {
        self.dns_refused.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    fn set_active_tcp(&self, count: usize) {
        self.active_tcp.store(count as u64, Ordering::Relaxed);
    }

    #[inline]
    fn set_active_udp(&self, count: usize) {
        self.active_udp.store(count as u64, Ordering::Relaxed);
    }
}

const NET_FD_HEADROOM: usize = 128;
const NET_FD_CEILING: usize = 262_144;
const NET_NOFILE_FALLBACK: usize = 4096;
const MAX_UDP_RECV_TICK: usize = 1024;
const MAX_TCP_ACC_TICK: usize = 256;
const DEF_TCP_BUF_BYTES: usize = 64 * 1024;
const MIN_TCP_BUF_BYTES: usize = 16 * 1024;
const MAX_TCP_BUF_BYTES: usize = 4 * 1024 * 1024;
const DEF_TCP_MEM_BYTES: usize = 16 * 1024 * 1024;
const MAX_TCP_MEM_BYTES: usize = 2 * 1024 * 1024 * 1024;
pub const DEFAULT_MAX_INBOUND_TCP: usize = 512;
pub const DEFAULT_MAX_OUTBOUND_TCP: usize = 512;
pub const DEFAULT_MAX_UDP: usize = 256;
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const TCP_LISTEN_TIMEOUT: Duration = Duration::from_secs(10);
const TCP_INSPECT_TIMEOUT: Duration = Duration::from_secs(10);
const TCP_CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
const TCP_HOUSEKEEPING_INTERVAL: Duration = Duration::from_secs(1);
const TCP_RX_SCRATCH_BYTES: usize = 65536;
const MAX_DNS_LOOKUPS: usize = 64;
const DNS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_FRAME_LEN: usize = 1514;
const MAX_UNIX_SOCK_PATH_LEN: usize = {
    #[cfg(target_os = "macos")]
    {
        103
    }
    #[cfg(not(target_os = "macos"))]
    {
        107
    }
};
static UNIX_TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

/// Network socket and TCP memory quotas for a VM's userspace `NetEngine`.
///
/// `Default` applies safe multi-tenant production bounds (`512` inbound/outbound TCP sockets,
/// `256` UDP flows, `64 KiB` per-direction TCP ring buffers, `16 MiB` total TCP buffer memory)
/// so a single sandbox cannot exhaust host file descriptors, `nf_conntrack`, or VMM heap.
/// Setting any individual field to `0` falls back to dynamic `RLIMIT_NOFILE` / default sizing.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetQuotaConfig {
    pub max_inbound_tcp: usize,
    pub max_outbound_tcp: usize,
    pub max_udp: usize,
    pub tcp_buf_size: usize,
    pub max_tcp_mem_bytes: usize,
}

impl Default for NetQuotaConfig {
    fn default() -> Self {
        Self {
            max_inbound_tcp: DEFAULT_MAX_INBOUND_TCP,
            max_outbound_tcp: DEFAULT_MAX_OUTBOUND_TCP,
            max_udp: DEFAULT_MAX_UDP,
            tcp_buf_size: DEF_TCP_BUF_BYTES,
            max_tcp_mem_bytes: DEF_TCP_MEM_BYTES,
        }
    }
}

impl NetQuotaConfig {
    #[allow(dead_code)]
    pub const fn unrestricted() -> Self {
        Self {
            max_inbound_tcp: 0,
            max_outbound_tcp: 0,
            max_udp: 0,
            tcp_buf_size: 0,
            max_tcp_mem_bytes: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetLimits {
    pub fd_budget: usize,
    pub max_inbound_tcp: usize,
    pub max_outbound_tcp: usize,
    pub max_udp: usize,
    pub tcp_buf_size: usize,
    pub max_tcp_mem_bytes: usize,
}

impl NetLimits {
    pub fn from_nofile(nofile: usize, quota: NetQuotaConfig) -> Self {
        let headroom = if nofile >= 256 {
            NET_FD_HEADROOM
        } else {
            nofile / 2
        };
        let avail = nofile.saturating_sub(headroom);
        // Split shared-process FD budget 50/50 with VirtioFs and never exceed `avail`.
        let fd_budget = (avail / 2).min(NET_FD_CEILING);
        let max_inbound_tcp = if quota.max_inbound_tcp > 0 {
            quota.max_inbound_tcp.min(fd_budget)
        } else {
            fd_budget
        };
        let max_outbound_tcp = if quota.max_outbound_tcp > 0 {
            quota.max_outbound_tcp.min(fd_budget)
        } else {
            fd_budget
        };
        let max_udp = if quota.max_udp > 0 {
            quota.max_udp.min(fd_budget)
        } else {
            fd_budget
        };
        let tcp_buf_size = if quota.tcp_buf_size > 0 {
            quota.tcp_buf_size.clamp(MIN_TCP_BUF_BYTES, MAX_TCP_BUF_BYTES)
        } else {
            DEF_TCP_BUF_BYTES
        };
        let max_tcp_mem_bytes = if quota.max_tcp_mem_bytes > 0 {
            quota
                .max_tcp_mem_bytes
                .clamp(MIN_TCP_BUF_BYTES * 2, MAX_TCP_MEM_BYTES)
        } else {
            DEF_TCP_MEM_BYTES
        };
        Self {
            fd_budget,
            max_inbound_tcp,
            max_outbound_tcp,
            max_udp,
            tcp_buf_size,
            max_tcp_mem_bytes,
        }
    }

    pub fn probe_current(quota: NetQuotaConfig) -> Self {
        let mut rl = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let nofile = if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } == 0
            && rl.rlim_cur != libc::RLIM_INFINITY
        {
            usize::try_from(rl.rlim_cur).unwrap_or(NET_NOFILE_FALLBACK)
        } else {
            NET_NOFILE_FALLBACK
        };
        Self::from_nofile(nofile, quota)
    }
}

const TOKEN_KIND_SHIFT: u32 = 60;
const TOKEN_ID_MASK: u64 = (1u64 << TOKEN_KIND_SHIFT) - 1;
const KIND_WAKE: u64 = 1 << TOKEN_KIND_SHIFT;
const KIND_TCP_FWD: u64 = 2 << TOKEN_KIND_SHIFT;
const KIND_UDP_FWD: u64 = 3 << TOKEN_KIND_SHIFT;
const KIND_TCP_CONN: u64 = 4 << TOKEN_KIND_SHIFT;
const KIND_UDP_OUT: u64 = 5 << TOKEN_KIND_SHIFT;
const KIND_UNIX_FWD: u64 = 6 << TOKEN_KIND_SHIFT;
#[cfg(target_os = "linux")]
const KIND_TX_IOEVENT: u64 = 7 << TOKEN_KIND_SHIFT;
const KIND_DNS_UNIX: u64 = 8 << TOKEN_KIND_SHIFT;
const TOKEN_KIND_MASK: u64 = 0xfu64 << TOKEN_KIND_SHIFT;

const TOKEN_WAKE: u64 = KIND_WAKE;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardProto {
    Tcp,
    Udp,
    Unix,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardSpec {
    pub proto: ForwardProto,
    pub host_ip: Ipv4Addr,
    pub host_port: u16,
    pub host_unix_path: Option<PathBuf>,
    pub guest_ip: Ipv4Addr,
    pub guest_port: u16,
}

pub fn parse_mac(s: &str) -> Result<[u8; 6], String> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        return Err(format!(
            "invalid MAC '{s}': expected 6 colon-separated hex octets"
        ));
    }
    let mut mac = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        if p.len() != 2 {
            return Err(format!("invalid MAC octet '{p}' in '{s}'"));
        }
        mac[i] = u8::from_str_radix(p, 16).map_err(|_| format!("invalid MAC '{s}'"))?;
    }
    if mac == [0; 6] {
        return Err(format!("invalid MAC '{s}': all-zero address not allowed"));
    }
    if (mac[0] & 1) != 0 {
        return Err(format!("invalid MAC '{s}': multicast address not allowed"));
    }
    Ok(mac)
}

pub fn parse_forward(spec: &str) -> Result<ForwardSpec, String> {
    if let Some(rest) = spec.strip_prefix("unix:") {
        let parts: Vec<&str> = rest.split(':').collect();
        let (path_s, guest_ip_s, guest_port_s) = match parts.as_slice() {
            [p, gp] => (*p, None, *gp),
            [p, gip, gp] => (*p, Some(*gip), *gp),
            _ => {
                return Err(format!(
                    "invalid --forward '{spec}': expected unix:HOST_SOCK_PATH:[GUEST_IP:]GUEST_PORT"
                ))
            }
        };
        if path_s.is_empty()
            || path_s.ends_with('/')
            || path_s.bytes().any(|b| b == 0 || b.is_ascii_control())
        {
            return Err(format!("invalid --forward unix socket path '{path_s}'"));
        }
        if path_s.len() > MAX_UNIX_SOCK_PATH_LEN {
            return Err(format!(
                "invalid --forward unix socket path '{path_s}': exceeds {MAX_UNIX_SOCK_PATH_LEN} bytes"
            ));
        }
        let guest_ip: Ipv4Addr = match guest_ip_s {
            Some(g) => g
                .parse()
                .map_err(|_| format!("invalid --forward guest IP '{g}'"))?,
            None => GUEST_IP,
        };
        let guest_port: u16 = guest_port_s
            .parse()
            .map_err(|_| format!("invalid --forward guest port '{guest_port_s}'"))?;
        if guest_port == 0 {
            return Err(format!("invalid --forward guest port 0 in '{spec}'"));
        }
        return Ok(ForwardSpec {
            proto: ForwardProto::Unix,
            host_ip: Ipv4Addr::UNSPECIFIED,
            host_port: 0,
            host_unix_path: Some(PathBuf::from(path_s)),
            guest_ip,
            guest_port,
        });
    }

    let parts: Vec<&str> = spec.split(':').collect();
    let (proto_s, host_ip_s, host_port_s, guest_ip_s, guest_port_s) = match parts.as_slice() {
        [p, hip, hp, gp] => (*p, *hip, *hp, None, *gp),
        [p, hip, hp, gip, gp] => (*p, *hip, *hp, Some(*gip), *gp),
        _ => {
            return Err(format!(
                "invalid --forward '{spec}': expected tcp|udp:HOST_IP:HOST_PORT:[GUEST_IP:]GUEST_PORT or unix:HOST_SOCK:[GUEST_IP:]GUEST_PORT"
            ))
        }
    };
    let proto = match proto_s {
        "tcp" => ForwardProto::Tcp,
        "udp" => ForwardProto::Udp,
        _ => {
            return Err(format!(
                "invalid --forward protocol '{proto_s}' (expected tcp, udp, or unix)"
            ))
        }
    };
    let host_ip: Ipv4Addr = if host_ip_s.is_empty() {
        Ipv4Addr::LOCALHOST
    } else {
        host_ip_s
            .parse()
            .map_err(|_| format!("invalid --forward host IP '{host_ip_s}'"))?
    };
    let host_port: u16 = host_port_s
        .parse()
        .map_err(|_| format!("invalid --forward host port '{host_port_s}'"))?;
    let guest_ip: Ipv4Addr = match guest_ip_s {
        Some(g) => g
            .parse()
            .map_err(|_| format!("invalid --forward guest IP '{g}'"))?,
        None => GUEST_IP,
    };
    let guest_port: u16 = guest_port_s
        .parse()
        .map_err(|_| format!("invalid --forward guest port '{guest_port_s}'"))?;
    if guest_port == 0 {
        return Err(format!("invalid --forward guest port 0 in '{spec}'"));
    }
    Ok(ForwardSpec {
        proto,
        host_ip,
        host_port,
        host_unix_path: None,
        guest_ip,
        guest_port,
    })
}

#[allow(dead_code)]
pub fn is_blocked_outbound_ip(ip: Ipv4Addr) -> bool {
    egress::is_always_forbidden_v4(ip)
}

fn parse_resolv_conf_str(text: &str) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() == Some("nameserver") {
            if let Some(tok) = parts.next() {
                if let Ok(ip) = tok.parse::<Ipv4Addr>() {
                    if !ip.is_unspecified() && !out.contains(&ip) {
                        out.push(ip);
                    }
                }
            }
        }
    }
    if out.is_empty() {
        out.push(Ipv4Addr::new(1, 1, 1, 1));
        out.push(Ipv4Addr::new(8, 8, 8, 8));
    }
    out
}

fn read_resolv_conf_ipv4() -> Vec<Ipv4Addr> {
    match std::fs::read_to_string("/etc/resolv.conf") {
        Ok(text) => parse_resolv_conf_str(&text),
        Err(_) => parse_resolv_conf_str(""),
    }
}

fn smol_ipv4(ip: Ipv4Addr) -> Ipv4Address {
    let o = ip.octets();
    Ipv4Address::new(o[0], o[1], o[2], o[3])
}

fn std_ipv4(ip: Ipv4Address) -> Ipv4Addr {
    let o = ip.octets();
    Ipv4Addr::new(o[0], o[1], o[2], o[3])
}

struct NetPauseState {
    pause_requested: bool,
    paused: bool,
    stopped: bool,
    cached_domain_ips: Vec<DomainIpSnapshotEntry>,
}

fn pack_mac(mac: [u8; 6]) -> u64 {
    ((mac[0] as u64) << 40)
        | ((mac[1] as u64) << 32)
        | ((mac[2] as u64) << 24)
        | ((mac[3] as u64) << 16)
        | ((mac[4] as u64) << 8)
        | (mac[5] as u64)
}

fn unpack_mac(v: u64) -> [u8; 6] {
    [
        (v >> 40) as u8,
        (v >> 32) as u8,
        (v >> 24) as u8,
        (v >> 16) as u8,
        (v >> 8) as u8,
        v as u8,
    ]
}

pub struct NetPauseControl {
    state: Mutex<NetPauseState>,
    cv: Condvar,
    waker: Waker,
    guest_mac: AtomicU64,
    metrics: Arc<NetMetrics>,
}

impl NetPauseControl {
    fn new(waker: Waker, initial_mac: [u8; 6], metrics: Arc<NetMetrics>) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(NetPauseState {
                pause_requested: false,
                paused: false,
                stopped: false,
                cached_domain_ips: Vec::new(),
            }),
            cv: Condvar::new(),
            waker,
            guest_mac: AtomicU64::new(pack_mac(initial_mac)),
            metrics,
        })
    }

    pub fn metrics(&self) -> Arc<NetMetrics> {
        Arc::clone(&self.metrics)
    }

    pub fn guest_mac(&self) -> [u8; 6] {
        unpack_mac(self.guest_mac.load(Ordering::Acquire))
    }

    /// Returns the quiesced `domain_ip_cache` snapshot captured when the net thread paused.
    pub fn domain_ip_cache_snapshot(&self) -> Vec<DomainIpSnapshotEntry> {
        self.state.lock().unwrap().cached_domain_ips.clone()
    }

    fn set_guest_mac(&self, mac: [u8; 6]) {
        self.guest_mac.store(pack_mac(mac), Ordering::Release);
    }

    pub fn pause(&self) {
        let mut st = self.state.lock().unwrap();
        if st.stopped {
            return;
        }
        st.pause_requested = true;
        drop(st);
        self.waker.wake();
        let mut st = self.state.lock().unwrap();
        while !st.paused && !st.stopped {
            st = self.cv.wait(st).unwrap();
        }
    }

    pub fn resume(&self) {
        let mut st = self.state.lock().unwrap();
        st.pause_requested = false;
        self.cv.notify_all();
        drop(st);
        self.waker.wake();
    }

    pub fn wake_shutdown(&self) {
        let mut st = self.state.lock().unwrap();
        st.pause_requested = false;
        self.cv.notify_all();
        drop(st);
        self.waker.wake();
    }

    fn mark_stopped(&self) {
        let mut st = self.state.lock().unwrap();
        st.stopped = true;
        st.paused = false;
        self.cv.notify_all();
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct PhyEgressMeta {
    gso_size: u16,
    needs_tcp_csum: bool,
}

struct VirtioPhy {
    offload: bool,
    ingress: VecDeque<Vec<u8>>,
    egress: VecDeque<Vec<u8>>,
    egress_meta: VecDeque<PhyEgressMeta>,
}

impl VirtioPhy {
    #[cfg(test)]
    fn new() -> Self {
        Self {
            offload: false,
            ingress: VecDeque::with_capacity(64),
            egress: VecDeque::with_capacity(64),
            egress_meta: VecDeque::new(),
        }
    }

    fn new_with_offload() -> Self {
        Self {
            offload: true,
            ingress: VecDeque::with_capacity(64),
            egress: VecDeque::with_capacity(64),
            egress_meta: VecDeque::with_capacity(64),
        }
    }

    fn push_egress_complete(&mut self, buf: Vec<u8>) {
        self.egress.push_back(buf);
        if self.offload {
            self.egress_meta.push_back(PhyEgressMeta::default());
        }
    }

    #[cfg(test)]
    fn clear_egress(&mut self) {
        self.egress.clear();
        self.egress_meta.clear();
    }
}

struct PhyRxToken {
    frame: Vec<u8>,
}

impl RxToken for PhyRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.frame)
    }
}

struct PhyTxToken<'a> {
    offload: bool,
    gso_size: u16,
    egress: &'a mut VecDeque<Vec<u8>>,
    egress_meta: &'a mut VecDeque<PhyEgressMeta>,
}

impl<'a> TxToken for PhyTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.egress.push_back(buf);
        if self.offload {
            self.egress_meta.push_back(PhyEgressMeta {
                gso_size: self.gso_size,
                needs_tcp_csum: true,
            });
        }
        res
    }

    fn set_meta(&mut self, meta: PacketMeta) {
        self.gso_size = meta.segmentation_offload_size.map_or(0, NonZeroU16::get);
    }
}

impl Device for VirtioPhy {
    type RxToken<'a> = PhyRxToken;
    type TxToken<'a> = PhyTxToken<'a>;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let frame = self.ingress.pop_front()?;
        Some((
            PhyRxToken { frame },
            PhyTxToken {
                offload: self.offload,
                gso_size: 0,
                egress: &mut self.egress,
                egress_meta: &mut self.egress_meta,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(PhyTxToken {
            offload: self.offload,
            gso_size: 0,
            egress: &mut self.egress,
            egress_meta: &mut self.egress_meta,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = MAX_FRAME_LEN;
        caps.checksum = ChecksumCapabilities::default();
        if self.offload {
            caps.checksum.ipv4 = Checksum::Tx;
            caps.checksum.tcp = Checksum::None;
            let mut seg = SegmentationCapabilities::default();
            seg.tcpv4 = NonZeroUsize::new(VIRTIO_NET_MAX_GSO_FRAME);
            caps.segmentation = seg;
        }
        caps
    }
}

#[inline]
fn ones_complement_sum(mut acc: u32, bytes: &[u8]) -> u32 {
    let mut chunks = bytes.chunks_exact(2);
    for pair in &mut chunks {
        acc += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
    }
    if let Some(&last) = chunks.remainder().first() {
        acc += u32::from(last) << 8;
    }
    acc
}

#[inline]
fn fold_ones_complement(mut acc: u32) -> u16 {
    while (acc >> 16) != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    acc as u16
}

/// Returns the uncomplemented 1's-complement sum of the IPv4 transport pseudo-header.
/// Pass the exact transport length (`ip_total_len - ip_hdr_len`) for both non-GSO and RX
/// `VIRTIO_NET_HDR_GSO_TCPV4` + `VIRTIO_NET_HDR_F_NEEDS_CSUM` frames so Linux
/// `tcp_gso_segment` and `skb_checksum_help` produce valid checksums when forwarding.
#[inline]
fn ipv4_pseudo_header_partial_sum(
    src: [u8; 4],
    dst: [u8; 4],
    proto: u8,
    transport_len: u16,
) -> u16 {
    let mut acc = 0u32;
    acc += u32::from(u16::from_be_bytes([src[0], src[1]]));
    acc += u32::from(u16::from_be_bytes([src[2], src[3]]));
    acc += u32::from(u16::from_be_bytes([dst[0], dst[1]]));
    acc += u32::from(u16::from_be_bytes([dst[2], dst[3]]));
    acc += u32::from(proto);
    acc += u32::from(transport_len);
    fold_ones_complement(acc)
}

fn complete_partial_checksum(frame: &mut [u8], csum_start: usize, csum_offset: usize) -> bool {
    let Some(csum_pos) = csum_start.checked_add(csum_offset) else {
        return false;
    };
    if csum_pos.checked_add(2).is_none_or(|end| end > frame.len()) {
        return false;
    }
    let sum = fold_ones_complement(ones_complement_sum(0, &frame[csum_start..]));
    let mut csum = !sum;
    // RFC 768: UDP checksum 0x0000 (csum_offset == 6) is encoded as 0xFFFF.
    if csum == 0 && csum_offset == 6 {
        csum = 0xffff;
    }
    frame[csum_pos..csum_pos + 2].copy_from_slice(&csum.to_be_bytes());
    true
}

fn segment_tso4_frame(frame: &[u8], gso_size: u16, guest_csum: bool, out: &mut Vec<NetPacket>) {
    let Ok(eth) = EthernetFrame::new_checked(frame) else {
        return;
    };
    if eth.ethertype() != EthernetProtocol::Ipv4 {
        return;
    }
    let eth_len = EthernetFrame::<&[u8]>::header_len();
    let Ok(ip) = Ipv4Packet::new_checked(eth.payload()) else {
        return;
    };
    if ip.next_header() != IpProtocol::Tcp {
        return;
    }
    let ip_hdr_len = ip.header_len() as usize;
    let ip_total_len = ip.total_len() as usize;
    let src_ip = ip.src_addr();
    let dst_ip = ip.dst_addr();
    let base_ident = ip.ident();
    let Ok(tcp) = TcpPacket::new_checked(ip.payload()) else {
        return;
    };
    let tcp_hdr_len = tcp.header_len() as usize;
    let base_seq = tcp.seq_number().0;
    let hdr_len = eth_len + ip_hdr_len + tcp_hdr_len;
    let Some(payload_len) = ip_total_len.checked_sub(ip_hdr_len + tcp_hdr_len) else {
        return;
    };
    if payload_len == 0 || hdr_len + payload_len > frame.len() {
        return;
    }
    let mss = usize::from(gso_size).max(1);
    let payload = &frame[hdr_len..hdr_len + payload_len];
    let num_segs = payload_len.div_ceil(mss);
    let src_addr = IpAddress::Ipv4(src_ip);
    let dst_addr = IpAddress::Ipv4(dst_ip);

    for (seg_idx, chunk) in payload.chunks(mss).enumerate() {
        let is_last = seg_idx + 1 == num_segs;
        let seg_ip_total = ip_hdr_len + tcp_hdr_len + chunk.len();
        if eth_len + seg_ip_total > VIRTIO_NET_MAX_FRAME {
            continue;
        }
        let mut seg = Vec::with_capacity(hdr_len + chunk.len());
        seg.extend_from_slice(&frame[..hdr_len]);
        seg.extend_from_slice(chunk);

        let mut seg_eth = EthernetFrame::new_unchecked(&mut seg);
        let mut seg_ip = Ipv4Packet::new_unchecked(seg_eth.payload_mut());
        seg_ip.set_total_len(seg_ip_total as u16);
        seg_ip.set_ident(base_ident.wrapping_add(seg_idx as u16));
        seg_ip.fill_checksum();
        let mut seg_tcp = TcpPacket::new_unchecked(seg_ip.payload_mut());
        seg_tcp.set_seq_number(smoltcp::wire::TcpSeqNumber(
            base_seq.wrapping_add((seg_idx * mss) as i32),
        ));
        if !is_last {
            seg_tcp.set_fin(false);
            seg_tcp.set_psh(false);
        }
        let hdr = if guest_csum {
            let tcp_len = (tcp_hdr_len + chunk.len()) as u16;
            let partial =
                ipv4_pseudo_header_partial_sum(src_ip.octets(), dst_ip.octets(), 6, tcp_len);
            seg_tcp.set_checksum(partial);
            VirtioNetHdr {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                gso_type: VIRTIO_NET_HDR_GSO_NONE,
                hdr_len: 0,
                gso_size: 0,
                csum_start: (eth_len + ip_hdr_len) as u16,
                csum_offset: 16,
                num_buffers: 0,
            }
        } else {
            seg_tcp.fill_checksum(&src_addr, &dst_addr);
            VirtioNetHdr::default()
        };
        out.push(NetPacket { hdr, data: seg });
    }
}

fn prepare_egress_packets(
    mut bytes: Vec<u8>,
    meta: PhyEgressMeta,
    guest_features: u64,
    out: &mut Vec<NetPacket>,
) {
    let guest_csum = (guest_features & VIRTIO_NET_F_GUEST_CSUM) != 0;
    let guest_tso4 = guest_csum && (guest_features & VIRTIO_NET_F_GUEST_TSO4) != 0;

    if meta.gso_size > 0 {
        if guest_tso4 {
            if bytes.len() > VIRTIO_NET_MAX_GSO_FRAME {
                return;
            }
            let eth_len = EthernetFrame::<&[u8]>::header_len();
            let parsed = EthernetFrame::new_checked(&mut bytes).ok().and_then(|mut eth| {
                if eth.ethertype() != EthernetProtocol::Ipv4 {
                    return None;
                }
                let mut ip = Ipv4Packet::new_checked(eth.payload_mut()).ok()?;
                if ip.next_header() != IpProtocol::Tcp {
                    return None;
                }
                let ip_hdr_len = ip.header_len() as usize;
                let tcp_len = (ip.total_len() as usize).saturating_sub(ip_hdr_len) as u16;
                let src = ip.src_addr().octets();
                let dst = ip.dst_addr().octets();
                let mut tcp = TcpPacket::new_checked(ip.payload_mut()).ok()?;
                let tcp_hdr_len = tcp.header_len() as usize;
                // Linux RX `tcp_gso_segment` adjusts from `skb->len` (`tcp_len`) in the
                // pseudo-header checksum seed, and `skb_checksum_help` sums directly over it.
                tcp.set_checksum(ipv4_pseudo_header_partial_sum(src, dst, 6, tcp_len));
                Some((ip_hdr_len, tcp_hdr_len))
            });
            if let Some((ip_hdr_len, tcp_hdr_len)) = parsed {
                out.push(NetPacket {
                    hdr: VirtioNetHdr {
                        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                        gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
                        hdr_len: (eth_len + ip_hdr_len + tcp_hdr_len) as u16,
                        gso_size: meta.gso_size,
                        csum_start: (eth_len + ip_hdr_len) as u16,
                        csum_offset: 16,
                        num_buffers: 0,
                    },
                    data: bytes,
                });
            }
        } else {
            segment_tso4_frame(&bytes, meta.gso_size, guest_csum, out);
        }
        return;
    }

    if bytes.len() > VIRTIO_NET_MAX_FRAME {
        return;
    }

    if meta.needs_tcp_csum {
        let eth_len = EthernetFrame::<&[u8]>::header_len();
        let tcp_csum_start = EthernetFrame::new_checked(&mut bytes).ok().and_then(|mut eth| {
            if eth.ethertype() != EthernetProtocol::Ipv4 {
                return None;
            }
            let mut ip = Ipv4Packet::new_checked(eth.payload_mut()).ok()?;
            if ip.next_header() != IpProtocol::Tcp {
                return None;
            }
            let ip_hdr_len = ip.header_len() as usize;
            let tcp_len = (ip.total_len() as usize).saturating_sub(ip_hdr_len) as u16;
            let src_ip = ip.src_addr();
            let dst_ip = ip.dst_addr();
            let mut tcp = TcpPacket::new_checked(ip.payload_mut()).ok()?;
            if guest_csum {
                tcp.set_checksum(ipv4_pseudo_header_partial_sum(
                    src_ip.octets(),
                    dst_ip.octets(),
                    6,
                    tcp_len,
                ));
                Some((eth_len + ip_hdr_len) as u16)
            } else {
                tcp.fill_checksum(&IpAddress::Ipv4(src_ip), &IpAddress::Ipv4(dst_ip));
                None
            }
        });
        if let Some(csum_start) = tcp_csum_start {
            out.push(NetPacket {
                hdr: VirtioNetHdr {
                    flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                    gso_type: VIRTIO_NET_HDR_GSO_NONE,
                    hdr_len: 0,
                    gso_size: 0,
                    csum_start,
                    csum_offset: 16,
                    num_buffers: 0,
                },
                data: bytes,
            });
            return;
        }
    }

    out.push(NetPacket::plain(bytes));
}

struct TcpForwardListener {
    spec: ForwardSpec,
    listener: TcpListener,
}

struct UdpForwardListener {
    spec: ForwardSpec,
    socket: UdpSocket,
}

struct UnixForwardListener {
    spec: ForwardSpec,
    path: PathBuf,
    listener: UnixListener,
}

impl Drop for UnixForwardListener {
    fn drop(&mut self) {
        if let Ok(meta) = std::fs::symlink_metadata(&self.path) {
            if meta.file_type().is_socket() {
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }
}

enum HostStream {
    Tcp(TcpStream),
    Unix(UnixStream),
}

impl HostStream {
    fn as_raw_fd(&self) -> RawFd {
        match self {
            Self::Tcp(s) => s.as_raw_fd(),
            Self::Unix(s) => s.as_raw_fd(),
        }
    }

    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(s) => s.read(buf),
            Self::Unix(s) => s.read(buf),
        }
    }

    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(s) => s.write(buf),
            Self::Unix(s) => s.write(buf),
        }
    }

    fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        match self {
            Self::Tcp(s) => s.shutdown(how),
            Self::Unix(s) => s.shutdown(how),
        }
    }

    fn peek(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(s) => s.peek(buf),
            Self::Unix(s) => {
                let n = unsafe {
                    libc::recv(
                        s.as_raw_fd(),
                        buf.as_mut_ptr().cast::<libc::c_void>(),
                        buf.len(),
                        libc::MSG_PEEK,
                    )
                };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            }
        }
    }
}

struct L7InspectState {
    target_ip: Ipv4Addr,
    target_port: u16,
    buf: Vec<u8>,
    started_at: StdInstant,
}

const MAX_PENDING_DNS_QUERIES: usize = 64;
const PENDING_DNS_QUERY_TTL: Duration = Duration::from_secs(30);

#[derive(Default)]
struct PendingDnsTracker {
    entries: VecDeque<(u16, Vec<String>, StdInstant)>,
}

impl PendingDnsTracker {
    fn prune(&mut self, now: StdInstant) {
        while let Some((_, _, ts)) = self.entries.front() {
            if now.saturating_duration_since(*ts) >= PENDING_DNS_QUERY_TTL {
                self.entries.pop_front();
            } else {
                break;
            }
        }
    }

    fn record_packet(&mut self, packet: &[u8], now: StdInstant) {
        let Some((txid, qnames)) = extract_dns_query_id_and_qnames(packet) else {
            return;
        };
        self.record_raw(txid, qnames, now);
    }

    fn record_raw(&mut self, txid: u16, qnames: Vec<String>, now: StdInstant) {
        self.prune(now);
        if self.entries.len() >= MAX_PENDING_DNS_QUERIES {
            self.entries.pop_front();
        }
        self.entries.push_back((txid, qnames, now));
    }

    fn consume_reply_match(&mut self, reply_packet: &[u8], now: StdInstant) -> bool {
        self.prune(now);
        let Some((txid, qnames)) = extract_dns_reply_id_and_qnames(reply_packet) else {
            return false;
        };
        if let Some(pos) = self
            .entries
            .iter()
            .position(|(id, names, _)| *id == txid && *names == qnames)
        {
            self.entries.remove(pos);
            true
        } else {
            false
        }
    }
}

struct TcpSession {
    token: u64,
    handle: Option<SocketHandle>,
    buf_bytes: usize,
    local_ephem_port: Option<u16>,
    is_inbound: bool,
    traffic_class: TrafficClass,
    dns_inspect: bool,
    dns_query_inspect: bool,
    dns_query_rx_buf: Vec<u8>,
    dns_rx_buf: Vec<u8>,
    dns_tx_buf: VecDeque<u8>,
    pending_dns: PendingDnsTracker,
    l7_inspect: Option<L7InspectState>,
    http_body_gate: Option<HttpBodyFraming>,
    host: Option<HostStream>,
    host_fd: RawFd,
    poller_interest: u32,
    host_readable: bool,
    host_connecting: bool,
    connecting_since: Option<StdInstant>,
    listen_since: Option<StdInstant>,
    pending_syn: Option<(Vec<u8>, i32)>,
    syn_sent_has_data: bool,
    host_eof: bool,
    guest_eof: bool,
    pending_to_host: VecDeque<u8>,
    session_tuple: (Ipv4Addr, u16, Ipv4Addr, u16),
    outbound_tuple: Option<(Ipv4Addr, u16, Ipv4Addr, u16)>,
    last_guest_ack: Option<i32>,
    time_wait_since: Option<StdInstant>,
    closing_drain_since: Option<StdInstant>,
}

struct UdpInboundSession {
    fwd_idx: usize,
    host_peer: SocketAddrV4,
    guest_ip: Ipv4Addr,
    guest_port: u16,
    traffic_class: TrafficClass,
    last_active: StdInstant,
}

struct UdpOutboundSession {
    guest_src_ip: Ipv4Addr,
    guest_src_port: u16,
    virtual_dst_ip: Ipv4Addr,
    virtual_dst_port: u16,
    expected_peer: SocketAddrV4,
    traffic_class: TrafficClass,
    is_dns: bool,
    pending_dns: PendingDnsTracker,
    socket: UdpSocket,
    last_active: StdInstant,
}

struct DnsLookup {
    stream: UnixStream,
    guest_ip: Ipv4Addr,
    guest_port: u16,
    query: Vec<u8>,
    end: usize,
    answer: Vec<u8>,
    since: StdInstant,
}

const MAX_TCP_DNS_MSG_LEN: usize = 65535;
const TCP_DNS_INSPECT_OVERHEAD_BYTES: usize = (MAX_TCP_DNS_MSG_LEN + 2) * 2;
const TCP_DNS_QUERY_OVERHEAD_BYTES: usize = MAX_TCP_DNS_MSG_LEN + 2;

pub struct NetEngine {
    channel: Arc<NetChannel>,
    guest_mac: [u8; 6],
    pause_ctrl: Option<Arc<NetPauseControl>>,
    metrics: Arc<NetMetrics>,
    egress: EgressPolicy,
    net_unix: Option<PathBuf>,
    dns_lookups: HashMap<u64, DnsLookup>,
    next_dns_seq: u64,
    conn_rate_limiter: ConnRateLimiter,
    egress_pacer: BandwidthPacer,
    ingress_pacer: BandwidthPacer,
    egress_ceiling_exceeded: bool,
    egress_ceiling_swept: bool,
    egress_throttled: bool,
    ingress_throttled: bool,
    domain_ip_cache: DomainIpCache,
    limits: NetLimits,
    dns_upstreams: Vec<Ipv4Addr>,
    start_instant: StdInstant,
    paused_total: Duration,
    connect_timeout: Duration,
    phy: VirtioPhy,
    iface: Interface,
    sockets: SocketSet<'static>,
    poller: Poller,
    wakeup: Wakeup,
    #[cfg(target_os = "linux")]
    tx_ioevent: Option<(std::os::unix::io::OwnedFd, Arc<dyn Fn() -> bool + Send + Sync>)>,
    #[cfg(target_os = "linux")]
    tx_ioevent_more: bool,
    tcp_forwards: Vec<TcpForwardListener>,
    udp_forwards: Vec<UdpForwardListener>,
    unix_forwards: Vec<UnixForwardListener>,
    tcp_sessions: HashMap<u64, TcpSession>,
    tcp_by_tuple: HashMap<(Ipv4Addr, u16, Ipv4Addr, u16), u64>,
    dirty_tcp_sessions: HashSet<u64>,
    timed_tcp_sessions: HashSet<u64>,
    tcp_pump_tokens: Vec<u64>,
    tcp_rx_buf: Vec<u8>,
    last_tcp_housekeeping: StdInstant,
    #[cfg(test)]
    tcp_pump_visits: u64,
    tcp_buf_bytes_used: usize,
    used_ephem_ports: HashSet<u16>,
    next_tcp_seq: u64,
    next_ephemeral_port: u16,
    udp_inbound_by_ephem: HashMap<u16, UdpInboundSession>,
    udp_inbound_by_peer: HashMap<(usize, SocketAddrV4), u16>,
    udp_outbound_by_token: HashMap<u64, UdpOutboundSession>,
    udp_outbound_by_key: HashMap<(Ipv4Addr, u16, Ipv4Addr, u16), u64>,
    next_udp_seq: u64,
    ip_id: u16,
    #[cfg(test)]
    test_connect_overrides: HashMap<Ipv4Addr, SocketAddrV4>,
}

impl Drop for NetEngine {
    fn drop(&mut self) {
        self.channel.clear_wake_net();
        #[cfg(target_os = "linux")]
        if let Some((ref fd, _)) = self.tx_ioevent {
            self.poller.deregister(fd.as_raw_fd());
        }
        for fwd in &self.unix_forwards {
            self.poller.deregister(fwd.listener.as_raw_fd());
        }
        for lookup in self.dns_lookups.values() {
            self.poller.deregister(lookup.stream.as_raw_fd());
        }
    }
}

fn set_fd_cloexec(fd: RawFd) {
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags >= 0 {
            libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
        }
    }
}

struct TempSocketDir {
    dir: PathBuf,
    sock: PathBuf,
}

impl Drop for TempSocketDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.sock);
        let _ = std::fs::remove_dir(&self.dir);
    }
}

fn is_private_owner_dir(dir: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(dir) else {
        return false;
    };
    meta.is_dir() && meta.uid() == unsafe { libc::geteuid() } && (meta.mode() & 0o077) == 0
}

fn rename_socket_noreplace(src: &Path, dst: &Path) -> io::Result<()> {
    let c_src = CString::new(src.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interior NUL in source path"))?;
    let c_dst = CString::new(dst.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interior NUL in dest path"))?;

    #[cfg(target_os = "linux")]
    {
        const RENAME_NOREPLACE: libc::c_uint = 1;
        let rc = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                libc::AT_FDCWD,
                c_src.as_ptr(),
                libc::AT_FDCWD,
                c_dst.as_ptr(),
                RENAME_NOREPLACE,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP) => {}
            _ => return Err(err),
        }
    }

    #[cfg(target_os = "macos")]
    {
        let rc = unsafe { libc::renamex_np(c_src.as_ptr(), c_dst.as_ptr(), libc::RENAME_EXCL) };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::ENOTSUP | libc::EINVAL) => {}
            _ => return Err(err),
        }
    }

    // Fallback when the underlying filesystem lacks atomic NOREPLACE support.
    if let Ok(meta) = std::fs::symlink_metadata(dst) {
        if !meta.file_type().is_socket() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "destination exists and is not a socket",
            ));
        }
    }
    std::fs::rename(src, dst)
}

fn try_create_private_temp_socket_dir(parent: &Path) -> Result<Option<TempSocketDir>, String> {
    let pid = u64::from(std::process::id());
    for _ in 0..64 {
        let seq = UNIX_TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let long_name = format!(".u{pid:x}-{seq:x}");
        let long_dir = parent.join(&long_name);
        let long_sock = long_dir.join("s");
        let (dir, sock) = if long_sock.as_os_str().as_bytes().len() <= MAX_UNIX_SOCK_PATH_LEN {
            (long_dir, long_sock)
        } else {
            let short_tag = (pid.wrapping_mul(131) ^ seq) & 0xffff;
            let short_dir = parent.join(format!(".u{short_tag:x}"));
            let short_sock = short_dir.join("s");
            if short_sock.as_os_str().as_bytes().len() > MAX_UNIX_SOCK_PATH_LEN {
                return Ok(None);
            }
            (short_dir, short_sock)
        };

        let mut builder = std::fs::DirBuilder::new();
        builder.mode(0o700);
        match builder.create(&dir) {
            Ok(()) => {
                // Ensure owner rwx bits even if the caller inherited a restrictive ambient umask,
                // while never exposing group or world access bits.
                let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
                return Ok(Some(TempSocketDir { dir, sock }));
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(format!(
                    "create private socket directory '{}': {e}",
                    dir.display()
                ));
            }
        }
    }
    Err(format!(
        "exhausted private socket directory attempts under '{}'",
        parent.display()
    ))
}

#[cfg(target_os = "linux")]
fn bind_unix_socket_with_fchmod(path: &Path, label: &str) -> Result<UnixListener, String> {
    use std::os::unix::io::OwnedFd;

    let path_bytes = path.as_os_str().as_bytes();
    let raw_fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if raw_fd < 0 {
        return Err(format!(
            "socket(AF_UNIX) for {label} '{}': {}",
            path.display(),
            io::Error::last_os_error()
        ));
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    // On Linux, fchmod(2) on an unbound AF_UNIX socket sets SOCK_INODE(sock)->i_mode so
    // unix_bind_bsd() creates the socket node with (0o600 & ~umask) atomically without
    // modifying process-wide umask(2).
    if unsafe { libc::fchmod(fd.as_raw_fd(), 0o600) } != 0 {
        return Err(format!(
            "fchmod(0600) unbound {label} '{}': {}",
            path.display(),
            io::Error::last_os_error()
        ));
    }
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    unsafe {
        std::ptr::copy_nonoverlapping(
            path_bytes.as_ptr(),
            addr.sun_path.as_mut_ptr().cast::<u8>(),
            path_bytes.len(),
        );
    }
    let addr_len = (std::mem::offset_of!(libc::sockaddr_un, sun_path) + path_bytes.len() + 1)
        as libc::socklen_t;
    if unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
            addr_len,
        )
    } != 0
    {
        return Err(format!(
            "bind {label} '{}': {}",
            path.display(),
            io::Error::last_os_error()
        ));
    }
    if unsafe { libc::listen(fd.as_raw_fd(), 128) } != 0 {
        let err = io::Error::last_os_error();
        let _ = std::fs::remove_file(path);
        return Err(format!("listen {label} '{}': {err}", path.display()));
    }
    if let Err(e) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)) {
        let _ = std::fs::remove_file(path);
        return Err(format!("chmod {label} '{}': {e}", path.display()));
    }
    Ok(UnixListener::from(fd))
}

/// Binds a non-blocking, `FD_CLOEXEC`, owner-only (`0600`) Unix domain listener at `path`
/// without mutating process-wide `umask(2)`.
///
/// To avoid any group/world access window on creation, the socket is bound inside a fresh
/// `0700` sibling directory, restricted to `0600`, and published into `path` with an atomic
/// no-replace rename (`renameat2(RENAME_NOREPLACE)` on Linux, `renamex_np(RENAME_EXCL)` on
/// macOS). When the temporary path would exceed `sun_path` capacity, Linux binds directly
/// after `fchmod(fd, 0o600)` on the unbound socket, and non-Linux hosts allow direct binding
/// only inside an existing owner-private (`0700` or stricter) parent directory.
pub(crate) fn bind_private_unix_socket(path: &Path, label: &str) -> Result<UnixListener, String> {
    let path_bytes = path.as_os_str().as_bytes();
    if path_bytes.is_empty()
        || path_bytes.ends_with(b"/")
        || path_bytes.contains(&0)
        || path_bytes.len() > MAX_UNIX_SOCK_PATH_LEN
    {
        return Err(format!(
            "invalid {label} path '{}': must be non-empty, not a directory, and <= {MAX_UNIX_SOCK_PATH_LEN} bytes",
            path.display()
        ));
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_socket() {
            let _ = std::fs::remove_file(path);
        } else {
            return Err(format!(
                "{label} path '{}' exists and is not a socket",
                path.display()
            ));
        }
    }

    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };

    if let Some(temp) = try_create_private_temp_socket_dir(parent)? {
        let listener = UnixListener::bind(&temp.sock)
            .map_err(|e| format!("bind {label} '{}': {e}", path.display()))?;
        std::fs::set_permissions(&temp.sock, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod {label} '{}': {e}", path.display()))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("set {label} nonblocking: {e}"))?;
        set_fd_cloexec(listener.as_raw_fd());
        rename_socket_noreplace(&temp.sock, path)
            .map_err(|e| format!("publish {label} '{}': {e}", path.display()))?;
        drop(temp);
        return Ok(listener);
    }

    // Path is close to sun_path limit so a sibling temp directory name does not fit.
    #[cfg(target_os = "linux")]
    {
        if let Ok(listener) = bind_unix_socket_with_fchmod(path, label) {
            return Ok(listener);
        }
    }

    if !is_private_owner_dir(parent) {
        return Err(format!(
            "bind {label} '{}': path too long for private temp subdir inside non-private directory '{}'",
            path.display(),
            parent.display()
        ));
    }

    let listener = UnixListener::bind(path)
        .map_err(|e| format!("bind {label} '{}': {e}", path.display()))?;
    if let Err(e) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)) {
        let _ = std::fs::remove_file(path);
        return Err(format!("chmod {label} '{}': {e}", path.display()));
    }
    if let Err(e) = listener.set_nonblocking(true) {
        let _ = std::fs::remove_file(path);
        return Err(format!("set {label} nonblocking: {e}"));
    }
    set_fd_cloexec(listener.as_raw_fd());
    Ok(listener)
}

fn bind_unix_forward_socket(path: &Path) -> Result<UnixListener, String> {
    bind_private_unix_socket(path, "unix forward")
}

impl NetEngine {
    #[allow(dead_code)]
    pub fn bind(
        channel: Arc<NetChannel>,
        guest_mac: [u8; 6],
        forwards: &[ForwardSpec],
        restrict: bool,
    ) -> Result<Self, String> {
        Self::bind_with_quotas(
            channel,
            guest_mac,
            forwards,
            restrict,
            NetQuotaConfig::default(),
        )
    }

    #[allow(dead_code)]
    pub fn bind_with_quotas(
        channel: Arc<NetChannel>,
        guest_mac: [u8; 6],
        forwards: &[ForwardSpec],
        restrict: bool,
        quotas: NetQuotaConfig,
    ) -> Result<Self, String> {
        let egress = EgressPolicy::from_env_or_default(restrict)?;
        Self::bind_with_policy(channel, guest_mac, forwards, quotas, egress)
    }

    pub fn bind_with_policy(
        channel: Arc<NetChannel>,
        guest_mac: [u8; 6],
        forwards: &[ForwardSpec],
        quotas: NetQuotaConfig,
        egress: EgressPolicy,
    ) -> Result<Self, String> {
        Self::bind_with_policy_and_unix(channel, guest_mac, forwards, quotas, egress, None)
    }

    pub fn bind_with_policy_and_unix(
        channel: Arc<NetChannel>,
        guest_mac: [u8; 6],
        forwards: &[ForwardSpec],
        quotas: NetQuotaConfig,
        mut egress: EgressPolicy,
        net_unix: Option<PathBuf>,
    ) -> Result<Self, String> {
        egress.populate_host_local_ipv4s();
        let limits = NetLimits::probe_current(quotas);
        let host_dns = read_resolv_conf_ipv4();
        let dns_upstreams = egress.resolve_dns_upstreams(&host_dns);
        let conn_rate_limiter =
            ConnRateLimiter::new(egress.max_conn_rate_per_sec, egress.max_conn_burst);
        let egress_pacer = BandwidthPacer::new(egress.max_egress_bps);
        let ingress_pacer = BandwidthPacer::new(egress.max_ingress_bps);
        let wakeup = Wakeup::new().map_err(|e| format!("create net wakeup fd: {e}"))?;
        let mut poller = Poller::new().map_err(|e| format!("create net poller: {e}"))?;
        poller
            .register(wakeup.raw_fd(), TOKEN_WAKE, EV_READ)
            .map_err(|e| format!("register wakeup fd: {e}"))?;

        let mut tcp_forwards = Vec::new();
        let mut udp_forwards = Vec::new();
        let mut unix_forwards = Vec::new();

        for spec in forwards {
            match spec.proto {
                ForwardProto::Tcp => {
                    let bind_addr = SocketAddrV4::new(spec.host_ip, spec.host_port);
                    let listener = TcpListener::bind(bind_addr).map_err(|e| {
                        format!("bind tcp forward {bind_addr} -> {}: {e}", spec.guest_port)
                    })?;
                    listener
                        .set_nonblocking(true)
                        .map_err(|e| format!("set tcp listener nonblocking: {e}"))?;
                    let idx = tcp_forwards.len();
                    let actual_port = listener
                        .local_addr()
                        .map(|a| a.port())
                        .unwrap_or(spec.host_port);
                    poller
                        .register(
                            listener.as_raw_fd(),
                            KIND_TCP_FWD | (idx as u64),
                            EV_READ,
                        )
                        .map_err(|e| format!("register tcp listener: {e}"))?;
                    let mut actual_spec = spec.clone();
                    actual_spec.host_port = actual_port;
                    tcp_forwards.push(TcpForwardListener {
                        spec: actual_spec,
                        listener,
                    });
                }
                ForwardProto::Udp => {
                    let bind_addr = SocketAddrV4::new(spec.host_ip, spec.host_port);
                    let socket = UdpSocket::bind(bind_addr).map_err(|e| {
                        format!("bind udp forward {bind_addr} -> {}: {e}", spec.guest_port)
                    })?;
                    socket
                        .set_nonblocking(true)
                        .map_err(|e| format!("set udp listener nonblocking: {e}"))?;
                    let idx = udp_forwards.len();
                    let actual_port = socket
                        .local_addr()
                        .map(|a| a.port())
                        .unwrap_or(spec.host_port);
                    poller
                        .register(
                            socket.as_raw_fd(),
                            KIND_UDP_FWD | (idx as u64),
                            EV_READ,
                        )
                        .map_err(|e| format!("register udp listener: {e}"))?;
                    let mut actual_spec = spec.clone();
                    actual_spec.host_port = actual_port;
                    udp_forwards.push(UdpForwardListener {
                        spec: actual_spec,
                        socket,
                    });
                }
                ForwardProto::Unix => {
                    let Some(ref path) = spec.host_unix_path else {
                        return Err("unix forward missing host socket path".to_string());
                    };
                    let listener = bind_unix_forward_socket(path)?;
                    let idx = unix_forwards.len();
                    let fd = listener.as_raw_fd();
                    let unix_fwd = UnixForwardListener {
                        spec: spec.clone(),
                        path: path.clone(),
                        listener,
                    };
                    poller
                        .register(fd, KIND_UNIX_FWD | (idx as u64), EV_READ)
                        .map_err(|e| format!("register unix listener: {e}"))?;
                    unix_forwards.push(unix_fwd);
                }
            }
        }

        let seed_bytes = read_urandom_seed()?;
        let random_seed = u64::from_le_bytes(seed_bytes[0..8].try_into().unwrap());
        let ephem_start = 32768u16 + (u16::from_le_bytes([seed_bytes[8], seed_bytes[9]]) % 27000);
        let init_ip_id = u16::from_le_bytes([seed_bytes[10], seed_bytes[11]]).max(1);
        let start_instant = StdInstant::now();
        let mut phy = VirtioPhy::new_with_offload();
        let mut cfg = IfaceConfig::new(HardwareAddress::Ethernet(EthernetAddress(ROUTER_MAC)));
        cfg.random_seed = random_seed;
        let mut iface = Interface::new(cfg, &mut phy, SmolInstant::from_millis(0));
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(smol_ipv4(GATEWAY_IP)), 24));
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(smol_ipv4(DNS_IP)), 24));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(smol_ipv4(GATEWAY_IP));
        iface.set_any_ip(true);

        let waker = wakeup.waker();
        channel.set_wake_net(Arc::new(move || waker.wake()));

        let mut eng = Self {
            channel,
            guest_mac,
            pause_ctrl: None,
            metrics: Arc::new(NetMetrics::default()),
            egress,
            net_unix,
            dns_lookups: HashMap::new(),
            next_dns_seq: 1,
            conn_rate_limiter,
            egress_pacer,
            ingress_pacer,
            egress_ceiling_exceeded: false,
            egress_ceiling_swept: false,
            egress_throttled: false,
            ingress_throttled: false,
            domain_ip_cache: DomainIpCache::new(),
            limits,
            dns_upstreams,
            start_instant,
            paused_total: Duration::ZERO,
            connect_timeout: TCP_CONNECT_TIMEOUT,
            phy,
            iface,
            sockets: SocketSet::new(vec![]),
            poller,
            wakeup,
            #[cfg(target_os = "linux")]
            tx_ioevent: None,
            #[cfg(target_os = "linux")]
            tx_ioevent_more: false,
            tcp_forwards,
            udp_forwards,
            unix_forwards,
            tcp_sessions: HashMap::new(),
            tcp_by_tuple: HashMap::new(),
            dirty_tcp_sessions: HashSet::new(),
            timed_tcp_sessions: HashSet::new(),
            tcp_pump_tokens: Vec::with_capacity(64),
            tcp_rx_buf: vec![0u8; TCP_RX_SCRATCH_BYTES],
            last_tcp_housekeeping: start_instant,
            #[cfg(test)]
            tcp_pump_visits: 0,
            tcp_buf_bytes_used: 0,
            used_ephem_ports: HashSet::new(),
            next_tcp_seq: 1,
            next_ephemeral_port: ephem_start,
            udp_inbound_by_ephem: HashMap::new(),
            udp_inbound_by_peer: HashMap::new(),
            udp_outbound_by_token: HashMap::new(),
            udp_outbound_by_key: HashMap::new(),
            next_udp_seq: 1,
            ip_id: init_ip_id,
            #[cfg(test)]
            test_connect_overrides: HashMap::new(),
        };
        eng.seed_guest_neighbor(GUEST_IP);
        Ok(eng)
    }

    #[allow(dead_code)]
    pub fn egress_policy(&self) -> &EgressPolicy {
        &self.egress
    }

    #[allow(dead_code)]
    pub fn limits(&self) -> NetLimits {
        self.limits
    }

    #[allow(dead_code)]
    pub fn metrics(&self) -> Arc<NetMetrics> {
        Arc::clone(&self.metrics)
    }

    /// Registers a Linux KVM `ioeventfd` for VirtIO-net TX queue 1 directly on the
    /// `NetEngine` epoll loop so guest TX kicks wake the net thread without a vCPU MMIO exit.
    /// `drain_cb` drains one bounded TX ring slice and returns `true` if more descriptors remain.
    #[cfg(target_os = "linux")]
    pub fn attach_tx_ioevent(
        &mut self,
        fd: std::os::unix::io::OwnedFd,
        drain_cb: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Result<(), String> {
        self.poller
            .register(fd.as_raw_fd(), KIND_TX_IOEVENT, EV_READ)
            .map_err(|e| format!("register net tx ioeventfd: {e}"))?;
        if let Some((old_fd, _)) = self.tx_ioevent.replace((fd, drain_cb)) {
            self.poller.deregister(old_fd.as_raw_fd());
        }
        self.tx_ioevent_more = false;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn poll_and_drain_tx_ioevent(&mut self) -> bool {
        let Some((ref fd, ref drain_cb)) = self.tx_ioevent else {
            return false;
        };
        let mut count = 0u64;
        let mut signaled = false;
        loop {
            let n = unsafe {
                libc::read(
                    fd.as_raw_fd(),
                    (&mut count as *mut u64).cast::<libc::c_void>(),
                    std::mem::size_of::<u64>(),
                )
            };
            if n < 0 {
                if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break;
            }
            if n as usize == std::mem::size_of::<u64>() && count > 0 {
                signaled = true;
            }
            break;
        }
        if !signaled && !self.tx_ioevent_more {
            return false;
        }
        let cb = Arc::clone(drain_cb);
        self.tx_ioevent_more = cb();
        true
    }

    #[inline]
    fn classify_outbound_ip(&self, ip: Ipv4Addr) -> TrafficClass {
        if self.egress.is_internal_ipv4(ip) {
            TrafficClass::OutboundInternal
        } else {
            TrafficClass::OutboundPublic
        }
    }

    #[inline]
    fn is_egress_ceiling_hit(&self) -> bool {
        self.egress.max_egress_bytes > 0
            && (self.egress_ceiling_exceeded
                || self.metrics.tx_bytes_public.load(Ordering::Relaxed)
                    >= self.egress.max_egress_bytes)
    }

    #[inline]
    fn resolve_connect_addr(&self, ip: Ipv4Addr, port: u16) -> (Ipv4Addr, u16) {
        #[cfg(test)]
        if let Some(&mapped) = self.test_connect_overrides.get(&ip) {
            return (*mapped.ip(), mapped.port());
        }
        (ip, port)
    }

    #[inline]
    fn sync_active_tcp(&self) {
        self.metrics.set_active_tcp(self.tcp_sessions.len());
    }

    #[inline]
    fn sync_active_udp(&self) {
        self.metrics
            .set_active_udp(self.udp_outbound_by_token.len() + self.udp_inbound_by_ephem.len());
    }

    fn active_host_fds(&self) -> usize {
        self.tcp_forwards.len()
            + self.udp_forwards.len()
            + self.unix_forwards.len()
            + self
                .tcp_sessions
                .values()
                .filter(|s| s.host.is_some())
                .count()
            + self.udp_outbound_by_token.len()
            + self.dns_lookups.len()
    }

    fn choose_tcp_buf_size(&self) -> Option<usize> {
        self.choose_tcp_buf_size_with_extra(0)
    }

    fn choose_tcp_buf_size_with_extra(&self, extra_reserved: usize) -> Option<usize> {
        let remaining = self
            .limits
            .max_tcp_mem_bytes
            .saturating_sub(self.tcp_buf_bytes_used.saturating_add(extra_reserved));
        if remaining < MIN_TCP_BUF_BYTES * 2 {
            return None;
        }
        let target = self.limits.tcp_buf_size;
        let half = (self.limits.max_tcp_mem_bytes / 2).max(1);
        let raw = if remaining >= half {
            target
        } else {
            ((target as u128 * remaining as u128) / (half as u128)) as usize
        };
        let aligned = (raw & !4095).clamp(MIN_TCP_BUF_BYTES, target);
        Some(aligned.min(remaining / 2))
    }

    fn remove_tcp_session(&mut self, token: u64) {
        self.dirty_tcp_sessions.remove(&token);
        self.timed_tcp_sessions.remove(&token);
        if let Some(sess) = self.tcp_sessions.remove(&token) {
            if self.tcp_by_tuple.get(&sess.session_tuple) == Some(&token) {
                self.tcp_by_tuple.remove(&sess.session_tuple);
            }
            if let Some(port) = sess.local_ephem_port {
                self.used_ephem_ports.remove(&port);
            }
            self.tcp_buf_bytes_used = self.tcp_buf_bytes_used.saturating_sub(sess.buf_bytes);
            if sess.host.is_some() {
                self.poller.deregister(sess.host_fd);
            }
            if let Some(handle) = sess.handle {
                self.sockets.remove(handle);
            }
            self.sync_active_tcp();
        }
    }

    fn alloc_tcp_token(&mut self) -> u64 {
        loop {
            let seq = self.next_tcp_seq & TOKEN_ID_MASK;
            self.next_tcp_seq = (seq + 1) & TOKEN_ID_MASK;
            let tok = KIND_TCP_CONN | seq;
            if !self.tcp_sessions.contains_key(&tok) {
                return tok;
            }
        }
    }

    fn alloc_udp_token(&mut self) -> u64 {
        loop {
            let seq = self.next_udp_seq & TOKEN_ID_MASK;
            self.next_udp_seq = (seq + 1) & TOKEN_ID_MASK;
            let tok = KIND_UDP_OUT | seq;
            if !self.udp_outbound_by_token.contains_key(&tok) {
                return tok;
            }
        }
    }

    fn alloc_dns_unix_token(&mut self) -> u64 {
        loop {
            let seq = self.next_dns_seq & TOKEN_ID_MASK;
            self.next_dns_seq = (seq + 1) & TOKEN_ID_MASK;
            let tok = KIND_DNS_UNIX | seq;
            if !self.dns_lookups.contains_key(&tok) {
                return tok;
            }
        }
    }

    fn inbound_tcp_count(&self) -> usize {
        self.tcp_sessions.values().filter(|s| s.is_inbound).count()
    }

    fn outbound_tcp_count(&self) -> usize {
        self.tcp_sessions.values().filter(|s| !s.is_inbound).count()
    }

    fn active_outbound_conns(&self) -> usize {
        self.outbound_tcp_count() + self.udp_outbound_by_token.len()
    }

    fn seed_guest_neighbor(&mut self, guest_ip: Ipv4Addr) {
        let arp_repr = ArpRepr::EthernetIpv4 {
            operation: ArpOperation::Reply,
            source_hardware_addr: EthernetAddress(self.guest_mac),
            source_protocol_addr: smol_ipv4(guest_ip),
            target_hardware_addr: EthernetAddress(ROUTER_MAC),
            target_protocol_addr: smol_ipv4(GATEWAY_IP),
        };
        let mut frame = vec![0u8; 14 + arp_repr.buffer_len()];
        let mut eth = EthernetFrame::new_unchecked(&mut frame);
        EthernetRepr {
            src_addr: EthernetAddress(self.guest_mac),
            dst_addr: EthernetAddress(ROUTER_MAC),
            ethertype: EthernetProtocol::Arp,
        }
        .emit(&mut eth);
        arp_repr.emit(&mut ArpPacket::new_unchecked(eth.payload_mut()));
        self.phy.ingress.push_back(frame);
        let now = self.now_smol();
        self.iface.poll(now, &mut self.phy, &mut self.sockets);
    }

    #[cfg(test)]
    pub fn bound_tcp_port(&self, idx: usize) -> Option<u16> {
        self.tcp_forwards.get(idx).map(|f| f.spec.host_port)
    }

    #[cfg(test)]
    pub fn bound_udp_port(&self, idx: usize) -> Option<u16> {
        self.udp_forwards.get(idx).map(|f| f.spec.host_port)
    }

    pub fn spawn(
        mut self,
        shutdown: Arc<AtomicBool>,
    ) -> Result<(Arc<NetPauseControl>, JoinHandle<()>), String> {
        let pause_ctrl =
            NetPauseControl::new(self.wakeup.waker(), self.guest_mac, Arc::clone(&self.metrics));
        self.pause_ctrl = Some(Arc::clone(&pause_ctrl));
        let pause_thread = Arc::clone(&pause_ctrl);
        let handle = thread::Builder::new()
            .name("virtio-net".to_string())
            .spawn(move || {
                #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
                crate::hvf_qos::apply_role(crate::hvf_qos::QosRole::IoFast);
                self.run_loop(&shutdown, &pause_thread);
                pause_thread.mark_stopped();
            })
            .map_err(|e| format!("spawn virtio-net thread: {e}"))?;
        Ok((pause_ctrl, handle))
    }

    /// Seeds `domain_ip_cache` from a `KIDOSNP1` snapshot extension before starting the net loop.
    /// Rejects expired, malformed, policy-disallowed, and private/blocked IPv4 entries.
    pub fn restore_domain_ip_cache(&mut self, entries: &[DomainIpSnapshotEntry]) -> usize {
        if entries.is_empty() {
            return 0;
        }
        self.domain_ip_cache
            .restore_snapshot(entries, &self.egress, StdInstant::now())
    }

    /// Captures outbound anchored TCP flow descriptors when a split-egress anchor proxy is active.
    /// With no anchor proxy configured (the default), returns an empty bundle so restored peers
    /// receive fast RFC 9293 RST segments.
    #[allow(dead_code)]
    pub fn export_anchored_tcp_flows(&self) -> AnchoredTcpSnapshotBundle {
        AnchoredTcpSnapshotBundle::new()
    }

    /// Validates an `AnchoredTcpSnapshotBundle` against the active `EgressPolicy`.
    /// Under default `TcpAnchorRestoreMode::FastRst`, drops pre-migration sockets so `smoltcp`
    /// replies with immediate RFC 9293 RST. Under `TcpAnchorRestoreMode::AnchoredMux`, fails
    /// closed until an external split-egress anchor mux transport is attached to rebind each
    /// restored `smoltcp` `TcpSocket` (`local_seq`, `remote_seq`, window, `rx`/`tx` buffers)
    /// using its `anchor_token_id`.
    #[allow(dead_code)]
    pub fn prepare_restored_tcp_flows(
        &mut self,
        bundle: &AnchoredTcpSnapshotBundle,
        mode: TcpAnchorRestoreMode,
    ) -> Result<usize, String> {
        bundle.validate(Some(&self.egress))?;
        match mode {
            TcpAnchorRestoreMode::FastRst => Ok(0),
            TcpAnchorRestoreMode::AnchoredMux => {
                if bundle.is_empty() {
                    return Ok(0);
                }
                Err("anchored outbound TCP mux proxy transport is not configured".to_string())
            }
        }
    }

    fn now_smol(&self) -> SmolInstant {
        let active = self
            .start_instant
            .elapsed()
            .saturating_sub(self.paused_total);
        SmolInstant::from_millis(active.as_millis() as i64)
    }

    fn alloc_ephemeral_port(&mut self) -> Option<u16> {
        for _ in 0..32767 {
            let p = self.next_ephemeral_port;
            self.next_ephemeral_port = if p >= 65534 { 32768 } else { p + 1 };
            if self.used_ephem_ports.insert(p) {
                return Some(p);
            }
        }
        None
    }

    fn run_loop(&mut self, shutdown: &AtomicBool, pause_ctrl: &NetPauseControl) {
        let mut events = Vec::with_capacity(256);
        let mut tx_batch = Vec::with_capacity(256);
        let mut last_gc = StdInstant::now();

        while !shutdown.load(Ordering::Acquire) {
            if pause_ctrl.state.lock().unwrap().pause_requested {
                // Drain any pending TX queue work (KVM ioeventfd or budget-paused non-ioeventfd
                // TX queue) before parking the net thread so snapshot capture does not strand
                // unconsumed descriptors behind EVENT_IDX.
                for _ in 0..16 {
                    tx_batch.clear();
                    self.channel.drain_tx_packets_to_net(&mut tx_batch);
                    for pkt in tx_batch.drain(..) {
                        self.ingest_guest_packet(pkt);
                    }
                    #[cfg(target_os = "linux")]
                    let drained_ioevent = self.poll_and_drain_tx_ioevent();
                    #[cfg(not(target_os = "linux"))]
                    let drained_ioevent = false;
                    let drained_budget = if drained_ioevent {
                        let _ = self.channel.take_tx_budget_paused();
                        false
                    } else if self.channel.take_tx_budget_paused() {
                        self.channel.wake_guest_tx()
                    } else {
                        false
                    };
                    if !drained_ioevent && !drained_budget {
                        break;
                    }
                    // step() drains tx_to_net before checking tx_ioevent_more or tx_budget_paused.
                    self.step(&mut events, &mut tx_batch, &mut last_gc, false);
                    #[cfg(target_os = "linux")]
                    let more_ioevent = self.tx_ioevent_more;
                    #[cfg(not(target_os = "linux"))]
                    let more_ioevent = false;
                    let more_budget = self.channel.is_tx_budget_paused()
                        && self.channel.has_wake_guest_tx();
                    if !more_ioevent && !more_budget {
                        break;
                    }
                }
                let mut st = pause_ctrl.state.lock().unwrap();
                if st.pause_requested {
                    let pause_start = StdInstant::now();
                    st.cached_domain_ips = self.domain_ip_cache.export_snapshot(pause_start);
                    st.paused = true;
                    pause_ctrl.cv.notify_all();
                    while st.pause_requested && !shutdown.load(Ordering::Acquire) {
                        st = pause_ctrl.cv.wait(st).unwrap();
                    }
                    st.paused = false;
                    self.paused_total += pause_start.elapsed();
                    if shutdown.load(Ordering::Acquire) {
                        break;
                    }
                }
            }
            self.step(&mut events, &mut tx_batch, &mut last_gc, true);
        }
    }

    #[inline]
    fn set_session_interest(poller: &mut Poller, sess: &mut TcpSession, interest: u32) {
        if sess.poller_interest != interest
            && poller.modify(sess.host_fd, sess.token, interest).is_ok()
        {
            sess.poller_interest = interest;
        }
    }

    #[inline]
    fn deregister_session_host(poller: &mut Poller, sess: &mut TcpSession) {
        if sess.host.is_some() {
            poller.deregister(sess.host_fd);
            sess.host = None;
            sess.poller_interest = 0;
            sess.host_readable = false;
        }
    }

    #[inline]
    fn has_tcp_pump_work(&self) -> bool {
        !self.dirty_tcp_sessions.is_empty()
            || !self.timed_tcp_sessions.is_empty()
            || (self.egress.max_egress_bytes > 0
                && self.egress_ceiling_exceeded
                && !self.egress_ceiling_swept)
            || (!self.tcp_sessions.is_empty()
                && self.last_tcp_housekeeping.elapsed() >= TCP_HOUSEKEEPING_INTERVAL)
    }

    pub fn step(
        &mut self,
        events: &mut Vec<PollEvent>,
        tx_batch: &mut Vec<NetPacket>,
        last_gc: &mut StdInstant,
        block: bool,
    ) {
        // Always drain already-queued TX packets BEFORE pulling another bounded virtqueue
        // slice via `tx_ioevent_more` or a budget-paused non-ioeventfd TX queue so consecutive
        // producer slices never stack in NetChannel.
        tx_batch.clear();
        self.channel.drain_tx_packets_to_net(tx_batch);
        for pkt in tx_batch.drain(..) {
            self.ingest_guest_packet(pkt);
        }
        #[cfg(target_os = "linux")]
        let drained_via_ioevent = self.tx_ioevent_more && self.poll_and_drain_tx_ioevent();
        #[cfg(not(target_os = "linux"))]
        let drained_via_ioevent = false;
        if drained_via_ioevent {
            let _ = self.channel.take_tx_budget_paused();
            tx_batch.clear();
            self.channel.drain_tx_packets_to_net(tx_batch);
            for pkt in tx_batch.drain(..) {
                self.ingest_guest_packet(pkt);
            }
        } else if self.channel.take_tx_budget_paused() && self.channel.wake_guest_tx() {
            tx_batch.clear();
            self.channel.drain_tx_packets_to_net(tx_batch);
            for pkt in tx_batch.drain(..) {
                self.ingest_guest_packet(pkt);
            }
        }

        let now = self.now_smol();
        self.iface.poll(now, &mut self.phy, &mut self.sockets);
        if self.has_tcp_pump_work() {
            self.pump_tcp_sessions();
            let now = self.now_smol();
            self.iface.poll(now, &mut self.phy, &mut self.sockets);
        }
        self.flush_egress_to_guest();

        if !self.dns_lookups.is_empty() {
            self.gc_dns_lookups();
            self.flush_egress_to_guest();
        }
        if last_gc.elapsed() >= Duration::from_secs(5) {
            self.gc_udp_sessions();
            self.domain_ip_cache.gc_expired(StdInstant::now());
            *last_gc = StdInstant::now();
        }

        #[cfg(target_os = "linux")]
        let tx_ioevent_more = self.tx_ioevent_more;
        #[cfg(not(target_os = "linux"))]
        let tx_ioevent_more = false;
        let tx_more = tx_ioevent_more
            || (self.channel.is_tx_budget_paused() && self.channel.has_wake_guest_tx());

        let mut timeout_ms = if !block || tx_more {
            0
        } else if let Some(delay) = self.iface.poll_delay(now, &self.sockets) {
            let ms = delay.total_millis();
            ms.clamp(1, 50) as i32
        } else if !self.tcp_sessions.is_empty()
            || !self.udp_outbound_by_token.is_empty()
            || !self.dns_lookups.is_empty()
        {
            50
        } else {
            100
        };
        if block && !tx_more && (self.egress_throttled || self.ingress_throttled) {
            let wake_now = StdInstant::now();
            if self.egress_throttled {
                if let Some(d) = self.egress_pacer.delay_until_available_at(1460, wake_now) {
                    timeout_ms = timeout_ms.min((d.as_millis() as i32).clamp(1, 50));
                }
            }
            if self.ingress_throttled {
                if let Some(d) = self.ingress_pacer.delay_until_available_at(1460, wake_now) {
                    timeout_ms = timeout_ms.min((d.as_millis() as i32).clamp(1, 50));
                }
            }
        }

        if self.poller.wait(events, timeout_ms).is_err() {
            return;
        }

        for ev in events.iter().copied() {
            match ev.token & TOKEN_KIND_MASK {
                KIND_WAKE => self.wakeup.drain(),
                #[cfg(target_os = "linux")]
                KIND_TX_IOEVENT => {
                    if self.poll_and_drain_tx_ioevent() {
                        // Drain wakeup signaled by the TX batch push we are about to consume
                        // below; keep wakeup untouched when draining from top of step().
                        self.wakeup.drain();
                    }
                }
                KIND_TCP_FWD => {
                    let idx = (ev.token & TOKEN_ID_MASK) as usize;
                    self.accept_tcp_forward(idx);
                }
                KIND_UDP_FWD => {
                    let idx = (ev.token & TOKEN_ID_MASK) as usize;
                    self.recv_udp_forward(idx);
                }
                KIND_UNIX_FWD => {
                    let idx = (ev.token & TOKEN_ID_MASK) as usize;
                    self.accept_unix_forward(idx);
                }
                KIND_TCP_CONN => self.handle_tcp_host_event(ev),
                KIND_UDP_OUT => self.recv_udp_outbound_reply(ev.token),
                KIND_DNS_UNIX => self.read_dns_answer(ev.token),
                _ => {}
            }
        }

        tx_batch.clear();
        self.channel.drain_tx_packets_to_net(tx_batch);
        for pkt in tx_batch.drain(..) {
            self.ingest_guest_packet(pkt);
        }
        let now = self.now_smol();
        self.iface.poll(now, &mut self.phy, &mut self.sockets);
        if self.has_tcp_pump_work() {
            self.pump_tcp_sessions();
            let now = self.now_smol();
            self.iface.poll(now, &mut self.phy, &mut self.sockets);
        }
        self.flush_egress_to_guest();
    }

    fn flush_egress_to_guest(&mut self) {
        if self.phy.egress.is_empty() {
            self.phy.egress_meta.clear();
            return;
        }
        let (guest_features, reset_gen) = self.channel.guest_features_and_gen();
        let mut out = Vec::with_capacity(self.phy.egress.len());
        while let Some(bytes) = self.phy.egress.pop_front() {
            let meta = self.phy.egress_meta.pop_front().unwrap_or_default();
            prepare_egress_packets(bytes, meta, guest_features, &mut out);
        }
        let sent = self.channel.push_rx_packets_for_gen(reset_gen, out);
        if sent > 0 {
            self.metrics.add_rx_packets(sent as u64);
        }
    }

    #[cfg(test)]
    fn ingest_guest_frame(&mut self, frame: Vec<u8>) {
        self.ingest_guest_packet(NetPacket::plain(frame));
    }

    fn ingest_guest_packet(&mut self, mut pkt: NetPacket) {
        let tx_needs_csum = (pkt.hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) != 0;
        let tx_gso_tcpv4 =
            (pkt.hdr.gso_type & !VIRTIO_NET_HDR_GSO_ECN) == VIRTIO_NET_HDR_GSO_TCPV4;

        // Linux TSO4 drivers may leave IPv4 total_len == 0 on offloaded superframes.
        if tx_gso_tcpv4 && pkt.data.len() >= 34 && pkt.data[12..14] == [0x08, 0x00] {
            let ip_payload_total = pkt.data.len() - 14;
            if ip_payload_total <= usize::from(u16::MAX)
                && u16::from_be_bytes([pkt.data[16], pkt.data[17]]) == 0
            {
                pkt.data[16..18].copy_from_slice(&(ip_payload_total as u16).to_be_bytes());
            }
        }

        let frame = pkt.data;
        let Ok(eth) = EthernetFrame::new_checked(&frame) else {
            return;
        };
        self.metrics.inc_tx_packet();
        let src_mac = eth.src_addr().0;
        if src_mac != [0; 6]
            && (src_mac[0] & 1) == 0
            && src_mac != ROUTER_MAC
            && self.guest_mac != src_mac
        {
            self.guest_mac = src_mac;
            if let Some(ref ctrl) = self.pause_ctrl {
                ctrl.set_guest_mac(src_mac);
            }
        }

        match eth.ethertype() {
            EthernetProtocol::Arp => {
                if let Ok(arp_pkt) = ArpPacket::new_checked(eth.payload()) {
                    if let Ok(ArpRepr::EthernetIpv4 {
                        operation: ArpOperation::Request,
                        target_protocol_addr,
                        ..
                    }) = ArpRepr::parse(&arp_pkt)
                    {
                        let target = std_ipv4(target_protocol_addr);
                        if target != GATEWAY_IP && target != DNS_IP {
                            return;
                        }
                    }
                }
                self.phy.ingress.push_back(frame);
            }
            EthernetProtocol::Ipv4 => {
                let Ok(ip) = Ipv4Packet::new_checked(eth.payload()) else {
                    return;
                };
                if ip.more_frags() || ip.frag_offset() != 0 {
                    return;
                }
                if !tx_gso_tcpv4 && !tx_needs_csum && !ip.verify_checksum() {
                    return;
                }
                let src_ip = std_ipv4(ip.src_addr());
                let dst_ip = std_ipv4(ip.dst_addr());
                match ip.next_header() {
                    IpProtocol::Udp => {
                        let udp_payload_off = 14usize + usize::from(ip.header_len()) + 8usize;
                        if tx_needs_csum && usize::from(pkt.hdr.csum_start) >= udp_payload_off {
                            let mut udp_frame = frame;
                            if !complete_partial_checksum(
                                &mut udp_frame,
                                usize::from(pkt.hdr.csum_start),
                                usize::from(pkt.hdr.csum_offset),
                            ) {
                                return;
                            }
                            if let Ok(eth2) = EthernetFrame::new_checked(&udp_frame) {
                                if let Ok(ip2) = Ipv4Packet::new_checked(eth2.payload()) {
                                    if let Ok(udp) = UdpPacket::new_checked(ip2.payload()) {
                                        let src_port = udp.src_port();
                                        let dst_port = udp.dst_port();
                                        let payload = udp.payload().to_vec();
                                        self.handle_guest_udp(
                                            src_ip, src_port, dst_ip, dst_port, &payload,
                                        );
                                    }
                                }
                            }
                        } else if let Ok(udp) = UdpPacket::new_checked(ip.payload()) {
                            let src_port = udp.src_port();
                            let dst_port = udp.dst_port();
                            let payload = udp.payload().to_vec();
                            self.handle_guest_udp(src_ip, src_port, dst_ip, dst_port, &payload);
                        }
                    }
                    IpProtocol::Icmp => {
                        if dst_ip == GATEWAY_IP || dst_ip == DNS_IP {
                            let mut icmp_frame = frame;
                            if tx_needs_csum
                                && !complete_partial_checksum(
                                    &mut icmp_frame,
                                    usize::from(pkt.hdr.csum_start),
                                    usize::from(pkt.hdr.csum_offset),
                                )
                            {
                                return;
                            }
                            self.phy.ingress.push_back(icmp_frame);
                        }
                    }
                    IpProtocol::Tcp => {
                        let Ok(tcp) = TcpPacket::new_checked(ip.payload()) else {
                            return;
                        };
                        if !tx_needs_csum
                            && !tx_gso_tcpv4
                            && !tcp.verify_checksum(
                                &IpAddress::Ipv4(ip.src_addr()),
                                &IpAddress::Ipv4(ip.dst_addr()),
                            )
                        {
                            return;
                        }
                        let src_port = tcp.src_port();
                        let dst_port = tcp.dst_port();
                        let tuple = (src_ip, src_port, dst_ip, dst_port);
                        if tcp.syn() && !tcp.ack() {
                            if tcp.rst() {
                                return;
                            }
                            let seq = tcp.seq_number().0;
                            if let Some(&tok) = self.tcp_by_tuple.get(&tuple) {
                                if let Some(existing) = self.tcp_sessions.get(&tok) {
                                    if existing.host_connecting {
                                        return;
                                    }
                                    self.dirty_tcp_sessions.insert(tok);
                                    self.phy.ingress.push_back(frame);
                                    return;
                                }
                            }
                            if self.net_unix.is_some() {
                                if (dst_ip == DNS_IP && dst_port == 53)
                                    || !self.open_outbound_tcp_unix(
                                        src_ip,
                                        src_port,
                                        dst_ip,
                                        dst_port,
                                        seq.wrapping_add(1),
                                        frame,
                                    )
                                {
                                    self.emit_tcp_rst(
                                        dst_ip,
                                        dst_port,
                                        src_ip,
                                        src_port,
                                        seq.wrapping_add(1),
                                    );
                                }
                                return;
                            }
                            if self.egress.denies_all() {
                                self.metrics.inc_blocked_conn();
                                self.emit_tcp_rst(
                                    dst_ip,
                                    dst_port,
                                    src_ip,
                                    src_port,
                                    seq.wrapping_add(1),
                                );
                                return;
                            }
                            let now = StdInstant::now();
                            if dst_ip == DNS_IP && dst_port == 53 {
                                if self.egress.is_port_denied(53) {
                                    self.metrics.inc_blocked_conn();
                                    self.emit_tcp_rst(
                                        dst_ip,
                                        dst_port,
                                        src_ip,
                                        src_port,
                                        seq.wrapping_add(1),
                                    );
                                    return;
                                }
                                let Some(host_ip) = self.dns_upstreams.first().copied() else {
                                    self.metrics.inc_blocked_conn();
                                    self.emit_tcp_rst(
                                        dst_ip,
                                        dst_port,
                                        src_ip,
                                        src_port,
                                        seq.wrapping_add(1),
                                    );
                                    return;
                                };
                                let is_public = !self.egress.is_internal_ipv4(host_ip);
                                if is_public && self.is_egress_ceiling_hit() {
                                    self.metrics.inc_blocked_conn();
                                    self.emit_tcp_rst(
                                        dst_ip,
                                        dst_port,
                                        src_ip,
                                        src_port,
                                        seq.wrapping_add(1),
                                    );
                                    return;
                                }
                                if !self.open_outbound_tcp(
                                    src_ip,
                                    src_port,
                                    dst_ip,
                                    dst_port,
                                    host_ip,
                                    53,
                                    seq.wrapping_add(1),
                                    frame,
                                ) {
                                    self.emit_tcp_rst(
                                        dst_ip,
                                        dst_port,
                                        src_ip,
                                        src_port,
                                        seq.wrapping_add(1),
                                    );
                                }
                            } else if self.egress.allows_direct_ipv4(dst_ip) {
                                let is_public = !self.egress.is_internal_ipv4(dst_ip);
                                if is_public
                                    && (self.egress.is_port_denied(dst_port)
                                        || self.is_egress_ceiling_hit())
                                {
                                    self.metrics.inc_blocked_conn();
                                    self.emit_tcp_rst(
                                        dst_ip,
                                        dst_port,
                                        src_ip,
                                        src_port,
                                        seq.wrapping_add(1),
                                    );
                                    return;
                                }
                                if !self.open_outbound_tcp(
                                    src_ip,
                                    src_port,
                                    dst_ip,
                                    dst_port,
                                    dst_ip,
                                    dst_port,
                                    seq.wrapping_add(1),
                                    frame,
                                ) {
                                    self.emit_tcp_rst(
                                        dst_ip,
                                        dst_port,
                                        src_ip,
                                        src_port,
                                        seq.wrapping_add(1),
                                    );
                                }
                            } else if self.egress.has_domain_allowlist()
                                && self.egress.allows_domain_resolved_ipv4(dst_ip)
                                && self.domain_ip_cache.contains_active_ip(dst_ip, now)
                            {
                                let is_public = !self.egress.is_internal_ipv4(dst_ip);
                                if is_public
                                    && (self.egress.is_port_denied(dst_port)
                                        || self.is_egress_ceiling_hit())
                                {
                                    self.metrics.inc_blocked_conn();
                                    self.emit_tcp_rst(
                                        dst_ip,
                                        dst_port,
                                        src_ip,
                                        src_port,
                                        seq.wrapping_add(1),
                                    );
                                    return;
                                }
                                if !self.open_outbound_tcp_inspect(
                                    src_ip,
                                    src_port,
                                    dst_ip,
                                    dst_port,
                                    frame,
                                ) {
                                    self.emit_tcp_rst(
                                        dst_ip,
                                        dst_port,
                                        src_ip,
                                        src_port,
                                        seq.wrapping_add(1),
                                    );
                                }
                            } else {
                                self.metrics.inc_blocked_conn();
                                self.emit_tcp_rst(
                                    dst_ip,
                                    dst_port,
                                    src_ip,
                                    src_port,
                                    seq.wrapping_add(1),
                                );
                            }
                        } else if tcp.rst() {
                            // Deliver RST only to existing active sessions; never send RST-on-RST.
                            if let Some(&tok) = self.tcp_by_tuple.get(&tuple) {
                                if self.tcp_sessions.get(&tok).is_some_and(|s| s.handle.is_none()) {
                                    self.remove_tcp_session(tok);
                                } else {
                                    self.dirty_tcp_sessions.insert(tok);
                                    self.phy.ingress.push_back(frame);
                                }
                            }
                        } else if let Some(&tok) = self.tcp_by_tuple.get(&tuple) {
                            if let Some(sess) = self.tcp_sessions.get_mut(&tok) {
                                if tcp.ack() {
                                    sess.last_guest_ack = Some(tcp.ack_number().0);
                                }
                                if sess.handle.is_some() {
                                    self.dirty_tcp_sessions.insert(tok);
                                    self.phy.ingress.push_back(frame);
                                }
                            }
                        } else {
                            // Unknown or stale post-fork TCP packet with no active smoltcp socket:
                            // immediately synthesize an RFC 9293 TCP RST so guest clients fail fast.
                            let eth_src = eth.src_addr().0;
                            let eth_dst = eth.dst_addr().0;
                            if dst_ip.is_multicast()
                                || dst_ip.is_broadcast()
                                || dst_ip == SUBNET_BCAST_IP
                                || dst_ip.is_unspecified()
                                || dst_ip.is_loopback()
                                || src_ip.is_unspecified()
                                || src_ip.is_multicast()
                                || src_ip.is_broadcast()
                                || dst_ip == src_ip
                                || (eth_dst[0] & 1) != 0
                                || eth_dst == [0; 6]
                                || (eth_src[0] & 1) != 0
                                || eth_src == [0; 6]
                            {
                                return;
                            }
                            let (seq_num, ack_num) = if tcp.ack() {
                                (tcp.ack_number().0, None)
                            } else {
                                let seg_len = tcp
                                    .payload()
                                    .len()
                                    .saturating_add(usize::from(tcp.syn()))
                                    .saturating_add(usize::from(tcp.fin()));
                                (0i32, Some(tcp.seq_number().0.wrapping_add(seg_len as i32)))
                            };
                            self.emit_tcp_rst_frame(
                                eth_dst,
                                eth_src,
                                dst_ip,
                                dst_port,
                                src_ip,
                                src_port,
                                seq_num,
                                ack_num,
                            );
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    fn new_smol_tcp_socket(&self, buf_sz: usize) -> TcpSocket<'static> {
        let mut sock = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; buf_sz]),
            TcpSocketBuffer::new(vec![0u8; buf_sz]),
        );
        sock.set_nagle_enabled(false);
        sock.set_ack_delay(None);
        sock.set_keep_alive(Some(smoltcp::time::Duration::from_secs(30)));
        sock.set_timeout(Some(smoltcp::time::Duration::from_secs(120)));
        sock
    }

    fn register_inbound_stream(&mut self, spec: &ForwardSpec, host_stream: HostStream) {
        if self.inbound_tcp_count() >= self.limits.max_inbound_tcp
            || self.active_host_fds() >= self.limits.fd_budget
        {
            drop(host_stream);
            return;
        }
        let Some(buf_sz) = self.choose_tcp_buf_size() else {
            drop(host_stream);
            return;
        };

        self.seed_guest_neighbor(spec.guest_ip);
        let Some(local_port) = self.alloc_ephemeral_port() else {
            drop(host_stream);
            return;
        };
        let mut sock = self.new_smol_tcp_socket(buf_sz);
        let remote = IpEndpoint::new(IpAddress::Ipv4(smol_ipv4(spec.guest_ip)), spec.guest_port);
        let local = IpEndpoint::new(IpAddress::Ipv4(smol_ipv4(GATEWAY_IP)), local_port);
        if sock.connect(self.iface.context(), remote, local).is_err() {
            self.used_ephem_ports.remove(&local_port);
            drop(host_stream);
            return;
        }
        let token = self.alloc_tcp_token();
        let host_fd = host_stream.as_raw_fd();
        if self.poller.register(host_fd, token, EV_READ).is_err() {
            self.used_ephem_ports.remove(&local_port);
            drop(host_stream);
            return;
        }
        let handle = self.sockets.add(sock);
        let buf_bytes = buf_sz * 2;
        self.tcp_buf_bytes_used += buf_bytes;
        let session_tuple = (spec.guest_ip, spec.guest_port, GATEWAY_IP, local_port);
        let traffic_class = classify_inbound_forward(spec);
        self.tcp_by_tuple.insert(session_tuple, token);
        self.tcp_sessions.insert(
            token,
            TcpSession {
                token,
                handle: Some(handle),
                buf_bytes,
                local_ephem_port: Some(local_port),
                is_inbound: true,
                traffic_class,
                dns_inspect: false,
                dns_query_inspect: false,
                dns_query_rx_buf: Vec::new(),
                dns_rx_buf: Vec::new(),
                dns_tx_buf: VecDeque::new(),
                pending_dns: PendingDnsTracker::default(),
                l7_inspect: None,
                http_body_gate: None,
                host: Some(host_stream),
                host_fd,
                poller_interest: EV_READ,
                host_readable: true,
                host_connecting: false,
                connecting_since: None,
                listen_since: None,
                pending_syn: None,
                syn_sent_has_data: false,
                host_eof: false,
                guest_eof: false,
                pending_to_host: VecDeque::new(),
                session_tuple,
                outbound_tuple: None,
                last_guest_ack: None,
                time_wait_since: None,
                closing_drain_since: None,
            },
        );
        self.dirty_tcp_sessions.insert(token);
        self.timed_tcp_sessions.insert(token);
        self.sync_active_tcp();
    }

    fn accept_tcp_forward(&mut self, fwd_idx: usize) {
        let Some(spec) = self.tcp_forwards.get(fwd_idx).map(|f| f.spec.clone()) else {
            return;
        };
        for _ in 0..MAX_TCP_ACC_TICK {
            let accept_res = self.tcp_forwards[fwd_idx].listener.accept();
            let (stream, _) = match accept_res {
                Ok(pair) => pair,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            };
            let _ = stream.set_nonblocking(true);
            let _ = stream.set_nodelay(true);
            set_fd_cloexec(stream.as_raw_fd());
            self.register_inbound_stream(&spec, HostStream::Tcp(stream));
        }
    }

    fn accept_unix_forward(&mut self, fwd_idx: usize) {
        let Some(spec) = self.unix_forwards.get(fwd_idx).map(|f| f.spec.clone()) else {
            return;
        };
        for _ in 0..MAX_TCP_ACC_TICK {
            let accept_res = self.unix_forwards[fwd_idx].listener.accept();
            let (stream, _) = match accept_res {
                Ok(pair) => pair,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            };
            let _ = stream.set_nonblocking(true);
            set_fd_cloexec(stream.as_raw_fd());
            self.register_inbound_stream(&spec, HostStream::Unix(stream));
        }
    }

    fn open_outbound_tcp_inspect(
        &mut self,
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        syn_frame: Vec<u8>,
    ) -> bool {
        if self.outbound_tcp_count() >= self.limits.max_outbound_tcp
            || self.active_host_fds() >= self.limits.fd_budget
        {
            return false;
        }
        if self.egress.max_active_conns > 0
            && self.active_outbound_conns() >= self.egress.max_active_conns
        {
            self.metrics.inc_blocked_conn();
            return false;
        }
        if !self.conn_rate_limiter.try_acquire() {
            self.metrics.inc_blocked_conn();
            return false;
        }
        let Some(buf_sz) = self.choose_tcp_buf_size_with_extra(MAX_L7_INSPECT_BYTES) else {
            return false;
        };
        let mut sock = self.new_smol_tcp_socket(buf_sz);
        let listen_ep = IpEndpoint::new(IpAddress::Ipv4(smol_ipv4(dst_ip)), dst_port);
        if sock.listen(listen_ep).is_err() {
            return false;
        }
        let handle = self.sockets.add(sock);
        self.phy.ingress.push_back(syn_frame);
        let now_smol = self.now_smol();
        self.iface.poll(now_smol, &mut self.phy, &mut self.sockets);
        if self.sockets.get::<TcpSocket>(handle).state() == State::Listen {
            self.sockets.get_mut::<TcpSocket>(handle).abort();
            self.sockets.remove(handle);
            return false;
        }
        let alloc_bytes = buf_sz * 2 + MAX_L7_INSPECT_BYTES;
        self.tcp_buf_bytes_used += alloc_bytes;
        let token = self.alloc_tcp_token();
        let traffic_class = self.classify_outbound_ip(dst_ip);
        let session_tuple = (src_ip, src_port, dst_ip, dst_port);
        let now = StdInstant::now();
        self.tcp_by_tuple.insert(session_tuple, token);
        self.tcp_sessions.insert(
            token,
            TcpSession {
                token,
                handle: Some(handle),
                buf_bytes: alloc_bytes,
                local_ephem_port: None,
                is_inbound: false,
                traffic_class,
                dns_inspect: false,
                dns_query_inspect: false,
                dns_query_rx_buf: Vec::new(),
                dns_rx_buf: Vec::new(),
                dns_tx_buf: VecDeque::new(),
                pending_dns: PendingDnsTracker::default(),
                l7_inspect: Some(L7InspectState {
                    target_ip: dst_ip,
                    target_port: dst_port,
                    buf: Vec::with_capacity(2048),
                    started_at: now,
                }),
                http_body_gate: None,
                host: None,
                host_fd: -1,
                poller_interest: 0,
                host_readable: false,
                host_connecting: false,
                connecting_since: None,
                listen_since: Some(now),
                pending_syn: None,
                syn_sent_has_data: false,
                host_eof: false,
                guest_eof: false,
                pending_to_host: VecDeque::new(),
                session_tuple,
                outbound_tuple: Some(session_tuple),
                last_guest_ack: None,
                time_wait_since: None,
                closing_drain_since: None,
            },
        );
        self.dirty_tcp_sessions.insert(token);
        self.timed_tcp_sessions.insert(token);
        self.sync_active_tcp();
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn open_outbound_tcp_unix(
        &mut self,
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        rst_ack: i32,
        syn_frame: Vec<u8>,
    ) -> bool {
        let Some(ref path) = self.net_unix else {
            return false;
        };
        if self.outbound_tcp_count() >= self.limits.max_outbound_tcp
            || self.active_host_fds() >= self.limits.fd_budget
        {
            return false;
        }
        let Ok(stream) = unix::connect(path, dst_ip, dst_port) else {
            return false;
        };
        let traffic_class = self.classify_outbound_ip(dst_ip);
        self.register_outbound_tcp_classified(
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            traffic_class,
            HostStream::Unix(stream),
            true,
            rst_ack,
            syn_frame,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn open_outbound_tcp(
        &mut self,
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        connect_ip: Ipv4Addr,
        connect_port: u16,
        rst_ack: i32,
        syn_frame: Vec<u8>,
    ) -> bool {
        if self.outbound_tcp_count() >= self.limits.max_outbound_tcp
            || self.active_host_fds() >= self.limits.fd_budget
        {
            return false;
        }
        if self.egress.max_active_conns > 0
            && self.active_outbound_conns() >= self.egress.max_active_conns
        {
            self.metrics.inc_blocked_conn();
            return false;
        }
        if !self.conn_rate_limiter.try_acquire() {
            self.metrics.inc_blocked_conn();
            return false;
        }
        let (dial_ip, dial_port) = self.resolve_connect_addr(connect_ip, connect_port);
        let Ok((stream, connecting)) = connect_nonblocking_tcp(dial_ip, dial_port) else {
            return false;
        };
        let traffic_class = self.classify_outbound_ip(connect_ip);
        self.register_outbound_tcp_classified(
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            traffic_class,
            HostStream::Tcp(stream),
            connecting,
            rst_ack,
            syn_frame,
        )
    }

    #[allow(clippy::too_many_arguments, dead_code)]
    fn register_outbound_tcp(
        &mut self,
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        stream: TcpStream,
        connecting: bool,
        rst_ack: i32,
        syn_frame: Vec<u8>,
    ) -> bool {
        let target_ip = if dst_ip == DNS_IP && dst_port == 53 {
            self.dns_upstreams.first().copied().unwrap_or(dst_ip)
        } else {
            dst_ip
        };
        let traffic_class = self.classify_outbound_ip(target_ip);
        self.register_outbound_tcp_classified(
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            traffic_class,
            HostStream::Tcp(stream),
            connecting,
            rst_ack,
            syn_frame,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn register_outbound_tcp_classified(
        &mut self,
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        traffic_class: TrafficClass,
        stream: HostStream,
        connecting: bool,
        rst_ack: i32,
        syn_frame: Vec<u8>,
    ) -> bool {
        let token = self.alloc_tcp_token();
        let host_fd = stream.as_raw_fd();
        let interest = match (&stream, connecting) {
            (HostStream::Tcp(_), true) => EV_WRITE,
            _ => EV_READ,
        };

        let is_unix = matches!(stream, HostStream::Unix(_));
        let dns_inspect = !is_unix && dst_port == 53 && self.egress.filters_dns_replies();
        let dns_query_inspect = !is_unix && dst_port == 53 && self.egress.has_domain_allowlist();
        let dns_overhead = if dns_inspect {
            TCP_DNS_INSPECT_OVERHEAD_BYTES
                + if dns_query_inspect {
                    TCP_DNS_QUERY_OVERHEAD_BYTES
                } else {
                    0
                }
        } else {
            0
        };

        // Defer allocating smoltcp RX/TX buffers until non-blocking host connect
        // completes with SO_ERROR == 0 so SYN floods to blackhole IPs consume 0 buffer bytes.
        let (handle, buf_bytes, pending_syn, listen_since) = if connecting {
            if self.poller.register(host_fd, token, interest).is_err() {
                return false;
            }
            (None, 0usize, Some((syn_frame, rst_ack)), None)
        } else {
            let Some(buf_sz) = self.choose_tcp_buf_size_with_extra(dns_overhead) else {
                return false;
            };
            let mut sock = self.new_smol_tcp_socket(buf_sz);
            let listen_ep = IpEndpoint::new(IpAddress::Ipv4(smol_ipv4(dst_ip)), dst_port);
            if sock.listen(listen_ep).is_err() {
                return false;
            }
            if self.poller.register(host_fd, token, interest).is_err() {
                return false;
            }
            let handle = self.sockets.add(sock);
            self.phy.ingress.push_back(syn_frame);
            let now = self.now_smol();
            self.iface.poll(now, &mut self.phy, &mut self.sockets);
            if self.sockets.get::<TcpSocket>(handle).state() == State::Listen {
                self.sockets.get_mut::<TcpSocket>(handle).abort();
                self.poller.deregister(host_fd);
                self.sockets.remove(handle);
                return false;
            }
            let alloc_bytes = buf_sz * 2 + dns_overhead;
            self.tcp_buf_bytes_used += alloc_bytes;
            (Some(handle), alloc_bytes, None, Some(StdInstant::now()))
        };

        let session_tuple = (src_ip, src_port, dst_ip, dst_port);
        self.tcp_by_tuple.insert(session_tuple, token);
        self.tcp_sessions.insert(
            token,
            TcpSession {
                token,
                handle,
                buf_bytes,
                local_ephem_port: None,
                is_inbound: false,
                traffic_class,
                dns_inspect,
                dns_query_inspect,
                dns_query_rx_buf: Vec::new(),
                dns_rx_buf: Vec::new(),
                dns_tx_buf: VecDeque::new(),
                pending_dns: PendingDnsTracker::default(),
                l7_inspect: None,
                http_body_gate: None,
                host: Some(stream),
                host_fd,
                poller_interest: interest,
                host_readable: !connecting,
                host_connecting: connecting,
                connecting_since: if connecting {
                    Some(StdInstant::now())
                } else {
                    None
                },
                listen_since,
                pending_syn,
                syn_sent_has_data: false,
                host_eof: false,
                guest_eof: false,
                pending_to_host: VecDeque::new(),
                session_tuple,
                outbound_tuple: Some(session_tuple),
                last_guest_ack: None,
                time_wait_since: None,
                closing_drain_since: None,
            },
        );
        self.dirty_tcp_sessions.insert(token);
        self.timed_tcp_sessions.insert(token);
        self.sync_active_tcp();
        true
    }

    fn handle_tcp_host_event(&mut self, ev: PollEvent) {
        let mut rst_target: Option<(Ipv4Addr, u16, Ipv4Addr, u16, i32, Option<i32>)> = None;
        let mut feed_syn: Option<(u64, Vec<u8>)> = None;
        let mut remove_token: Option<u64> = None;
        let (is_connecting, is_unix_connecting) = self
            .tcp_sessions
            .get(&ev.token)
            .map(|s| {
                (
                    s.host_connecting,
                    s.host_connecting && matches!(s.host, Some(HostStream::Unix(_))),
                )
            })
            .unwrap_or((false, false));
        let connect_ready = if is_unix_connecting {
            ev.readable || ev.hup_or_err
        } else {
            ev.writable || ev.hup_or_err
        };
        if is_connecting && connect_ready {
            let (host_fd, dns_overhead, has_handle) = {
                let s = &self.tcp_sessions[&ev.token];
                let overhead = if s.dns_inspect {
                    TCP_DNS_INSPECT_OVERHEAD_BYTES
                        + if s.dns_query_inspect {
                            TCP_DNS_QUERY_OVERHEAD_BYTES
                        } else {
                            0
                        }
                } else {
                    0
                };
                (s.host_fd, overhead, s.handle.is_some())
            };
            let connected = if is_unix_connecting {
                let Some(sess) = self.tcp_sessions.get_mut(&ev.token) else {
                    return;
                };
                match sess.host.as_mut() {
                    Some(HostStream::Unix(stream)) => {
                        let mut verdict = [0u8; 1];
                        loop {
                            match stream.read(&mut verdict) {
                                Ok(1) => break verdict[0] == unix::ACCEPT,
                                Ok(_) => break false,
                                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return,
                                Err(_) => break false,
                            }
                        }
                    }
                    _ => false,
                }
            } else {
                get_socket_error(host_fd) == 0
            };
            if has_handle {
                // Post-L7-inspection upstream connect completed: guest smoltcp socket is already established.
                if connected {
                    if let Some(sess) = self.tcp_sessions.get_mut(&ev.token) {
                        sess.host_connecting = false;
                        sess.connecting_since = None;
                        sess.host_readable = true;
                        let want_write = !sess.pending_to_host.is_empty();
                        let interest = EV_READ | if want_write { EV_WRITE } else { 0 };
                        Self::set_session_interest(&mut self.poller, sess, interest);
                        self.dirty_tcp_sessions.insert(ev.token);
                    }
                } else {
                    if let Some(sess) = self.tcp_sessions.get_mut(&ev.token) {
                        if let (Some((src_ip, src_port, dst_ip, dst_port)), Some(seq_num)) =
                            (sess.outbound_tuple, sess.last_guest_ack)
                        {
                            rst_target = Some((dst_ip, dst_port, src_ip, src_port, seq_num, None));
                        }
                        if let Some(h) = sess.handle {
                            self.sockets.get_mut::<TcpSocket>(h).abort();
                        }
                        sess.host_connecting = false;
                        sess.connecting_since = None;
                    }
                    remove_token = Some(ev.token);
                }
            } else if connected {
                let buf_opt = self.choose_tcp_buf_size_with_extra(dns_overhead);
                let mut sock_opt = buf_opt.map(|sz| (sz, self.new_smol_tcp_socket(sz)));
                let Some(sess) = self.tcp_sessions.get_mut(&ev.token) else {
                    return;
                };
                sess.host_connecting = false;
                sess.connecting_since = None;
                let pending_syn = sess.pending_syn.take();
                let mut promoted = false;
                if let (
                    Some((src_ip, src_port, dst_ip, dst_port)),
                    Some((syn_frame, rst_ack)),
                ) = (sess.outbound_tuple, pending_syn)
                {
                    if let Some((buf_sz, mut sock)) = sock_opt.take() {
                        let listen_ep =
                            IpEndpoint::new(IpAddress::Ipv4(smol_ipv4(dst_ip)), dst_port);
                        if sock.listen(listen_ep).is_ok() {
                            let handle = self.sockets.add(sock);
                            sess.handle = Some(handle);
                            sess.buf_bytes = buf_sz * 2 + dns_overhead;
                            self.tcp_buf_bytes_used += sess.buf_bytes;
                            sess.listen_since = Some(StdInstant::now());
                            sess.host_readable = true;
                            feed_syn = Some((ev.token, syn_frame));
                            Self::set_session_interest(&mut self.poller, sess, EV_READ);
                            self.dirty_tcp_sessions.insert(ev.token);
                            self.timed_tcp_sessions.insert(ev.token);
                            promoted = true;
                        } else {
                            rst_target =
                                Some((dst_ip, dst_port, src_ip, src_port, 0, Some(rst_ack)));
                        }
                    } else {
                        rst_target = Some((dst_ip, dst_port, src_ip, src_port, 0, Some(rst_ack)));
                    }
                }
                if !promoted {
                    remove_token = Some(ev.token);
                }
            } else {
                if let Some(sess) = self.tcp_sessions.get_mut(&ev.token) {
                    if let (Some((src_ip, src_port, dst_ip, dst_port)), Some((_, rst_ack))) =
                        (sess.outbound_tuple, sess.pending_syn.take())
                    {
                        rst_target = Some((dst_ip, dst_port, src_ip, src_port, 0, Some(rst_ack)));
                    }
                    sess.host_connecting = false;
                    sess.connecting_since = None;
                }
                remove_token = Some(ev.token);
            }
        } else {
            let now = StdInstant::now();
            let Some(sess) = self.tcp_sessions.get_mut(&ev.token) else {
                return;
            };
            self.dirty_tcp_sessions.insert(ev.token);
            if ev.readable || ev.hup_or_err {
                sess.host_readable = true;
            }
            let Some(handle) = sess.handle else {
                return;
            };
            if ev.hup_or_err && sess.host.is_some() {
                let err = get_socket_error(sess.host_fd);
                if err != 0 {
                    self.sockets.get_mut::<TcpSocket>(handle).abort();
                    Self::deregister_session_host(&mut self.poller, sess);
                    sess.pending_to_host.clear();
                    return;
                }
            }
            if ev.writable && !sess.pending_to_host.is_empty() {
                let is_public = sess.traffic_class == TrafficClass::OutboundPublic;
                if let Some(ref mut stream) = sess.host {
                    while !sess.pending_to_host.is_empty() {
                        let write_limit = if is_public {
                            let ceiling_rem = if self.egress.max_egress_bytes == 0 {
                                usize::MAX
                            } else if self.egress_ceiling_exceeded {
                                0
                            } else {
                                let used = self.metrics.tx_bytes_public.load(Ordering::Relaxed);
                                usize::try_from(
                                    self.egress.max_egress_bytes.saturating_sub(used),
                                )
                                .unwrap_or(usize::MAX)
                            };
                            if ceiling_rem == 0 {
                                self.egress_ceiling_exceeded = true;
                                self.metrics.inc_blocked_conn();
                                self.sockets.get_mut::<TcpSocket>(handle).abort();
                                Self::deregister_session_host(&mut self.poller, sess);
                                sess.pending_to_host.clear();
                                return;
                            }
                            let pacer_avail = self.egress_pacer.available_at(now);
                            if pacer_avail == 0 {
                                self.egress_throttled = true;
                                self.timed_tcp_sessions.insert(ev.token);
                                break;
                            }
                            pacer_avail.min(ceiling_rem)
                        } else {
                            usize::MAX
                        };
                        let (a, _) = sess.pending_to_host.as_slices();
                        let chunk = &a[..a.len().min(write_limit)];
                        match stream.write(chunk) {
                            Ok(0) => {
                                self.sockets.get_mut::<TcpSocket>(handle).abort();
                                Self::deregister_session_host(&mut self.poller, sess);
                                sess.pending_to_host.clear();
                                return;
                            }
                            Ok(n) => {
                                self.metrics.record_tx(sess.traffic_class, n as u64);
                                if is_public {
                                    self.egress_pacer.consume_at(n, now);
                                }
                                sess.pending_to_host.drain(..n);
                            }
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                            Err(_) => {
                                self.sockets.get_mut::<TcpSocket>(handle).abort();
                                Self::deregister_session_host(&mut self.poller, sess);
                                sess.pending_to_host.clear();
                                return;
                            }
                        }
                    }
                }
            }
        }
        if let Some(tok) = remove_token {
            self.remove_tcp_session(tok);
        }
        if let Some((tok, syn_frame)) = feed_syn {
            self.phy.ingress.push_back(syn_frame);
            let now = self.now_smol();
            self.iface.poll(now, &mut self.phy, &mut self.sockets);
            let still_listen = self.tcp_sessions.get(&tok).is_some_and(|s| {
                s.handle
                    .is_some_and(|h| self.sockets.get::<TcpSocket>(h).state() == State::Listen)
            });
            if still_listen {
                if let Some(h) = self.tcp_sessions.get(&tok).and_then(|s| s.handle) {
                    self.sockets.get_mut::<TcpSocket>(h).abort();
                }
                self.remove_tcp_session(tok);
            }
        }
        if let Some((src_ip, src_port, dst_ip, dst_port, seq_num, ack_num)) = rst_target {
            self.emit_tcp_rst_frame(
                ROUTER_MAC,
                self.guest_mac,
                src_ip,
                src_port,
                dst_ip,
                dst_port,
                seq_num,
                ack_num,
            );
        }
    }

    fn pump_tcp_sessions(&mut self) {
        let now = StdInstant::now();
        let ceiling_sweep = self.egress.max_egress_bytes > 0
            && self.egress_ceiling_exceeded
            && !self.egress_ceiling_swept;
        let housekeeping_sweep = !self.tcp_sessions.is_empty()
            && now.saturating_duration_since(self.last_tcp_housekeeping)
                >= TCP_HOUSEKEEPING_INTERVAL;
        let do_full_sweep = ceiling_sweep || housekeeping_sweep;

        let mut tokens = std::mem::take(&mut self.tcp_pump_tokens);
        tokens.clear();
        if do_full_sweep {
            tokens.extend(self.tcp_sessions.keys().copied());
            self.dirty_tcp_sessions.clear();
            self.last_tcp_housekeeping = now;
            if ceiling_sweep {
                self.egress_ceiling_swept = true;
            }
        } else {
            if self.dirty_tcp_sessions.is_empty() && self.timed_tcp_sessions.is_empty() {
                self.tcp_pump_tokens = tokens;
                return;
            }
            for &tok in &self.timed_tcp_sessions {
                self.dirty_tcp_sessions.insert(tok);
            }
            tokens.extend(self.dirty_tcp_sessions.drain());
        }

        let mut dead = Vec::new();
        let mut rst_targets: Vec<(Ipv4Addr, u16, Ipv4Addr, u16, i32, Option<i32>)> = Vec::new();
        let mut rx_buf = std::mem::take(&mut self.tcp_rx_buf);
        if rx_buf.len() != TCP_RX_SCRATCH_BYTES {
            rx_buf.resize(TCP_RX_SCRATCH_BYTES, 0);
        }
        self.egress_throttled = false;
        self.ingress_throttled = false;
        let prev_ceiling_exceeded = self.egress_ceiling_exceeded;

        for &token in &tokens {
            let host_fds_full = self.active_host_fds() >= self.limits.fd_budget;
            let Some(sess) = self.tcp_sessions.get_mut(&token) else {
                self.timed_tcp_sessions.remove(&token);
                continue;
            };
            #[cfg(test)]
            {
                self.tcp_pump_visits += 1;
            }
            let mut sess_throttled = false;
            let is_public = sess.traffic_class == TrafficClass::OutboundPublic;

            if is_public && self.egress.max_egress_bytes > 0 && self.egress_ceiling_exceeded {
                if let Some((src_ip, src_port, dst_ip, dst_port)) = sess.outbound_tuple {
                    if let Some((_, rst_ack)) = sess.pending_syn.take() {
                        rst_targets.push((dst_ip, dst_port, src_ip, src_port, 0, Some(rst_ack)));
                    } else if let Some(seq_num) = sess.last_guest_ack {
                        rst_targets.push((dst_ip, dst_port, src_ip, src_port, seq_num, None));
                    }
                }
                if let Some(h) = sess.handle {
                    self.sockets.get_mut::<TcpSocket>(h).abort();
                }
                dead.push(token);
                continue;
            }

            if sess.host_connecting {
                if let Some(h) = sess.handle {
                    if self.sockets.get::<TcpSocket>(h).state() == State::Closed {
                        dead.push(token);
                        continue;
                    }
                }
                if sess
                    .connecting_since
                    .is_some_and(|t| t.elapsed() >= self.connect_timeout)
                {
                    if let Some((src_ip, src_port, dst_ip, dst_port)) = sess.outbound_tuple {
                        if let Some((_, rst_ack)) = sess.pending_syn.take() {
                            rst_targets.push((
                                dst_ip,
                                dst_port,
                                src_ip,
                                src_port,
                                0,
                                Some(rst_ack),
                            ));
                        } else if let Some(seq_num) = sess.last_guest_ack {
                            rst_targets.push((dst_ip, dst_port, src_ip, src_port, seq_num, None));
                        }
                    }
                    if let Some(h) = sess.handle {
                        self.sockets.get_mut::<TcpSocket>(h).abort();
                    }
                    dead.push(token);
                } else {
                    self.timed_tcp_sessions.insert(token);
                }
                continue;
            }

            let Some(handle) = sess.handle else {
                dead.push(token);
                continue;
            };
            let sock = self.sockets.get_mut::<TcpSocket>(handle);
            let state = sock.state();

            if state == State::Listen {
                if sess
                    .listen_since
                    .is_none_or(|t| t.elapsed() >= TCP_LISTEN_TIMEOUT)
                {
                    sock.abort();
                    dead.push(token);
                } else {
                    self.timed_tcp_sessions.insert(token);
                }
                continue;
            }

            // Deferred-upstream L7 inspection for allow-domain= connections (TLS SNI / HTTP Host).
            if sess.l7_inspect.is_some() {
                if state == State::Closed {
                    dead.push(token);
                    continue;
                }
                type L7InspectAction =
                    Result<(Ipv4Addr, u16, Option<(Vec<u8>, HttpBodyFraming)>), bool>;
                let mut inspect_action: Option<L7InspectAction> = None;
                if let Some(ref mut insp) = sess.l7_inspect {
                    if insp.started_at.elapsed() >= TCP_INSPECT_TIMEOUT {
                        inspect_action = Some(Err(true));
                    } else {
                        while sock.can_recv() && insp.buf.len() < MAX_L7_INSPECT_BYTES {
                            let room = (MAX_L7_INSPECT_BYTES - insp.buf.len()).min(rx_buf.len());
                            let Ok(n) = sock.recv_slice(&mut rx_buf[..room]) else {
                                break;
                            };
                            if n == 0 {
                                break;
                            }
                            insp.buf.extend_from_slice(&rx_buf[..n]);
                        }
                        if is_plaintext_http_l7(insp.target_port, &insp.buf) {
                            match inspect_http_request_with_framing(&insp.buf, insp.target_port) {
                                HttpInspectOutcome::NeedMore => {
                                    let guest_done = matches!(
                                        sock.state(),
                                        State::CloseWait
                                            | State::LastAck
                                            | State::Closing
                                            | State::TimeWait
                                            | State::Closed
                                    );
                                    if insp.buf.len() >= MAX_L7_INSPECT_BYTES || guest_done {
                                        inspect_action = Some(Err(true));
                                    }
                                }
                                HttpInspectOutcome::Deny => {
                                    inspect_action = Some(Err(true));
                                }
                                HttpInspectOutcome::Allow {
                                    host: hostname,
                                    rewritten,
                                    framing,
                                } => {
                                    let allowed = self.egress.matches_allow_domain(&hostname)
                                        && self
                                            .domain_ip_cache
                                            .allows_ip_for_host(insp.target_ip, &hostname, now)
                                        && !host_fds_full
                                        && !(is_public
                                            && self.egress.max_egress_bytes > 0
                                            && (self.egress_ceiling_exceeded
                                                || self
                                                    .metrics
                                                    .tx_bytes_public
                                                    .load(Ordering::Relaxed)
                                                    >= self.egress.max_egress_bytes));
                                    if allowed {
                                        inspect_action = Some(Ok((
                                            insp.target_ip,
                                            insp.target_port,
                                            Some((rewritten, framing)),
                                        )));
                                    } else {
                                        inspect_action = Some(Err(true));
                                    }
                                }
                            }
                        } else {
                            match inspect_l7_initial_stream(insp.target_port, &insp.buf) {
                                L7InspectDecision::NeedMore => {
                                    let guest_done = matches!(
                                        sock.state(),
                                        State::CloseWait
                                            | State::LastAck
                                            | State::Closing
                                            | State::TimeWait
                                            | State::Closed
                                    );
                                    if insp.buf.len() >= MAX_L7_INSPECT_BYTES || guest_done {
                                        inspect_action = Some(Err(true));
                                    }
                                }
                                L7InspectDecision::Deny => {
                                    inspect_action = Some(Err(true));
                                }
                                L7InspectDecision::Allow(hostname) => {
                                    let allowed = self.egress.matches_allow_domain(&hostname)
                                        && self
                                            .domain_ip_cache
                                            .allows_ip_for_host(insp.target_ip, &hostname, now)
                                        && !host_fds_full
                                        && !(is_public
                                            && self.egress.max_egress_bytes > 0
                                            && (self.egress_ceiling_exceeded
                                                || self
                                                    .metrics
                                                    .tx_bytes_public
                                                    .load(Ordering::Relaxed)
                                                    >= self.egress.max_egress_bytes));
                                    if allowed {
                                        inspect_action =
                                            Some(Ok((insp.target_ip, insp.target_port, None)));
                                    } else {
                                        inspect_action = Some(Err(true));
                                    }
                                }
                            }
                        }
                    }
                }
                match inspect_action {
                    None => {
                        self.timed_tcp_sessions.insert(token);
                        continue;
                    }
                    Some(Err(count_blocked)) => {
                        if count_blocked {
                            self.metrics.inc_blocked_conn();
                        }
                        if let (Some((src_ip, src_port, dst_ip, dst_port)), Some(seq_num)) =
                            (sess.outbound_tuple, sess.last_guest_ack)
                        {
                            rst_targets.push((dst_ip, dst_port, src_ip, src_port, seq_num, None));
                        }
                        sock.abort();
                        dead.push(token);
                        continue;
                    }
                    Some(Ok((target_ip, target_port, http_override))) => {
                        let insp = sess.l7_inspect.take().unwrap();
                        if let Some((rewritten, framing)) = http_override {
                            sess.pending_to_host.extend(rewritten);
                            sess.http_body_gate = Some(framing);
                        } else {
                            sess.pending_to_host.extend(insp.buf);
                        }
                        #[cfg(test)]
                        let (dial_ip, dial_port) =
                            if let Some(&mapped) = self.test_connect_overrides.get(&target_ip) {
                                (*mapped.ip(), mapped.port())
                            } else {
                                (target_ip, target_port)
                            };
                        #[cfg(not(test))]
                        let (dial_ip, dial_port) = (target_ip, target_port);
                        match connect_nonblocking_tcp(dial_ip, dial_port) {
                            Ok((stream, connecting)) => {
                                let fd = stream.as_raw_fd();
                                let interest = if connecting {
                                    EV_WRITE
                                } else {
                                    EV_READ | EV_WRITE
                                };
                                if self.poller.register(fd, sess.token, interest).is_err() {
                                    if let (
                                        Some((src_ip, src_port, dst_ip, dst_port)),
                                        Some(seq_num),
                                    ) = (sess.outbound_tuple, sess.last_guest_ack)
                                    {
                                        rst_targets.push((
                                            dst_ip, dst_port, src_ip, src_port, seq_num, None,
                                        ));
                                    }
                                    sock.abort();
                                    dead.push(token);
                                    continue;
                                }
                                sess.host = Some(HostStream::Tcp(stream));
                                sess.host_fd = fd;
                                sess.poller_interest = interest;
                                sess.host_readable = !connecting;
                                sess.host_connecting = connecting;
                                sess.connecting_since = if connecting { Some(now) } else { None };
                                if connecting {
                                    self.timed_tcp_sessions.insert(token);
                                    continue;
                                }
                            }
                            Err(_) => {
                                if let (
                                    Some((src_ip, src_port, dst_ip, dst_port)),
                                    Some(seq_num),
                                ) = (sess.outbound_tuple, sess.last_guest_ack)
                                {
                                    rst_targets.push((
                                        dst_ip, dst_port, src_ip, src_port, seq_num, None,
                                    ));
                                }
                                sock.abort();
                                dead.push(token);
                                continue;
                            }
                        }
                    }
                }
            }

            if state == State::Closed {
                if sess.host.is_some()
                    && !sess.dns_query_inspect
                    && sess.l7_inspect.is_none()
                    && sock.can_recv()
                {
                    let mut http_violation = false;
                    while let Ok(n) = sock.recv_slice(&mut rx_buf) {
                        if n == 0 {
                            break;
                        }
                        if let Some(ref mut gate) = sess.http_body_gate {
                            if gate.consume(&rx_buf[..n]).is_err() {
                                http_violation = true;
                                break;
                            }
                        }
                        sess.pending_to_host.extend(&rx_buf[..n]);
                    }
                    if http_violation {
                        self.metrics.inc_blocked_conn();
                        sess.pending_to_host.clear();
                        sock.abort();
                        dead.push(token);
                        continue;
                    }
                }
                if let Some(ref mut stream) = sess.host {
                    let mut failed = false;
                    let mut throttled = false;
                    while !sess.pending_to_host.is_empty() {
                        let limit = if is_public {
                            let ceiling_rem = if self.egress.max_egress_bytes == 0 {
                                usize::MAX
                            } else if self.egress_ceiling_exceeded {
                                0
                            } else {
                                let used = self.metrics.tx_bytes_public.load(Ordering::Relaxed);
                                usize::try_from(
                                    self.egress.max_egress_bytes.saturating_sub(used),
                                )
                                .unwrap_or(usize::MAX)
                            };
                            if ceiling_rem == 0 {
                                self.egress_ceiling_exceeded = true;
                                failed = true;
                                break;
                            }
                            let avail = self.egress_pacer.available_at(now);
                            if avail == 0 {
                                self.egress_throttled = true;
                                throttled = true;
                                break;
                            }
                            avail.min(ceiling_rem)
                        } else {
                            usize::MAX
                        };
                        let (a, _) = sess.pending_to_host.as_slices();
                        let chunk = &a[..a.len().min(limit)];
                        match stream.write(chunk) {
                            Ok(0) => {
                                failed = true;
                                break;
                            }
                            Ok(n) => {
                                self.metrics.record_tx(sess.traffic_class, n as u64);
                                if is_public {
                                    self.egress_pacer.consume_at(n, now);
                                }
                                sess.pending_to_host.drain(..n);
                            }
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                            Err(_) => {
                                failed = true;
                                break;
                            }
                        }
                    }
                    if !failed && !sess.pending_to_host.is_empty() {
                        let since = *sess.closing_drain_since.get_or_insert_with(StdInstant::now);
                        if since.elapsed() < TCP_CLOSE_DRAIN_TIMEOUT {
                            let interest = if throttled { 0 } else { EV_WRITE };
                            Self::set_session_interest(&mut self.poller, sess, interest);
                            self.timed_tcp_sessions.insert(token);
                            continue;
                        }
                    }
                }
                dead.push(token);
                continue;
            }

            // TCP/53 outgoing query inspection when allow-domain= is configured:
            // frame 2-byte length-prefixed DNS queries from guest, refusing disallowed QNAMEs
            // locally without ever forwarding them to upstream DNS.
            if sess.dns_query_inspect {
                let mut malformed = false;
                while sock.can_recv()
                    && sess.pending_to_host.len() < TCP_DNS_QUERY_OVERHEAD_BYTES
                    && sess.dns_tx_buf.len() < TCP_DNS_QUERY_OVERHEAD_BYTES
                {
                    let room = TCP_DNS_QUERY_OVERHEAD_BYTES
                        .saturating_sub(sess.dns_query_rx_buf.len());
                    if room == 0 {
                        malformed = true;
                        break;
                    }
                    let want = room.min(rx_buf.len());
                    let Ok(n) = sock.recv_slice(&mut rx_buf[..want]) else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    sess.dns_query_rx_buf.extend_from_slice(&rx_buf[..n]);
                    while sess.dns_query_rx_buf.len() >= 2 {
                        let qlen = u16::from_be_bytes([
                            sess.dns_query_rx_buf[0],
                            sess.dns_query_rx_buf[1],
                        ]) as usize;
                        if qlen == 0 {
                            malformed = true;
                            break;
                        }
                        if sess.dns_query_rx_buf.len() < 2 + qlen {
                            break;
                        }
                        match filter_dns_query(
                            &sess.dns_query_rx_buf[2..2 + qlen],
                            &self.egress,
                        ) {
                            DnsFilterDecision::Allow => {
                                sess.pending_dns
                                    .record_packet(&sess.dns_query_rx_buf[2..2 + qlen], now);
                                sess.pending_to_host
                                    .extend(&sess.dns_query_rx_buf[..2 + qlen]);
                            }
                            DnsFilterDecision::Refuse(refused) => {
                                self.metrics.inc_dns_refused();
                                if refused.len() > u16::MAX as usize {
                                    malformed = true;
                                    break;
                                }
                                let len_be = (refused.len() as u16).to_be_bytes();
                                sess.dns_tx_buf.extend(len_be);
                                sess.dns_tx_buf.extend(&refused);
                            }
                            DnsFilterDecision::Drop => {
                                self.metrics.inc_dns_refused();
                                malformed = true;
                                break;
                            }
                        }
                        sess.dns_query_rx_buf.drain(..2 + qlen);
                    }
                    if malformed {
                        break;
                    }
                }
                if malformed {
                    sock.abort();
                    dead.push(token);
                    continue;
                }
            }

            if !sess.pending_to_host.is_empty() {
                if let Some(ref mut stream) = sess.host {
                    let mut failed = false;
                    while !sess.pending_to_host.is_empty() {
                        let limit = if is_public {
                            let ceiling_rem = if self.egress.max_egress_bytes == 0 {
                                usize::MAX
                            } else if self.egress_ceiling_exceeded {
                                0
                            } else {
                                let used = self.metrics.tx_bytes_public.load(Ordering::Relaxed);
                                usize::try_from(
                                    self.egress.max_egress_bytes.saturating_sub(used),
                                )
                                .unwrap_or(usize::MAX)
                            };
                            if ceiling_rem == 0 {
                                self.egress_ceiling_exceeded = true;
                                self.metrics.inc_blocked_conn();
                                if let (Some((src_ip, src_port, dst_ip, dst_port)), Some(seq_num)) =
                                    (sess.outbound_tuple, sess.last_guest_ack)
                                {
                                    rst_targets.push((
                                        dst_ip, dst_port, src_ip, src_port, seq_num, None,
                                    ));
                                }
                                failed = true;
                                break;
                            }
                            let avail = self.egress_pacer.available_at(now);
                            if avail == 0 {
                                self.egress_throttled = true;
                                sess_throttled = true;
                                break;
                            }
                            avail.min(ceiling_rem)
                        } else {
                            usize::MAX
                        };
                        let (a, _) = sess.pending_to_host.as_slices();
                        let chunk = &a[..a.len().min(limit)];
                        match stream.write(chunk) {
                            Ok(0) => {
                                failed = true;
                                break;
                            }
                            Ok(n) => {
                                self.metrics.record_tx(sess.traffic_class, n as u64);
                                if is_public {
                                    self.egress_pacer.consume_at(n, now);
                                }
                                sess.pending_to_host.drain(..n);
                            }
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                            Err(_) => {
                                failed = true;
                                break;
                            }
                        }
                    }
                    if failed {
                        sock.abort();
                        dead.push(token);
                        continue;
                    }
                }
            }

            if sess.pending_to_host.is_empty() && !sess.dns_query_inspect {
                while sock.can_recv() {
                    let limit = if is_public {
                        let ceiling_rem = if self.egress.max_egress_bytes == 0 {
                            usize::MAX
                        } else if self.egress_ceiling_exceeded {
                            0
                        } else {
                            let used = self.metrics.tx_bytes_public.load(Ordering::Relaxed);
                            usize::try_from(self.egress.max_egress_bytes.saturating_sub(used))
                                .unwrap_or(usize::MAX)
                        };
                        if ceiling_rem == 0 {
                            self.egress_ceiling_exceeded = true;
                            self.metrics.inc_blocked_conn();
                            if let (Some((src_ip, src_port, dst_ip, dst_port)), Some(seq_num)) =
                                (sess.outbound_tuple, sess.last_guest_ack)
                            {
                                rst_targets.push((
                                    dst_ip, dst_port, src_ip, src_port, seq_num, None,
                                ));
                            }
                            sock.abort();
                            dead.push(token);
                            break;
                        }
                        let avail = self.egress_pacer.available_at(now);
                        if avail == 0 {
                            self.egress_throttled = true;
                            sess_throttled = true;
                            break;
                        }
                        avail.min(ceiling_rem)
                    } else {
                        usize::MAX
                    };
                    let Some(stream) = sess.host.as_mut() else {
                        break;
                    };
                    let want = rx_buf.len().min(limit);
                    let Ok(n) = sock.recv_slice(&mut rx_buf[..want]) else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    if let Some(ref mut gate) = sess.http_body_gate {
                        if gate.consume(&rx_buf[..n]).is_err() {
                            self.metrics.inc_blocked_conn();
                            if let (Some((src_ip, src_port, dst_ip, dst_port)), Some(seq_num)) =
                                (sess.outbound_tuple, sess.last_guest_ack)
                            {
                                rst_targets.push((
                                    dst_ip, dst_port, src_ip, src_port, seq_num, None,
                                ));
                            }
                            sock.abort();
                            dead.push(token);
                            break;
                        }
                    }
                    let mut written = 0usize;
                    let mut failed = false;
                    while written < n {
                        match stream.write(&rx_buf[written..n]) {
                            Ok(0) => {
                                failed = true;
                                break;
                            }
                            Ok(w) => {
                                self.metrics.record_tx(sess.traffic_class, w as u64);
                                if is_public {
                                    self.egress_pacer.consume_at(w, now);
                                }
                                written += w;
                            }
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                sess.pending_to_host.extend(&rx_buf[written..n]);
                                break;
                            }
                            Err(_) => {
                                failed = true;
                                break;
                            }
                        }
                    }
                    if failed {
                        sock.abort();
                        dead.push(token);
                        break;
                    }
                    if !sess.pending_to_host.is_empty() {
                        break;
                    }
                }
            }
            if dead.last() == Some(&token) {
                continue;
            }

            if !sess.guest_eof
                && sess.pending_to_host.is_empty()
                && sess.dns_query_rx_buf.is_empty()
                && !sock.can_recv()
                && matches!(
                    sock.state(),
                    State::CloseWait | State::LastAck | State::Closing | State::TimeWait
                )
            {
                if let Some(ref stream) = sess.host {
                    let _ = stream.shutdown(Shutdown::Write);
                }
                sess.guest_eof = true;
            }

            if sess.dns_inspect && !sess.dns_tx_buf.is_empty() && sock.can_send() {
                while !sess.dns_tx_buf.is_empty() {
                    let avail = sock.send_capacity().saturating_sub(sock.send_queue());
                    if avail == 0 {
                        break;
                    }
                    let (a, _) = sess.dns_tx_buf.as_slices();
                    let take = a.len().min(avail);
                    if sock.send_slice(&a[..take]).is_err() {
                        sock.abort();
                        dead.push(token);
                        break;
                    }
                    sess.dns_tx_buf.drain(..take);
                }
            }
            if dead.last() == Some(&token) {
                continue;
            }

            if !sess.host_eof {
                if let Some(ref mut stream) = sess.host {
                    if state == State::SynSent {
                        if !sess.syn_sent_has_data && sess.host_readable {
                            let mut peek = [0u8; 1];
                            loop {
                                match stream.peek(&mut peek) {
                                    Ok(0) => {
                                        sock.abort();
                                        dead.push(token);
                                        break;
                                    }
                                    Ok(_) => {
                                        sess.syn_sent_has_data = true;
                                        break;
                                    }
                                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                        sess.host_readable = false;
                                        break;
                                    }
                                    Err(_) => {
                                        sock.abort();
                                        dead.push(token);
                                        break;
                                    }
                                }
                            }
                        }
                    } else if sess.dns_inspect && sock.can_send() {
                        if sess.syn_sent_has_data {
                            sess.syn_sent_has_data = false;
                            sess.host_readable = true;
                        }
                        // Drain at most one decoded DNS frame at a time into dns_tx_buf so
                        // per-session buffering never exceeds TCP_DNS_INSPECT_OVERHEAD_BYTES.
                        while sess.dns_tx_buf.is_empty() {
                            let mut processed_buffered = false;
                            let mut malformed = false;
                            if sess.dns_rx_buf.len() >= 2 {
                                let msg_len = u16::from_be_bytes([
                                    sess.dns_rx_buf[0],
                                    sess.dns_rx_buf[1],
                                ]) as usize;
                                if msg_len == 0 {
                                    malformed = true;
                                } else if sess.dns_rx_buf.len() >= 2 + msg_len {
                                    processed_buffered = true;
                                    let reply_slice = &sess.dns_rx_buf[2..2 + msg_len];
                                    let matched_query =
                                        sess.pending_dns.consume_reply_match(reply_slice, now);
                                    let outcome = process_dns_reply(reply_slice, &self.egress);
                                    match outcome {
                                        DnsReplyOutcome::Allow(resolved) => {
                                            if matched_query {
                                                for entry in resolved {
                                                    self.domain_ip_cache.record(
                                                        entry.ip,
                                                        &entry.domain,
                                                        entry.ttl_secs,
                                                        now,
                                                    );
                                                }
                                            }
                                            sess.dns_tx_buf
                                                .extend(&sess.dns_rx_buf[..2 + msg_len]);
                                        }
                                        DnsReplyOutcome::Rewrite { packet, resolved } => {
                                            if matched_query {
                                                for entry in resolved {
                                                    self.domain_ip_cache.record(
                                                        entry.ip,
                                                        &entry.domain,
                                                        entry.ttl_secs,
                                                        now,
                                                    );
                                                }
                                            }
                                            if packet.len() > u16::MAX as usize {
                                                malformed = true;
                                            } else {
                                                let len_be = (packet.len() as u16).to_be_bytes();
                                                sess.dns_tx_buf.extend(len_be);
                                                sess.dns_tx_buf.extend(&packet);
                                            }
                                        }
                                        DnsReplyOutcome::Refuse(refused) => {
                                            self.metrics.inc_dns_refused();
                                            if refused.len() > u16::MAX as usize {
                                                malformed = true;
                                            } else {
                                                let len_be = (refused.len() as u16).to_be_bytes();
                                                sess.dns_tx_buf.extend(len_be);
                                                sess.dns_tx_buf.extend(&refused);
                                            }
                                        }
                                        DnsReplyOutcome::Drop => {
                                            self.metrics.inc_dns_refused();
                                            malformed = true;
                                        }
                                    }
                                    if !malformed {
                                        sess.dns_rx_buf.drain(..2 + msg_len);
                                    }
                                }
                            }
                            if malformed {
                                sock.abort();
                                dead.push(token);
                                break;
                            }
                            if !processed_buffered {
                                if !sess.host_readable {
                                    break;
                                }
                                let ingress_limit = if is_public {
                                    let avail = self.ingress_pacer.available_at(now);
                                    if avail == 0 {
                                        self.ingress_throttled = true;
                                        sess_throttled = true;
                                        break;
                                    }
                                    avail
                                } else {
                                    usize::MAX
                                };
                                let rx_room = (MAX_TCP_DNS_MSG_LEN + 2)
                                    .saturating_sub(sess.dns_rx_buf.len());
                                if rx_room == 0 {
                                    sock.abort();
                                    dead.push(token);
                                    break;
                                }
                                let want = rx_room.min(rx_buf.len()).min(ingress_limit);
                                match stream.read(&mut rx_buf[..want]) {
                                    Ok(0) => {
                                        sess.host_eof = true;
                                        sess.host_readable = false;
                                        sess.dns_rx_buf.clear();
                                        break;
                                    }
                                    Ok(n) => {
                                        self.metrics.record_rx(sess.traffic_class, n as u64);
                                        if is_public {
                                            self.ingress_pacer.consume_at(n, now);
                                        }
                                        sess.dns_rx_buf.extend_from_slice(&rx_buf[..n]);
                                        continue;
                                    }
                                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                        sess.host_readable = false;
                                        break;
                                    }
                                    Err(_) => {
                                        sock.abort();
                                        dead.push(token);
                                        break;
                                    }
                                }
                            }
                            while !sess.dns_tx_buf.is_empty() {
                                let avail = sock.send_capacity().saturating_sub(sock.send_queue());
                                if avail == 0 {
                                    break;
                                }
                                let (a, _) = sess.dns_tx_buf.as_slices();
                                let take = a.len().min(avail);
                                if sock.send_slice(&a[..take]).is_err() {
                                    sock.abort();
                                    dead.push(token);
                                    break;
                                }
                                sess.dns_tx_buf.drain(..take);
                            }
                            if dead.last() == Some(&token) {
                                break;
                            }
                        }
                    } else if sock.can_send() {
                        if sess.syn_sent_has_data {
                            sess.syn_sent_has_data = false;
                            sess.host_readable = true;
                        }
                        if sess.host_readable {
                            loop {
                                let avail = sock.send_capacity().saturating_sub(sock.send_queue());
                                if avail == 0 {
                                    break;
                                }
                                let ingress_limit = if is_public {
                                    let pacer_avail = self.ingress_pacer.available_at(now);
                                    if pacer_avail == 0 {
                                        self.ingress_throttled = true;
                                        sess_throttled = true;
                                        break;
                                    }
                                    pacer_avail
                                } else {
                                    usize::MAX
                                };
                                let want = avail.min(rx_buf.len()).min(ingress_limit);
                                match stream.read(&mut rx_buf[..want]) {
                                    Ok(0) => {
                                        sess.host_eof = true;
                                        sess.host_readable = false;
                                        break;
                                    }
                                    Ok(n) => {
                                        self.metrics.record_rx(sess.traffic_class, n as u64);
                                        if is_public {
                                            self.ingress_pacer.consume_at(n, now);
                                        }
                                        if sock.send_slice(&rx_buf[..n]).is_err() {
                                            sock.abort();
                                            dead.push(token);
                                            break;
                                        }
                                    }
                                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                        sess.host_readable = false;
                                        break;
                                    }
                                    Err(_) => {
                                        sock.abort();
                                        dead.push(token);
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if dead.last() == Some(&token) {
                continue;
            }

            // Wait for `send_queue() == 0` before closing: smoltcp 0.14 returns early
            // on zero-ack-len segments in `State::LastAck` before updating `remote_win_len`,
            // which would drop guest zero-window updates if queued data remained.
            if sess.host_eof
                && sess.dns_tx_buf.is_empty()
                && sock.send_queue() == 0
                && matches!(sock.state(), State::Established | State::CloseWait)
            {
                sock.close();
            }

            if sess.host.is_some() {
                let ingress_paused = is_public
                    && self.ingress_pacer.is_enabled()
                    && self.ingress_pacer.available_at(now) == 0;
                let egress_paused = is_public
                    && self.egress_pacer.is_enabled()
                    && self.egress_pacer.available_at(now) == 0;
                let can_read_data = if sess.dns_inspect {
                    sock.can_send() && sess.dns_tx_buf.is_empty()
                } else {
                    sock.can_send() && sock.send_capacity() > sock.send_queue()
                };
                let want_read = !sess.host_eof
                    && !ingress_paused
                    && ((sock.state() == State::SynSent && !sess.syn_sent_has_data)
                        || can_read_data);
                let want_write = !sess.pending_to_host.is_empty() && !egress_paused;
                let interest = (if want_read { EV_READ } else { 0 })
                    | (if want_write { EV_WRITE } else { 0 });
                Self::set_session_interest(&mut self.poller, sess, interest);
            }

            if sess.host_eof
                && sess.guest_eof
                && sess.pending_to_host.is_empty()
                && sess.dns_tx_buf.is_empty()
            {
                Self::deregister_session_host(&mut self.poller, sess);
                if sock.state() == State::TimeWait {
                    let since = *sess.time_wait_since.get_or_insert_with(StdInstant::now);
                    if since.elapsed() >= Duration::from_secs(2) {
                        sock.abort();
                        dead.push(token);
                        continue;
                    }
                }
            }

            let cur_state = sock.state();
            let pending_host_close = sess.host_eof
                && sess.dns_tx_buf.is_empty()
                && matches!(cur_state, State::Established | State::CloseWait);
            let keep_timed = sess_throttled
                || pending_host_close
                || matches!(
                    cur_state,
                    State::Listen | State::Closed | State::TimeWait | State::SynSent
                )
                || (sess.dns_inspect
                    && sock.can_send()
                    && (!sess.dns_tx_buf.is_empty() || sess.dns_rx_buf.len() >= 2));
            if keep_timed {
                self.timed_tcp_sessions.insert(token);
            } else {
                self.timed_tcp_sessions.remove(&token);
            }
        }

        self.tcp_rx_buf = rx_buf;
        self.tcp_pump_tokens = tokens;

        // If the cumulative public egress byte ceiling tripped mid-pass, terminate any
        // remaining active public egress sessions on this tick as well.
        if !prev_ceiling_exceeded && self.egress_ceiling_exceeded && self.egress.max_egress_bytes > 0
        {
            self.egress_ceiling_swept = true;
            for (&tok, sess) in self.tcp_sessions.iter_mut() {
                if sess.traffic_class == TrafficClass::OutboundPublic && !dead.contains(&tok) {
                    if let Some((src_ip, src_port, dst_ip, dst_port)) = sess.outbound_tuple {
                        if let Some((_, rst_ack)) = sess.pending_syn.take() {
                            rst_targets.push((
                                dst_ip,
                                dst_port,
                                src_ip,
                                src_port,
                                0,
                                Some(rst_ack),
                            ));
                        } else if let Some(seq_num) = sess.last_guest_ack {
                            rst_targets.push((dst_ip, dst_port, src_ip, src_port, seq_num, None));
                        }
                    }
                    if let Some(h) = sess.handle {
                        self.sockets.get_mut::<TcpSocket>(h).abort();
                    }
                    dead.push(tok);
                }
            }
        }

        for token in dead {
            self.remove_tcp_session(token);
        }
        for (src_ip, src_port, dst_ip, dst_port, seq_num, ack_num) in rst_targets {
            self.emit_tcp_rst_frame(
                ROUTER_MAC,
                self.guest_mac,
                src_ip,
                src_port,
                dst_ip,
                dst_port,
                seq_num,
                ack_num,
            );
        }
    }

    fn recv_udp_forward(&mut self, fwd_idx: usize) {
        let Some(spec) = self.udp_forwards.get(fwd_idx).map(|f| f.spec.clone()) else {
            return;
        };
        let traffic_class = classify_inbound_forward(&spec);
        let mut buf = [0u8; 2048];
        for _ in 0..MAX_UDP_RECV_TICK {
            let res = self.udp_forwards[fwd_idx].socket.recv_from(&mut buf);
            let (n, peer) = match res {
                Ok((n, std::net::SocketAddr::V4(v4))) => (n, v4),
                Ok(_) => continue,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            };
            self.metrics.record_rx(traffic_class, n as u64);
            let ephem = if let Some(&port) = self.udp_inbound_by_peer.get(&(fwd_idx, peer)) {
                if let Some(sess) = self.udp_inbound_by_ephem.get_mut(&port) {
                    sess.last_active = StdInstant::now();
                }
                port
            } else {
                if self.udp_inbound_by_ephem.len() >= self.limits.max_udp {
                    self.evict_oldest_inbound_udp();
                }
                let Some(port) = self.alloc_ephemeral_port() else {
                    continue;
                };
                self.udp_inbound_by_ephem.insert(
                    port,
                    UdpInboundSession {
                        fwd_idx,
                        host_peer: peer,
                        guest_ip: spec.guest_ip,
                        guest_port: spec.guest_port,
                        traffic_class,
                        last_active: StdInstant::now(),
                    },
                );
                self.udp_inbound_by_peer.insert((fwd_idx, peer), port);
                self.sync_active_udp();
                port
            };
            self.emit_udp_frame(GATEWAY_IP, ephem, spec.guest_ip, spec.guest_port, &buf[..n]);
        }
    }

    fn handle_guest_udp(
        &mut self,
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        payload: &[u8],
    ) {
        if src_port == 68 && dst_port == 67 {
            let omit_dns =
                self.net_unix.is_none() && (self.egress.denies_all() || self.dns_upstreams.is_empty());
            if let Some((reply_dst_ip, reply_dst_mac, reply)) = build_dhcp_reply(payload, omit_dns) {
                self.emit_udp_frame_to(
                    GATEWAY_IP,
                    67,
                    reply_dst_ip,
                    68,
                    reply_dst_mac,
                    &reply,
                );
            }
            return;
        }

        if dst_ip == GATEWAY_IP {
            if let Some(sess) = self.udp_inbound_by_ephem.get_mut(&dst_port) {
                if sess.guest_ip == src_ip && sess.guest_port == src_port {
                    sess.last_active = StdInstant::now();
                    let fwd_idx = sess.fwd_idx;
                    let peer = sess.host_peer;
                    let traffic_class = sess.traffic_class;
                    if let Some(fwd) = self.udp_forwards.get(fwd_idx) {
                        loop {
                            match fwd.socket.send_to(payload, peer) {
                                Ok(n) => {
                                    self.metrics.record_tx(traffic_class, n as u64);
                                    break;
                                }
                                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                                _ => break,
                            }
                        }
                    }
                }
            }
            return;
        }

        if src_ip.is_unspecified() {
            return;
        }
        if self.net_unix.is_some() {
            if dst_ip == DNS_IP && dst_port == 53 {
                self.lookup_unix(src_ip, src_port, payload);
            }
            return;
        }
        if self.egress.denies_all() {
            self.metrics.inc_blocked_conn();
            return;
        }

        let is_virtual_dns = dst_ip == DNS_IP && dst_port == 53;
        let is_dns = is_virtual_dns
            || (dst_port == 53
                && self.egress.has_domain_allowlist()
                && self.egress.allows_direct_ipv4(dst_ip));

        if is_dns && self.egress.has_domain_allowlist() {
            match filter_dns_query(payload, &self.egress) {
                DnsFilterDecision::Allow => {}
                DnsFilterDecision::Refuse(refused) => {
                    self.metrics.inc_dns_refused();
                    self.emit_udp_frame(dst_ip, dst_port, src_ip, src_port, &refused);
                    return;
                }
                DnsFilterDecision::Drop => {
                    self.metrics.inc_dns_refused();
                    return;
                }
            }
        }

        let targets: Vec<SocketAddrV4> = if is_virtual_dns {
            if self.egress.is_port_denied(53) {
                self.metrics.inc_blocked_conn();
                return;
            }
            self.dns_upstreams
                .iter()
                .map(|&ip| SocketAddrV4::new(ip, 53))
                .collect()
        } else {
            if !self.egress.allows_direct_ipv4(dst_ip) {
                self.metrics.inc_blocked_conn();
                return;
            }
            if !self.egress.is_internal_ipv4(dst_ip) && self.egress.is_port_denied(dst_port) {
                self.metrics.inc_blocked_conn();
                return;
            }
            vec![SocketAddrV4::new(dst_ip, dst_port)]
        };
        if targets.is_empty() {
            self.metrics.inc_blocked_conn();
            return;
        }

        let now = StdInstant::now();
        let key = (src_ip, src_port, dst_ip, dst_port);
        if let Some(&tok) = self.udp_outbound_by_key.get(&key) {
            if let Some(sess) = self.udp_outbound_by_token.get_mut(&tok) {
                let is_public = sess.traffic_class == TrafficClass::OutboundPublic;
                if is_public {
                    if self.egress.max_egress_bytes > 0 {
                        let used = self.metrics.tx_bytes_public.load(Ordering::Relaxed);
                        if self.egress_ceiling_exceeded
                            || used.saturating_add(payload.len() as u64)
                                > self.egress.max_egress_bytes
                        {
                            self.egress_ceiling_exceeded = true;
                            self.metrics.inc_blocked_conn();
                            return;
                        }
                    }
                    if !self.egress_pacer.try_consume_all_at(payload.len(), now) {
                        return;
                    }
                }
                sess.last_active = now;
                let sent_ok = loop {
                    match sess.socket.send(payload) {
                        Ok(n) => {
                            self.metrics.record_tx(sess.traffic_class, n as u64);
                            break true;
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break true,
                        Err(_) => break false,
                    }
                };
                if sent_ok {
                    if sess.is_dns {
                        sess.pending_dns.record_packet(payload, now);
                    }
                    return;
                }
            }
            if let Some(old) = self.udp_outbound_by_token.remove(&tok) {
                self.poller.deregister(old.socket.as_raw_fd());
            }
            self.udp_outbound_by_key.remove(&key);
            self.sync_active_udp();
        }

        if self.egress.max_active_conns > 0
            && self.active_outbound_conns() >= self.egress.max_active_conns
        {
            self.metrics.inc_blocked_conn();
            return;
        }
        if !self.conn_rate_limiter.try_acquire() {
            self.metrics.inc_blocked_conn();
            return;
        }

        for target_addr in targets {
            let traffic_class = self.classify_outbound_ip(*target_addr.ip());
            let is_public = traffic_class == TrafficClass::OutboundPublic;
            if is_public {
                if self.egress.max_egress_bytes > 0 {
                    let used = self.metrics.tx_bytes_public.load(Ordering::Relaxed);
                    if self.egress_ceiling_exceeded
                        || used.saturating_add(payload.len() as u64) > self.egress.max_egress_bytes
                    {
                        self.egress_ceiling_exceeded = true;
                        self.metrics.inc_blocked_conn();
                        return;
                    }
                }
                if !self.egress_pacer.try_consume_all_at(payload.len(), now) {
                    return;
                }
            }
            if self.udp_outbound_by_token.len() >= self.limits.max_udp
                || self.active_host_fds() >= self.limits.fd_budget
            {
                self.evict_oldest_outbound_udp();
                if self.active_host_fds() >= self.limits.fd_budget {
                    return;
                }
            }
            let bind_ip = if target_addr.ip().is_loopback() {
                Ipv4Addr::LOCALHOST
            } else {
                Ipv4Addr::UNSPECIFIED
            };
            let Ok(sock) = UdpSocket::bind(SocketAddrV4::new(bind_ip, 0)) else {
                continue;
            };
            if sock.set_nonblocking(true).is_err() || sock.connect(target_addr).is_err() {
                continue;
            }
            let send_ok = loop {
                match sock.send(payload) {
                    Ok(n) => {
                        self.metrics.record_tx(traffic_class, n as u64);
                        break true;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break true,
                    Err(_) => break false,
                }
            };
            if !send_ok {
                continue;
            }
            let tok = self.alloc_udp_token();
            if self.poller.register(sock.as_raw_fd(), tok, EV_READ).is_err() {
                continue;
            }
            let mut pending_dns = PendingDnsTracker::default();
            let sess_is_dns = is_dns || dst_port == 53;
            if sess_is_dns {
                pending_dns.record_packet(payload, now);
            }
            self.udp_outbound_by_key.insert(key, tok);
            self.udp_outbound_by_token.insert(
                tok,
                UdpOutboundSession {
                    guest_src_ip: src_ip,
                    guest_src_port: src_port,
                    virtual_dst_ip: dst_ip,
                    virtual_dst_port: dst_port,
                    expected_peer: target_addr,
                    traffic_class,
                    is_dns: sess_is_dns,
                    pending_dns,
                    socket: sock,
                    last_active: now,
                },
            );
            self.sync_active_udp();
            return;
        }
    }

    fn recv_udp_outbound_reply(&mut self, token: u64) {
        let mut buf = [0u8; 4096];
        let mut replies = Vec::new();
        let mut resolved_ips = Vec::new();
        let filter_dns = self.egress.filters_dns_replies();
        let now = StdInstant::now();
        if let Some(sess) = self.udp_outbound_by_token.get_mut(&token) {
            let is_public = sess.traffic_class == TrafficClass::OutboundPublic;
            for _ in 0..MAX_UDP_RECV_TICK {
                match sess.socket.recv_from(&mut buf) {
                    Ok((n, std::net::SocketAddr::V4(peer))) => {
                        if peer != sess.expected_peer {
                            continue;
                        }
                        if is_public && !self.ingress_pacer.try_consume_all_at(n, now) {
                            continue;
                        }
                        self.metrics.record_rx(sess.traffic_class, n as u64);
                        sess.last_active = now;
                        let payload = if sess.is_dns && filter_dns {
                            let matched_query =
                                sess.pending_dns.consume_reply_match(&buf[..n], now);
                            match process_dns_reply(&buf[..n], &self.egress) {
                                DnsReplyOutcome::Allow(resolved) => {
                                    if matched_query {
                                        resolved_ips.extend(resolved);
                                    }
                                    buf[..n].to_vec()
                                }
                                DnsReplyOutcome::Rewrite { packet, resolved } => {
                                    if matched_query {
                                        resolved_ips.extend(resolved);
                                    }
                                    packet
                                }
                                DnsReplyOutcome::Refuse(refused) => {
                                    self.metrics.inc_dns_refused();
                                    refused
                                }
                                DnsReplyOutcome::Drop => {
                                    self.metrics.inc_dns_refused();
                                    continue;
                                }
                            }
                        } else {
                            buf[..n].to_vec()
                        };
                        replies.push((
                            sess.virtual_dst_ip,
                            sess.virtual_dst_port,
                            sess.guest_src_ip,
                            sess.guest_src_port,
                            payload,
                        ));
                    }
                    Ok(_) => continue,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
        }
        for entry in resolved_ips {
            self.domain_ip_cache
                .record(entry.ip, &entry.domain, entry.ttl_secs, now);
        }
        for (src_ip, src_port, dst_ip, dst_port, payload) in replies {
            self.emit_udp_frame(src_ip, src_port, dst_ip, dst_port, &payload);
        }
    }

    fn evict_oldest_inbound_udp(&mut self) {
        if let Some((&oldest_port, _)) = self
            .udp_inbound_by_ephem
            .iter()
            .min_by_key(|(_, s)| s.last_active)
        {
            if let Some(s) = self.udp_inbound_by_ephem.remove(&oldest_port) {
                self.used_ephem_ports.remove(&oldest_port);
                self.udp_inbound_by_peer.remove(&(s.fwd_idx, s.host_peer));
                self.sync_active_udp();
            }
        }
    }

    fn evict_oldest_outbound_udp(&mut self) {
        if let Some((&oldest_tok, _)) = self
            .udp_outbound_by_token
            .iter()
            .min_by_key(|(_, s)| s.last_active)
        {
            if let Some(s) = self.udp_outbound_by_token.remove(&oldest_tok) {
                self.poller.deregister(s.socket.as_raw_fd());
                self.udp_outbound_by_key.remove(&(
                    s.guest_src_ip,
                    s.guest_src_port,
                    s.virtual_dst_ip,
                    s.virtual_dst_port,
                ));
                self.sync_active_udp();
            }
        }
    }

    fn lookup_unix(&mut self, guest_ip: Ipv4Addr, guest_port: u16, query: &[u8]) {
        let Some(parsed) = unix::parse_query(query) else {
            return;
        };
        let (Some(name), Some(path)) = (parsed.name, self.net_unix.as_ref()) else {
            let reply = unix::reply(query, parsed.end, parsed.rcode, &[]);
            self.emit_udp_frame(DNS_IP, 53, guest_ip, guest_port, &reply);
            return;
        };
        let stream = if self.dns_lookups.len() < MAX_DNS_LOOKUPS
            && self.active_host_fds() < self.limits.fd_budget
        {
            unix::lookup(path, &name).ok()
        } else {
            None
        };
        let token = self.alloc_dns_unix_token();
        let registered =
            stream.filter(|s| self.poller.register(s.as_raw_fd(), token, EV_READ).is_ok());
        let Some(stream) = registered else {
            let reply = unix::reply(query, parsed.end, unix::RCODE_SERVFAIL, &[]);
            self.emit_udp_frame(DNS_IP, 53, guest_ip, guest_port, &reply);
            return;
        };
        self.dns_lookups.insert(
            token,
            DnsLookup {
                stream,
                guest_ip,
                guest_port,
                query: query.to_vec(),
                end: parsed.end,
                answer: Vec::new(),
                since: StdInstant::now(),
            },
        );
    }

    fn read_dns_answer(&mut self, token: u64) {
        let Some(lookup) = self.dns_lookups.get_mut(&token) else {
            return;
        };
        let mut buf = [0u8; 256];
        let line = loop {
            match lookup.stream.read(&mut buf) {
                Ok(0) => break None,
                Ok(n) => {
                    lookup.answer.extend_from_slice(&buf[..n]);
                    if let Some(at) = lookup.answer.iter().position(|&b| b == b'\n') {
                        if at > unix::MAX_ANSWER {
                            break None;
                        }
                        break Some(lookup.answer[..at].to_vec());
                    }
                    if lookup.answer.len() > unix::MAX_ANSWER {
                        break None;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return,
                Err(_) => break None,
            }
        };
        let addrs = line.as_deref().and_then(unix::parse_answer);
        let rcode = match &addrs {
            Some(a) if a.is_empty() => unix::RCODE_NXDOMAIN,
            Some(_) => unix::RCODE_OK,
            None => unix::RCODE_SERVFAIL,
        };
        self.finish_dns_lookup(token, rcode, &addrs.unwrap_or_default());
    }

    fn finish_dns_lookup(&mut self, token: u64, rcode: u8, addrs: &[Ipv4Addr]) {
        let Some(lookup) = self.dns_lookups.remove(&token) else {
            return;
        };
        self.poller.deregister(lookup.stream.as_raw_fd());
        let reply = unix::reply(&lookup.query, lookup.end, rcode, addrs);
        self.emit_udp_frame(DNS_IP, 53, lookup.guest_ip, lookup.guest_port, &reply);
    }

    fn gc_dns_lookups(&mut self) {
        let now = StdInstant::now();
        let stale: Vec<u64> = self
            .dns_lookups
            .iter()
            .filter(|(_, l)| now.duration_since(l.since) > DNS_LOOKUP_TIMEOUT)
            .map(|(&t, _)| t)
            .collect();
        for token in stale {
            self.finish_dns_lookup(token, unix::RCODE_SERVFAIL, &[]);
        }
    }

    fn gc_udp_sessions(&mut self) {
        self.gc_dns_lookups();
        let now = StdInstant::now();
        let expired_in: Vec<u16> = self
            .udp_inbound_by_ephem
            .iter()
            .filter(|(_, s)| now.duration_since(s.last_active) > UDP_IDLE_TIMEOUT)
            .map(|(&p, _)| p)
            .collect();
        let mut removed_any = false;
        for p in expired_in {
            if let Some(s) = self.udp_inbound_by_ephem.remove(&p) {
                self.used_ephem_ports.remove(&p);
                self.udp_inbound_by_peer.remove(&(s.fwd_idx, s.host_peer));
                removed_any = true;
            }
        }

        let expired_out: Vec<u64> = self
            .udp_outbound_by_token
            .iter()
            .filter(|(_, s)| now.duration_since(s.last_active) > UDP_IDLE_TIMEOUT)
            .map(|(&t, _)| t)
            .collect();
        for t in expired_out {
            if let Some(s) = self.udp_outbound_by_token.remove(&t) {
                self.poller.deregister(s.socket.as_raw_fd());
                self.udp_outbound_by_key.remove(&(
                    s.guest_src_ip,
                    s.guest_src_port,
                    s.virtual_dst_ip,
                    s.virtual_dst_port,
                ));
                removed_any = true;
            }
        }
        if removed_any {
            self.sync_active_udp();
        }
    }

    fn next_ip_id(&mut self) -> u16 {
        let id = self.ip_id;
        self.ip_id = self.ip_id.wrapping_add(1);
        id
    }

    fn emit_udp_frame(
        &mut self,
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        payload: &[u8],
    ) {
        self.emit_udp_frame_to(src_ip, src_port, dst_ip, dst_port, self.guest_mac, payload);
    }

    fn emit_udp_frame_to(
        &mut self,
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        dst_mac: [u8; 6],
        payload: &[u8],
    ) {
        let udp_repr = UdpRepr { src_port, dst_port };
        let ip_repr = Ipv4Repr {
            src_addr: smol_ipv4(src_ip),
            dst_addr: smol_ipv4(dst_ip),
            next_header: IpProtocol::Udp,
            payload_len: udp_repr.header_len() + payload.len(),
            hop_limit: 64,
        };
        let eth_repr = EthernetRepr {
            src_addr: EthernetAddress(ROUTER_MAC),
            dst_addr: EthernetAddress(dst_mac),
            ethertype: EthernetProtocol::Ipv4,
        };
        let total =
            eth_repr.buffer_len() + ip_repr.buffer_len() + udp_repr.header_len() + payload.len();
        if total > MAX_FRAME_LEN {
            return;
        }
        let ip_id = self.next_ip_id();
        let mut buf = vec![0u8; total];
        let mut eth = EthernetFrame::new_unchecked(&mut buf);
        eth_repr.emit(&mut eth);
        let mut ip = Ipv4Packet::new_unchecked(eth.payload_mut());
        ip_repr.emit(&mut ip, &ChecksumCapabilities::default());
        ip.set_ident(ip_id);
        ip.fill_checksum();
        let mut udp = UdpPacket::new_unchecked(ip.payload_mut());
        udp_repr.emit(
            &mut udp,
            &IpAddress::Ipv4(ip_repr.src_addr),
            &IpAddress::Ipv4(ip_repr.dst_addr),
            payload.len(),
            |p| p.copy_from_slice(payload),
            &ChecksumCapabilities::default(),
        );
        self.phy.push_egress_complete(buf);
    }

    fn emit_tcp_rst(
        &mut self,
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        ack_num: i32,
    ) {
        self.emit_tcp_rst_frame(
            ROUTER_MAC,
            self.guest_mac,
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            0,
            Some(ack_num),
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_tcp_rst_frame(
        &mut self,
        src_mac: [u8; 6],
        dst_mac: [u8; 6],
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        seq_num: i32,
        ack_num: Option<i32>,
    ) {
        let tcp_repr = TcpRepr {
            src_port,
            dst_port,
            control: TcpControl::Rst,
            seq_number: smoltcp::wire::TcpSeqNumber(seq_num),
            ack_number: ack_num.map(smoltcp::wire::TcpSeqNumber),
            window_len: 0,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        };
        let ip_repr = Ipv4Repr {
            src_addr: smol_ipv4(src_ip),
            dst_addr: smol_ipv4(dst_ip),
            next_header: IpProtocol::Tcp,
            payload_len: tcp_repr.buffer_len(),
            hop_limit: 64,
        };
        let eth_repr = EthernetRepr {
            src_addr: EthernetAddress(src_mac),
            dst_addr: EthernetAddress(dst_mac),
            ethertype: EthernetProtocol::Ipv4,
        };
        let total = eth_repr.buffer_len() + ip_repr.buffer_len() + tcp_repr.buffer_len();
        let ip_id = self.next_ip_id();
        let mut buf = vec![0u8; total];
        let mut eth = EthernetFrame::new_unchecked(&mut buf);
        eth_repr.emit(&mut eth);
        let mut ip = Ipv4Packet::new_unchecked(eth.payload_mut());
        ip_repr.emit(&mut ip, &ChecksumCapabilities::default());
        ip.set_ident(ip_id);
        ip.fill_checksum();
        let mut tcp = TcpPacket::new_unchecked(ip.payload_mut());
        tcp_repr.emit(
            &mut tcp,
            &IpAddress::Ipv4(ip_repr.src_addr),
            &IpAddress::Ipv4(ip_repr.dst_addr),
            &ChecksumCapabilities::default(),
        );
        self.phy.push_egress_complete(buf);
    }
}

fn connect_nonblocking_tcp(dst_ip: Ipv4Addr, dst_port: u16) -> io::Result<(TcpStream, bool)> {
    #[cfg(target_os = "linux")]
    let fd = unsafe {
        libc::socket(
            libc::AF_INET,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    #[cfg(not(target_os = "linux"))]
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    #[cfg(not(target_os = "linux"))]
    unsafe {
        let fl = libc::fcntl(fd, libc::F_GETFL);
        libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK);
        libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
    }
    let one: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_NODELAY,
            (&one as *const libc::c_int).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }

    let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    sa.sin_family = libc::AF_INET as libc::sa_family_t;
    sa.sin_port = dst_port.to_be();
    sa.sin_addr = libc::in_addr {
        s_addr: u32::from_ne_bytes(dst_ip.octets()),
    };

    let rc = unsafe {
        libc::connect(
            fd,
            (&sa as *const libc::sockaddr_in).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        return Ok((unsafe { TcpStream::from_raw_fd(fd) }, false));
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::EINPROGRESS) {
        return Ok((unsafe { TcpStream::from_raw_fd(fd) }, true));
    }
    unsafe {
        libc::close(fd);
    }
    Err(err)
}

fn get_socket_error(fd: RawFd) -> i32 {
    let mut err: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ERROR,
            (&mut err as *mut libc::c_int).cast::<libc::c_void>(),
            &mut len,
        )
    };
    if rc != 0 {
        return libc::EIO;
    }
    err
}

const DHCP_MAGIC_COOKIE: [u8; 4] = [0x63, 0x82, 0x53, 0x63];
const DHCP_DISCOVER: u8 = 1;
const DHCP_OFFER: u8 = 2;
const DHCP_REQUEST: u8 = 3;
const DHCP_ACK: u8 = 5;
const DHCP_NAK: u8 = 6;

fn build_dhcp_reply(req: &[u8], restrict: bool) -> Option<(Ipv4Addr, [u8; 6], Vec<u8>)> {
    if req.len() < 240 || req[0] != 1 || req[1] != 1 || req[2] != 6 {
        return None;
    }
    if req[236..240] != DHCP_MAGIC_COOKIE {
        return None;
    }

    let mut msg_type = 0u8;
    let mut requested_ip: Option<Ipv4Addr> = None;
    let mut i = 240;
    while i < req.len() {
        let opt = req[i];
        if opt == 255 {
            break;
        }
        if opt == 0 {
            i += 1;
            continue;
        }
        if i + 1 >= req.len() {
            return None;
        }
        let len = req[i + 1] as usize;
        if i + 2 + len > req.len() {
            return None;
        }
        if opt == 53 && len == 1 {
            msg_type = req[i + 2];
        } else if opt == 50 && len == 4 {
            requested_ip = Some(Ipv4Addr::new(
                req[i + 2],
                req[i + 3],
                req[i + 4],
                req[i + 5],
            ));
        }
        i += 2 + len;
    }

    let reply_type = match msg_type {
        DHCP_DISCOVER => DHCP_OFFER,
        DHCP_REQUEST => {
            if let Some(ip) = requested_ip {
                if ip != GUEST_IP {
                    DHCP_NAK
                } else {
                    DHCP_ACK
                }
            } else {
                DHCP_ACK
            }
        }
        _ => return None,
    };

    let mut chaddr = [0u8; 6];
    chaddr.copy_from_slice(&req[28..34]);
    let flags = u16::from_be_bytes([req[10], req[11]]);
    let broadcast = (flags & 0x8000) != 0 || reply_type == DHCP_NAK;

    let mut out = vec![0u8; 300];
    out[0] = 2;
    out[1] = 1;
    out[2] = 6;
    out[4..8].copy_from_slice(&req[4..8]);
    out[10..12].copy_from_slice(&req[10..12]);
    if reply_type != DHCP_NAK {
        out[16..20].copy_from_slice(&GUEST_IP.octets());
    }
    out[20..24].copy_from_slice(&GATEWAY_IP.octets());
    out[28..34].copy_from_slice(&chaddr);
    out[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);

    let mut p = 240;
    out[p..p + 3].copy_from_slice(&[53, 1, reply_type]);
    p += 3;
    out[p..p + 2].copy_from_slice(&[54, 4]);
    out[p + 2..p + 6].copy_from_slice(&GATEWAY_IP.octets());
    p += 6;
    if reply_type != DHCP_NAK {
        out[p..p + 2].copy_from_slice(&[51, 4]);
        out[p + 2..p + 6].copy_from_slice(&86400u32.to_be_bytes());
        p += 6;
        out[p..p + 2].copy_from_slice(&[1, 4]);
        out[p + 2..p + 6].copy_from_slice(&[255, 255, 255, 0]);
        p += 6;
        out[p..p + 2].copy_from_slice(&[3, 4]);
        out[p + 2..p + 6].copy_from_slice(&GATEWAY_IP.octets());
        p += 6;
        if !restrict {
            out[p..p + 2].copy_from_slice(&[6, 4]);
            out[p + 2..p + 6].copy_from_slice(&DNS_IP.octets());
            p += 6;
        }
    }
    out[p] = 255;

    let dst_ip = if broadcast {
        Ipv4Addr::BROADCAST
    } else {
        GUEST_IP
    };
    let dst_mac = if broadcast { [0xff; 6] } else { chaddr };
    Some((dst_ip, dst_mac, out))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_udp_eth(
        src_mac: [u8; 6],
        dst_mac: [u8; 6],
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_repr = UdpRepr { src_port, dst_port };
        let ip_repr = Ipv4Repr {
            src_addr: smol_ipv4(src_ip),
            dst_addr: smol_ipv4(dst_ip),
            next_header: IpProtocol::Udp,
            payload_len: udp_repr.header_len() + payload.len(),
            hop_limit: 64,
        };
        let eth_repr = EthernetRepr {
            src_addr: EthernetAddress(src_mac),
            dst_addr: EthernetAddress(dst_mac),
            ethertype: EthernetProtocol::Ipv4,
        };
        let total =
            eth_repr.buffer_len() + ip_repr.buffer_len() + udp_repr.header_len() + payload.len();
        let mut buf = vec![0u8; total];
        let mut eth = EthernetFrame::new_unchecked(&mut buf);
        eth_repr.emit(&mut eth);
        let mut ip = Ipv4Packet::new_unchecked(eth.payload_mut());
        ip_repr.emit(&mut ip, &ChecksumCapabilities::default());
        let mut udp = UdpPacket::new_unchecked(ip.payload_mut());
        udp_repr.emit(
            &mut udp,
            &IpAddress::Ipv4(ip_repr.src_addr),
            &IpAddress::Ipv4(ip_repr.dst_addr),
            payload.len(),
            |p| p.copy_from_slice(payload),
            &ChecksumCapabilities::default(),
        );
        buf
    }

    fn make_tcp_syn_eth(
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        seq: i32,
    ) -> Vec<u8> {
        let syn_repr = TcpRepr {
            src_port,
            dst_port,
            control: TcpControl::Syn,
            seq_number: smoltcp::wire::TcpSeqNumber(seq),
            ack_number: None,
            window_len: 4096,
            window_scale: None,
            max_seg_size: Some(1460),
            sack_permitted: false,
            sack_ranges: [None; 3],
            timestamp: None,
            payload: &[],
        };
        let ip_repr = Ipv4Repr {
            src_addr: smol_ipv4(src_ip),
            dst_addr: smol_ipv4(dst_ip),
            next_header: IpProtocol::Tcp,
            payload_len: syn_repr.buffer_len(),
            hop_limit: 64,
        };
        let mut frame = vec![0u8; 14 + ip_repr.buffer_len() + syn_repr.buffer_len()];
        let mut eth = EthernetFrame::new_unchecked(&mut frame);
        EthernetRepr {
            src_addr: EthernetAddress(DEFAULT_GUEST_MAC),
            dst_addr: EthernetAddress(ROUTER_MAC),
            ethertype: EthernetProtocol::Ipv4,
        }
        .emit(&mut eth);
        let mut ip = Ipv4Packet::new_unchecked(eth.payload_mut());
        ip_repr.emit(&mut ip, &ChecksumCapabilities::default());
        syn_repr.emit(
            &mut TcpPacket::new_unchecked(ip.payload_mut()),
            &IpAddress::Ipv4(ip_repr.src_addr),
            &IpAddress::Ipv4(ip_repr.dst_addr),
            &ChecksumCapabilities::default(),
        );
        frame
    }

    #[test]
    fn parse_mac_forward_resolv_and_blocklist() {
        assert_eq!(
            parse_mac("02:dc:72:aa:bb:cc").unwrap(),
            [0x02, 0xdc, 0x72, 0xaa, 0xbb, 0xcc]
        );
        assert!(parse_mac("00:00:00:00:00:00").is_err());
        assert!(parse_mac("01:00:5e:00:00:01").is_err());
        assert!(parse_mac("bad").is_err());

        let f4 = parse_forward("tcp:127.0.0.1:2222:1023").unwrap();
        assert_eq!(f4.proto, ForwardProto::Tcp);
        assert_eq!(f4.host_ip, Ipv4Addr::LOCALHOST);
        assert_eq!(f4.host_port, 2222);
        assert_eq!(f4.guest_ip, GUEST_IP);
        assert_eq!(f4.guest_port, 1023);

        let f5 = parse_forward("udp:127.0.0.1:5353:10.0.2.15:9999").unwrap();
        assert_eq!(f5.proto, ForwardProto::Udp);
        assert_eq!(f5.host_port, 5353);
        assert_eq!(f5.guest_port, 9999);

        assert!(is_blocked_outbound_ip(Ipv4Addr::new(0, 1, 2, 3)));
        assert!(is_blocked_outbound_ip(Ipv4Addr::new(240, 0, 0, 1)));
        assert!(is_blocked_outbound_ip(Ipv4Addr::LOCALHOST));
        assert!(!is_blocked_outbound_ip(Ipv4Addr::new(1, 1, 1, 1)));

        let dns = parse_resolv_conf_str("nameserver1.2.3.4\nnameserverfoo 9.9.9.9\nnameserver 8.8.4.4\n");
        assert_eq!(dns, vec![Ipv4Addr::new(8, 8, 4, 4)]);
    }

    #[test]
    fn arp_and_dhcp_offer_ack_nak_work() {
        let ch = NetChannel::new();
        let mut eng = NetEngine::bind(Arc::clone(&ch), DEFAULT_GUEST_MAC, &[], true).unwrap();
        let mut ev = Vec::new();
        let mut tx = Vec::new();
        let mut gc = StdInstant::now();

        let arp_repr = ArpRepr::EthernetIpv4 {
            operation: ArpOperation::Request,
            source_hardware_addr: EthernetAddress(DEFAULT_GUEST_MAC),
            source_protocol_addr: smol_ipv4(GUEST_IP),
            target_hardware_addr: EthernetAddress([0; 6]),
            target_protocol_addr: smol_ipv4(GATEWAY_IP),
        };
        let mut arp_buf = vec![0u8; 14 + arp_repr.buffer_len()];
        let mut eth = EthernetFrame::new_unchecked(&mut arp_buf);
        EthernetRepr {
            src_addr: EthernetAddress(DEFAULT_GUEST_MAC),
            dst_addr: EthernetAddress([0xff; 6]),
            ethertype: EthernetProtocol::Arp,
        }
        .emit(&mut eth);
        arp_repr.emit(&mut ArpPacket::new_unchecked(eth.payload_mut()));
        ch.push_tx_from_guest(arp_buf);

        eng.step(&mut ev, &mut tx, &mut gc, false);
        let reply = ch.pop_rx_for_guest().expect("expected ARP reply");
        let reth = EthernetFrame::new_checked(&reply).unwrap();
        assert_eq!(reth.ethertype(), EthernetProtocol::Arp);
        let rarp = ArpRepr::parse(&ArpPacket::new_checked(reth.payload()).unwrap()).unwrap();
        match rarp {
            ArpRepr::EthernetIpv4 {
                operation,
                source_hardware_addr,
                source_protocol_addr,
                ..
            } => {
                assert_eq!(operation, ArpOperation::Reply);
                assert_eq!(source_hardware_addr.0, ROUTER_MAC);
                assert_eq!(source_protocol_addr, smol_ipv4(GATEWAY_IP));
            }
            _ => panic!("unexpected ARP repr"),
        }

        let dad_repr = ArpRepr::EthernetIpv4 {
            operation: ArpOperation::Request,
            source_hardware_addr: EthernetAddress(DEFAULT_GUEST_MAC),
            source_protocol_addr: Ipv4Address::UNSPECIFIED,
            target_hardware_addr: EthernetAddress([0; 6]),
            target_protocol_addr: smol_ipv4(GUEST_IP),
        };
        let mut dad_buf = vec![0u8; 14 + dad_repr.buffer_len()];
        let mut deth = EthernetFrame::new_unchecked(&mut dad_buf);
        EthernetRepr {
            src_addr: EthernetAddress(DEFAULT_GUEST_MAC),
            dst_addr: EthernetAddress([0xff; 6]),
            ethertype: EthernetProtocol::Arp,
        }
        .emit(&mut deth);
        dad_repr.emit(&mut ArpPacket::new_unchecked(deth.payload_mut()));
        ch.push_tx_from_guest(dad_buf);
        eng.step(&mut ev, &mut tx, &mut gc, false);
        assert!(ch.pop_rx_for_guest().is_none());

        let mut dhcp = vec![0u8; 244];
        dhcp[0] = 1;
        dhcp[1] = 1;
        dhcp[2] = 6;
        dhcp[4..8].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        dhcp[28..34].copy_from_slice(&DEFAULT_GUEST_MAC);
        dhcp[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);
        dhcp[240..244].copy_from_slice(&[53, 1, DHCP_DISCOVER, 255]);
        let dhcp_frame = make_udp_eth(
            DEFAULT_GUEST_MAC,
            [0xff; 6],
            Ipv4Addr::UNSPECIFIED,
            68,
            Ipv4Addr::BROADCAST,
            67,
            &dhcp,
        );
        ch.push_tx_from_guest(dhcp_frame);
        eng.step(&mut ev, &mut tx, &mut gc, false);

        let reply = ch.pop_rx_for_guest().expect("expected DHCP OFFER");
        let reth = EthernetFrame::new_checked(&reply).unwrap();
        let rip = Ipv4Packet::new_checked(reth.payload()).unwrap();
        let rudp = UdpPacket::new_checked(rip.payload()).unwrap();
        assert_eq!(rudp.src_port(), 67);
        assert_eq!(rudp.dst_port(), 68);
        assert_eq!(&rudp.payload()[16..20], &GUEST_IP.octets());
        assert_eq!(&rudp.payload()[240..243], &[53, 1, DHCP_OFFER]);
        assert!(!rudp.payload()[240..].windows(2).any(|w| w == [6, 4]));

        let mut nak_req = vec![0u8; 250];
        nak_req[0] = 1;
        nak_req[1] = 1;
        nak_req[2] = 6;
        nak_req[28..34].copy_from_slice(&DEFAULT_GUEST_MAC);
        nak_req[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);
        nak_req[240..250].copy_from_slice(&[53, 1, DHCP_REQUEST, 50, 4, 192, 168, 64, 5, 255]);
        let (_, _, nak_out) = build_dhcp_reply(&nak_req, false).unwrap();
        assert_eq!(&nak_out[240..243], &[53, 1, DHCP_NAK]);
        assert_eq!(&nak_out[16..20], &[0, 0, 0, 0]);
    }

    #[test]
    fn udp_forward_echo_roundtrip() {
        let ch = NetChannel::new();
        let fwd = parse_forward("udp:127.0.0.1:0:9999").unwrap();
        let mut eng = NetEngine::bind(Arc::clone(&ch), DEFAULT_GUEST_MAC, &[fwd], true).unwrap();
        let host_port = eng.bound_udp_port(0).unwrap();

        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        client
            .send_to(b"ping", SocketAddrV4::new(Ipv4Addr::LOCALHOST, host_port))
            .unwrap();

        let mut ev = Vec::new();
        let mut tx = Vec::new();
        let mut gc = StdInstant::now();
        let mut to_guest = None;
        let deadline = StdInstant::now() + Duration::from_secs(1);
        while to_guest.is_none() && StdInstant::now() < deadline {
            eng.step(&mut ev, &mut tx, &mut gc, false);
            to_guest = ch.pop_rx_for_guest();
            if to_guest.is_none() {
                thread::sleep(Duration::from_millis(1));
            }
        }
        let to_guest = to_guest.expect("UDP frame to guest");
        let eth = EthernetFrame::new_checked(&to_guest).unwrap();
        let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
        let udp = UdpPacket::new_checked(ip.payload()).unwrap();
        assert_eq!(std_ipv4(ip.dst_addr()), GUEST_IP);
        assert_eq!(udp.dst_port(), 9999);
        assert_eq!(udp.payload(), b"ping");

        let reply_frame = make_udp_eth(
            DEFAULT_GUEST_MAC,
            ROUTER_MAC,
            GUEST_IP,
            9999,
            GATEWAY_IP,
            udp.src_port(),
            b": ping",
        );
        ch.push_tx_from_guest(reply_frame);
        eng.step(&mut ev, &mut tx, &mut gc, false);

        let mut out = [0u8; 64];
        let (n, _) = client.recv_from(&mut out).unwrap();
        assert_eq!(&out[..n], b": ping");
    }

    #[test]
    fn outbound_udp_connects_and_drops_spoofed_peer() {
        let ch = NetChannel::new();
        let mut eng = NetEngine::bind(Arc::clone(&ch), DEFAULT_GUEST_MAC, &[], false).unwrap();

        let genuine = UdpSocket::bind("127.0.0.1:0").unwrap();
        let genuine_port = genuine.local_addr().unwrap().port();
        let spoofer = UdpSocket::bind("127.0.0.1:0").unwrap();

        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_nonblocking(true).unwrap();
        let local_addr = sock.local_addr().unwrap();
        let tok = eng.alloc_udp_token();
        eng.poller.register(sock.as_raw_fd(), tok, EV_READ).unwrap();
        eng.udp_outbound_by_token.insert(
            tok,
            UdpOutboundSession {
                guest_src_ip: GUEST_IP,
                guest_src_port: 55000,
                virtual_dst_ip: DNS_IP,
                virtual_dst_port: 53,
                expected_peer: SocketAddrV4::new(Ipv4Addr::LOCALHOST, genuine_port),
                traffic_class: TrafficClass::OutboundInternal,
                is_dns: true,
                pending_dns: PendingDnsTracker::default(),
                socket: sock,
                last_active: StdInstant::now(),
            },
        );

        spoofer.send_to(b"spoofed", local_addr).unwrap();
        let mut ev = Vec::new();
        let mut tx = Vec::new();
        let mut gc = StdInstant::now();
        for _ in 0..20 {
            eng.step(&mut ev, &mut tx, &mut gc, false);
            assert!(ch.pop_rx_for_guest().is_none());
            thread::sleep(Duration::from_millis(1));
        }

        genuine.send_to(b"real-dns", local_addr).unwrap();
        let mut got = None;
        let deadline = StdInstant::now() + Duration::from_secs(1);
        while got.is_none() && StdInstant::now() < deadline {
            eng.step(&mut ev, &mut tx, &mut gc, false);
            got = ch.pop_rx_for_guest();
            if got.is_none() {
                thread::sleep(Duration::from_millis(1));
            }
        }
        let frame = got.expect("expected genuine UDP reply");
        let eth = EthernetFrame::new_checked(&frame).unwrap();
        let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
        let udp = UdpPacket::new_checked(ip.payload()).unwrap();
        assert_eq!(udp.payload(), b"real-dns");
    }

    #[test]
    fn outbound_einprogress_tcp_connect_and_timeout_rst() {
        let ch = NetChannel::new();
        let mut eng = NetEngine::bind(Arc::clone(&ch), DEFAULT_GUEST_MAC, &[], false).unwrap();
        let mut ev = Vec::new();
        let mut tx = Vec::new();
        let mut gc = StdInstant::now();

        let srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let srv_port = srv.local_addr().unwrap().port();
        let srv_thread = thread::spawn(move || {
            let (mut s, _) = srv.accept().unwrap();
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf).unwrap();
            s.write_all(&buf[..n]).unwrap();
        });

        let (stream, _) = connect_nonblocking_tcp(Ipv4Addr::LOCALHOST, srv_port).unwrap();
        let remote_ip = Ipv4Addr::new(93, 184, 216, 34);
        let syn_frame = make_tcp_syn_eth(GUEST_IP, 51234, remote_ip, 80, 1000);
        assert!(eng.register_outbound_tcp(
            GUEST_IP,
            51234,
            remote_ip,
            80,
            stream,
            true,
            1001,
            syn_frame.clone(),
        ));

        ch.push_tx_from_guest(syn_frame);
        eng.step(&mut ev, &mut tx, &mut gc, false);
        assert_eq!(eng.tcp_sessions.len(), 1);

        let mut got_syn_ack = false;
        let deadline = StdInstant::now() + Duration::from_secs(2);
        while !got_syn_ack && StdInstant::now() < deadline {
            eng.step(&mut ev, &mut tx, &mut gc, false);
            while let Some(frame) = ch.pop_rx_for_guest() {
                if let Ok(eth) = EthernetFrame::new_checked(&frame) {
                    if eth.ethertype() == EthernetProtocol::Ipv4 {
                        if let Ok(ip) = Ipv4Packet::new_checked(eth.payload()) {
                            if ip.next_header() == IpProtocol::Tcp {
                                if let Ok(tcp) = TcpPacket::new_checked(ip.payload()) {
                                    assert!(!tcp.rst(), "must not RST during EINPROGRESS");
                                    if tcp.syn() && tcp.ack() {
                                        got_syn_ack = true;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            thread::sleep(Duration::from_millis(1));
        }
        assert!(got_syn_ack, "expected SYN-ACK after EINPROGRESS connect");

        eng.connect_timeout = Duration::from_millis(20);
        let dummy = TcpListener::bind("127.0.0.1:0").unwrap();
        let dummy_port = dummy.local_addr().unwrap().port();
        let (tstream, _) = connect_nonblocking_tcp(Ipv4Addr::LOCALHOST, dummy_port).unwrap();
        let timeout_syn = make_tcp_syn_eth(GUEST_IP, 51235, remote_ip, 443, 2000);
        assert!(eng.register_outbound_tcp(
            GUEST_IP,
            51235,
            remote_ip,
            443,
            tstream,
            true,
            2001,
            timeout_syn,
        ));
        thread::sleep(Duration::from_millis(30));
        eng.pump_tcp_sessions();
        eng.flush_egress_to_guest();
        let mut saw_rst = false;
        while let Some(frame) = ch.pop_rx_for_guest() {
            if let Ok(eth) = EthernetFrame::new_checked(&frame) {
                if let Ok(ip) = Ipv4Packet::new_checked(eth.payload()) {
                    if let Ok(tcp) = TcpPacket::new_checked(ip.payload()) {
                        if tcp.rst() && tcp.dst_port() == 51235 {
                            saw_rst = true;
                        }
                    }
                }
            }
        }
        assert!(saw_rst, "expected RST on connect timeout");
        drop(eng);
        let _ = srv_thread.join();
    }

    #[test]
    fn bad_checksum_syn_does_not_leak_session_and_tokens_tagged() {
        let ch = NetChannel::new();
        let mut eng = NetEngine::bind(Arc::clone(&ch), DEFAULT_GUEST_MAC, &[], false).unwrap();
        let mut bad_syn = make_tcp_syn_eth(GUEST_IP, 52000, Ipv4Addr::new(1, 1, 1, 1), 80, 10);
        let last = bad_syn.len() - 1;
        bad_syn[last] ^= 0xff;
        eng.ingest_guest_frame(bad_syn);
        assert!(eng.tcp_sessions.is_empty());

        eng.next_tcp_seq = 0x1_0005;
        let tok = eng.alloc_tcp_token();
        assert_eq!(tok & TOKEN_KIND_MASK, KIND_TCP_CONN);
        let utok = eng.alloc_udp_token();
        assert_eq!(utok & TOKEN_KIND_MASK, KIND_UDP_OUT);
        assert_ne!(tok, utok);
    }

    #[test]
    fn restrict_denies_outbound_tcp_with_rst_and_tcp_forward_echo_half_close_works() {
        let ch = NetChannel::new();
        let fwd = parse_forward("tcp:127.0.0.1:0:1023").unwrap();
        let mut eng = NetEngine::bind(Arc::clone(&ch), DEFAULT_GUEST_MAC, &[fwd], true).unwrap();
        let host_port = eng.bound_tcp_port(0).unwrap();

        let mut ev = Vec::new();
        let mut tx = Vec::new();
        let mut gc = StdInstant::now();

        let syn_frame = make_tcp_syn_eth(GUEST_IP, 50000, Ipv4Addr::new(1, 1, 1, 1), 80, 100);
        ch.push_tx_from_guest(syn_frame);
        eng.step(&mut ev, &mut tx, &mut gc, false);

        let rst_frame = ch.pop_rx_for_guest().expect("expected RST under --restrict");
        let reth = EthernetFrame::new_checked(&rst_frame).unwrap();
        let rip = Ipv4Packet::new_checked(reth.payload()).unwrap();
        let rtcp = TcpPacket::new_checked(rip.payload()).unwrap();
        assert!(rtcp.rst());
        assert_eq!(rtcp.dst_port(), 50000);

        let mut guest_phy = VirtioPhy::new();
        let mut gcfg =
            IfaceConfig::new(HardwareAddress::Ethernet(EthernetAddress(DEFAULT_GUEST_MAC)));
        gcfg.random_seed = 0x9999;
        let mut guest_iface = Interface::new(gcfg, &mut guest_phy, SmolInstant::from_millis(0));
        guest_iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::Ipv4(smol_ipv4(GUEST_IP)), 24));
        });
        let _ = guest_iface
            .routes_mut()
            .add_default_ipv4_route(smol_ipv4(GATEWAY_IP));
        let mut guest_socks = SocketSet::new(vec![]);
        let mut srv = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 8192]),
            TcpSocketBuffer::new(vec![0u8; 8192]),
        );
        srv.listen(1023).unwrap();
        let srv_h = guest_socks.add(srv);

        let client_thread = thread::spawn(move || {
            let mut s =
                TcpStream::connect(SocketAddrV4::new(Ipv4Addr::LOCALHOST, host_port)).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            s.write_all(b"hello-kido-vmm").unwrap();
            s.shutdown(Shutdown::Write).unwrap();
            let mut resp = Vec::new();
            s.read_to_end(&mut resp).unwrap();
            resp
        });

        let start = StdInstant::now();
        let mut guest_buf = Vec::new();
        let mut guest_replied = false;
        while start.elapsed() < Duration::from_secs(3) {
            eng.step(&mut ev, &mut tx, &mut gc, false);
            while let Some(frame) = ch.pop_rx_for_guest() {
                guest_phy.ingress.push_back(frame);
            }
            let now = SmolInstant::from_millis(start.elapsed().as_millis() as i64);
            guest_iface.poll(now, &mut guest_phy, &mut guest_socks);
            {
                let gs = guest_socks.get_mut::<TcpSocket>(srv_h);
                if gs.can_recv() {
                    let mut tmp = [0u8; 256];
                    if let Ok(n) = gs.recv_slice(&mut tmp) {
                        guest_buf.extend_from_slice(&tmp[..n]);
                    }
                }
                if !guest_replied && gs.state() == State::CloseWait && gs.can_send() {
                    let mut out = b"echo:".to_vec();
                    out.extend_from_slice(&guest_buf);
                    gs.send_slice(&out).unwrap();
                    gs.close();
                    guest_replied = true;
                }
            }
            guest_iface.poll(now, &mut guest_phy, &mut guest_socks);
            while let Some(frame) = guest_phy.egress.pop_front() {
                ch.push_tx_from_guest(frame);
            }
            if guest_replied && client_thread.is_finished() {
                break;
            }
            thread::sleep(Duration::from_millis(1));
        }

        let resp = client_thread.join().unwrap();
        assert_eq!(resp, b"echo:hello-kido-vmm");
    }

    #[test]
    fn half_closed_large_host_response_over_128kib_delivers_all_bytes() {
        let ch = NetChannel::new();
        let fwd = parse_forward("tcp:127.0.0.1:0:1023").unwrap();
        let mut eng = NetEngine::bind(Arc::clone(&ch), DEFAULT_GUEST_MAC, &[fwd], true).unwrap();
        let host_port = eng.bound_tcp_port(0).unwrap();

        let payload_len = 192 * 1024usize;
        let expected: Vec<u8> = (0..payload_len)
            .map(|i| ((i.wrapping_mul(31).wrapping_add(17)) & 0xff) as u8)
            .collect();
        let expected_send = expected.clone();

        let mut guest_phy = VirtioPhy::new();
        let mut gcfg =
            IfaceConfig::new(HardwareAddress::Ethernet(EthernetAddress(DEFAULT_GUEST_MAC)));
        gcfg.random_seed = 0x7777;
        let mut guest_iface = Interface::new(gcfg, &mut guest_phy, SmolInstant::from_millis(0));
        guest_iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::Ipv4(smol_ipv4(GUEST_IP)), 24));
        });
        let _ = guest_iface
            .routes_mut()
            .add_default_ipv4_route(smol_ipv4(GATEWAY_IP));
        let mut guest_socks = SocketSet::new(vec![]);
        let mut srv = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 8192]),
            TcpSocketBuffer::new(vec![0u8; 8192]),
        );
        srv.listen(1023).unwrap();
        let srv_h = guest_socks.add(srv);

        let host_thread = thread::spawn(move || {
            let mut s =
                TcpStream::connect(SocketAddrV4::new(Ipv4Addr::LOCALHOST, host_port)).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
            s.set_write_timeout(Some(Duration::from_secs(15))).unwrap();
            let mut req = Vec::new();
            s.read_to_end(&mut req).unwrap();
            assert_eq!(req, b"GET\n");
            s.write_all(&expected_send).unwrap();
            let _ = s.shutdown(Shutdown::Write);
        });

        let mut ev = Vec::new();
        let mut tx = Vec::new();
        let mut gc = StdInstant::now();
        let start = StdInstant::now();
        let mut last_progress = start;
        let mut sent_req = false;
        let mut got = Vec::with_capacity(payload_len);
        let mut guest_saw_eof = false;
        let mut guest_aborted = false;

        while start.elapsed() < Duration::from_secs(15)
            && last_progress.elapsed() < Duration::from_secs(5)
        {
            let prev_len = got.len();
            let mut moved = false;
            eng.step(&mut ev, &mut tx, &mut gc, false);
            while let Some(frame) = ch.pop_rx_for_guest() {
                guest_phy.ingress.push_back(frame);
                moved = true;
            }
            let now = SmolInstant::from_millis(start.elapsed().as_millis() as i64);
            guest_iface.poll(now, &mut guest_phy, &mut guest_socks);
            {
                let gs = guest_socks.get_mut::<TcpSocket>(srv_h);
                if !sent_req && gs.state() == State::Established && gs.can_send() {
                    gs.send_slice(b"GET\n").unwrap();
                    gs.close();
                    sent_req = true;
                    last_progress = StdInstant::now();
                    moved = true;
                }
                while gs.can_recv() {
                    let mut tmp = [0u8; 4096];
                    match gs.recv_slice(&mut tmp) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => got.extend_from_slice(&tmp[..n]),
                    }
                }
                if sent_req {
                    match gs.state() {
                        State::TimeWait => guest_saw_eof = true,
                        State::Closed => {
                            guest_aborted = true;
                            break;
                        }
                        _ => {}
                    }
                }
            }
            if got.len() != prev_len {
                last_progress = StdInstant::now();
            }
            guest_iface.poll(now, &mut guest_phy, &mut guest_socks);
            while let Some(frame) = guest_phy.egress.pop_front() {
                ch.push_tx_from_guest(frame);
                moved = true;
            }
            if guest_saw_eof && host_thread.is_finished() {
                break;
            }
            if !moved {
                thread::sleep(Duration::from_millis(1));
            }
        }

        let host_done = host_thread.is_finished();
        host_thread.join().unwrap();
        let sess_diag: Vec<_> = eng
            .tcp_sessions
            .values()
            .map(|s| {
                let st = s.handle.map(|h| {
                    let sk = eng.sockets.get::<TcpSocket>(h);
                    (sk.state(), sk.send_queue(), sk.send_capacity())
                });
                (
                    st,
                    s.host_eof,
                    s.guest_eof,
                    s.host_readable,
                    s.poller_interest,
                    s.host.is_some(),
                )
            })
            .collect();
        assert!(
            !guest_aborted && guest_saw_eof,
            "guest did not observe clean host FIN: sent_req={sent_req} aborted={guest_aborted} got_len={} gs_state={:?} host_done={host_done} eng={sess_diag:?}",
            got.len(),
            guest_socks.get::<TcpSocket>(srv_h).state(),
        );
        assert_eq!(got.len(), expected.len());
        assert_eq!(got, expected);
    }

    #[test]
    fn half_closed_chunked_host_response_with_backpressure_and_blocking_loop() {
        let ch = NetChannel::new();
        let fwd = parse_forward("tcp:127.0.0.1:0:1023").unwrap();
        let eng = NetEngine::bind(Arc::clone(&ch), DEFAULT_GUEST_MAC, &[fwd], true).unwrap();
        let host_port = eng.bound_tcp_port(0).unwrap();
        let shutdown = Arc::new(AtomicBool::new(false));
        let (pause_ctrl, net_handle) = eng.spawn(Arc::clone(&shutdown)).unwrap();

        let payload_len = 256 * 1024usize;
        let expected: Vec<u8> = (0..payload_len)
            .map(|i| ((i.wrapping_mul(17).wrapping_add(53)) & 0xff) as u8)
            .collect();
        let expected_send = expected.clone();

        let host_thread = thread::spawn(move || {
            let mut s =
                TcpStream::connect(SocketAddrV4::new(Ipv4Addr::LOCALHOST, host_port)).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
            s.set_write_timeout(Some(Duration::from_secs(15))).unwrap();
            let mut req = Vec::new();
            s.read_to_end(&mut req).unwrap();
            assert_eq!(req, b"GET\n");
            // Write in non-power-of-two chunks with brief pauses to force host
            // WouldBlock transitions and Poller EV_READ <-> 0 re-arming mid-stream.
            for (idx, chunk) in expected_send.chunks(10_000).enumerate() {
                s.write_all(chunk).unwrap();
                if idx % 4 == 3 {
                    thread::sleep(Duration::from_millis(2));
                }
            }
            let _ = s.shutdown(Shutdown::Write);
        });

        let mut guest_phy = VirtioPhy::new();
        let mut gcfg =
            IfaceConfig::new(HardwareAddress::Ethernet(EthernetAddress(DEFAULT_GUEST_MAC)));
        gcfg.random_seed = 0x8888;
        let mut guest_iface = Interface::new(gcfg, &mut guest_phy, SmolInstant::from_millis(0));
        guest_iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::Ipv4(smol_ipv4(GUEST_IP)), 24));
        });
        let _ = guest_iface
            .routes_mut()
            .add_default_ipv4_route(smol_ipv4(GATEWAY_IP));
        let mut guest_socks = SocketSet::new(vec![]);
        let mut srv = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 8192]),
            TcpSocketBuffer::new(vec![0u8; 8192]),
        );
        srv.listen(1023).unwrap();
        let srv_h = guest_socks.add(srv);

        let start = StdInstant::now();
        let mut last_progress = start;
        let mut sent_req = false;
        let mut got = Vec::with_capacity(payload_len);
        let mut guest_saw_eof = false;
        let mut guest_aborted = false;

        while start.elapsed() < Duration::from_secs(15)
            && last_progress.elapsed() < Duration::from_secs(5)
        {
            let prev_len = got.len();
            let mut moved = false;
            while let Some(frame) = ch.pop_rx_for_guest() {
                guest_phy.ingress.push_back(frame);
                moved = true;
            }
            let now = SmolInstant::from_millis(start.elapsed().as_millis() as i64);
            guest_iface.poll(now, &mut guest_phy, &mut guest_socks);
            {
                let gs = guest_socks.get_mut::<TcpSocket>(srv_h);
                if !sent_req && gs.state() == State::Established && gs.can_send() {
                    gs.send_slice(b"GET\n").unwrap();
                    gs.close();
                    sent_req = true;
                    last_progress = StdInstant::now();
                    moved = true;
                }
                while gs.can_recv() {
                    let mut tmp = [0u8; 4096];
                    match gs.recv_slice(&mut tmp) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => got.extend_from_slice(&tmp[..n]),
                    }
                }
                if sent_req {
                    match gs.state() {
                        State::TimeWait => guest_saw_eof = true,
                        State::Closed => {
                            guest_aborted = true;
                            break;
                        }
                        _ => {}
                    }
                }
            }
            if got.len() != prev_len {
                last_progress = StdInstant::now();
            }
            guest_iface.poll(now, &mut guest_phy, &mut guest_socks);
            while let Some(frame) = guest_phy.egress.pop_front() {
                ch.push_tx_from_guest(frame);
                moved = true;
            }
            if guest_saw_eof && host_thread.is_finished() {
                break;
            }
            if !moved {
                thread::sleep(Duration::from_millis(1));
            }
        }

        host_thread.join().unwrap();
        shutdown.store(true, Ordering::Release);
        pause_ctrl.wake_shutdown();
        net_handle.join().unwrap();

        assert!(
            !guest_aborted && guest_saw_eof,
            "guest did not observe clean host FIN over blocking loop: sent_req={sent_req} aborted={guest_aborted} got_len={} gs_state={:?}",
            got.len(),
            guest_socks.get::<TcpSocket>(srv_h).state(),
        );
        assert_eq!(got.len(), expected.len());
        assert_eq!(got, expected);
    }

    #[test]
    fn net_pause_control_tracks_learned_guest_mac() {
        let initial = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
        let learned = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        assert_eq!(unpack_mac(pack_mac(initial)), initial);
        assert_eq!(unpack_mac(pack_mac(learned)), learned);

        let ch = NetChannel::new();
        let mut eng = NetEngine::bind(Arc::clone(&ch), initial, &[], false).unwrap();
        let ctrl = NetPauseControl::new(eng.wakeup.waker(), initial, eng.metrics());
        eng.pause_ctrl = Some(Arc::clone(&ctrl));
        assert_eq!(ctrl.guest_mac(), initial);

        let mut frame = vec![0u8; 60];
        frame[0..6].copy_from_slice(&ROUTER_MAC);
        frame[6..12].copy_from_slice(&learned);
        frame[12..14].copy_from_slice(&[0x08, 0x06]);
        eng.ingest_guest_frame(frame);
        assert_eq!(eng.guest_mac, learned);
        assert_eq!(ctrl.guest_mac(), learned);
    }

    #[allow(clippy::too_many_arguments)]
    fn make_tcp_eth(
        src_mac: [u8; 6],
        dst_mac: [u8; 6],
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        control: TcpControl,
        seq: i32,
        ack: Option<i32>,
        payload: &[u8],
    ) -> Vec<u8> {
        let tcp_repr = TcpRepr {
            src_port,
            dst_port,
            control,
            seq_number: smoltcp::wire::TcpSeqNumber(seq),
            ack_number: ack.map(smoltcp::wire::TcpSeqNumber),
            window_len: 4096,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None; 3],
            timestamp: None,
            payload,
        };
        let ip_repr = Ipv4Repr {
            src_addr: smol_ipv4(src_ip),
            dst_addr: smol_ipv4(dst_ip),
            next_header: IpProtocol::Tcp,
            payload_len: tcp_repr.buffer_len(),
            hop_limit: 64,
        };
        let mut frame = vec![0u8; 14 + ip_repr.buffer_len() + tcp_repr.buffer_len()];
        let mut eth = EthernetFrame::new_unchecked(&mut frame);
        EthernetRepr {
            src_addr: EthernetAddress(src_mac),
            dst_addr: EthernetAddress(dst_mac),
            ethertype: EthernetProtocol::Ipv4,
        }
        .emit(&mut eth);
        let mut ip = Ipv4Packet::new_unchecked(eth.payload_mut());
        ip_repr.emit(&mut ip, &ChecksumCapabilities::default());
        tcp_repr.emit(
            &mut TcpPacket::new_unchecked(ip.payload_mut()),
            &IpAddress::Ipv4(ip_repr.src_addr),
            &IpAddress::Ipv4(ip_repr.dst_addr),
            &ChecksumCapabilities::default(),
        );
        frame
    }

    #[test]
    fn net_limits_scale_from_rlimit_and_enforce_explicit_quotas() {
        // Default quotas enforce safe production bounds even under high RLIMIT_NOFILE.
        let lim_default = NetLimits::from_nofile(131_072, NetQuotaConfig::default());
        assert_eq!(lim_default.fd_budget, (131_072 - NET_FD_HEADROOM) / 2);
        assert_eq!(lim_default.max_inbound_tcp, DEFAULT_MAX_INBOUND_TCP);
        assert_eq!(lim_default.max_outbound_tcp, DEFAULT_MAX_OUTBOUND_TCP);
        assert_eq!(lim_default.max_udp, DEFAULT_MAX_UDP);
        assert_eq!(lim_default.tcp_buf_size, 64 * 1024);
        assert_eq!(lim_default.max_tcp_mem_bytes, 16 * 1024 * 1024);

        // Smaller RLIMIT_NOFILE clamps default quotas cleanly to the available FD budget.
        let lim1024_def = NetLimits::from_nofile(1024, NetQuotaConfig::default());
        assert_eq!(lim1024_def.fd_budget, (1024 - NET_FD_HEADROOM) / 2);
        assert_eq!(lim1024_def.max_inbound_tcp, lim1024_def.fd_budget);
        assert_eq!(lim1024_def.max_outbound_tcp, lim1024_def.fd_budget);
        assert_eq!(lim1024_def.max_udp, DEFAULT_MAX_UDP);

        // Explicit unrestricted (all-zero) config scales from RLIMIT_NOFILE up to NET_FD_CEILING.
        let lim1024 = NetLimits::from_nofile(1024, NetQuotaConfig::unrestricted());
        assert_eq!(lim1024.fd_budget, (1024 - NET_FD_HEADROOM) / 2);
        assert_eq!(lim1024.max_inbound_tcp, lim1024.fd_budget);
        assert_eq!(lim1024.max_outbound_tcp, lim1024.fd_budget);
        assert_eq!(lim1024.max_udp, lim1024.fd_budget);
        assert_eq!(lim1024.tcp_buf_size, DEF_TCP_BUF_BYTES);
        assert_eq!(lim1024.max_tcp_mem_bytes, DEF_TCP_MEM_BYTES);

        let lim_big = NetLimits::from_nofile(131_072, NetQuotaConfig::unrestricted());
        assert_eq!(lim_big.fd_budget, (131_072 - NET_FD_HEADROOM) / 2);
        assert!(lim_big.max_outbound_tcp > 60_000);
        assert!(lim_big.max_inbound_tcp > 60_000);
        assert!(lim_big.max_udp > 60_000);

        // Extreme RLIMIT_NOFILE is capped by NET_FD_CEILING.
        let lim_huge = NetLimits::from_nofile(10_000_000, NetQuotaConfig::unrestricted());
        assert_eq!(lim_huge.fd_budget, NET_FD_CEILING);

        // Small RLIMIT_NOFILE never exceeds `nofile - headroom`.
        let lim_tiny = NetLimits::from_nofile(32, NetQuotaConfig::default());
        assert_eq!(lim_tiny.fd_budget, 8);
        assert_eq!(lim_tiny.max_outbound_tcp, 8);
        assert_eq!(lim_tiny.max_udp, 8);
        let lim_small = NetLimits::from_nofile(128, NetQuotaConfig::default());
        assert_eq!(lim_small.fd_budget, 32);
        assert_eq!(lim_small.max_outbound_tcp, 32);

        let quota = NetQuotaConfig {
            max_inbound_tcp: 8,
            max_outbound_tcp: 12,
            max_udp: 20,
            tcp_buf_size: 512 * 1024,
            max_tcp_mem_bytes: 16 * 1024 * 1024,
        };
        let lim_q = NetLimits::from_nofile(131_072, quota);
        assert_eq!(lim_q.max_inbound_tcp, 8);
        assert_eq!(lim_q.max_outbound_tcp, 12);
        assert_eq!(lim_q.max_udp, 20);
        assert_eq!(lim_q.tcp_buf_size, 512 * 1024);
        assert_eq!(lim_q.max_tcp_mem_bytes, 16 * 1024 * 1024);

        let ch = NetChannel::new();
        let fwds = [
            ForwardSpec {
                proto: ForwardProto::Tcp,
                host_ip: Ipv4Addr::LOCALHOST,
                host_port: 0,
                host_unix_path: None,
                guest_ip: GUEST_IP,
                guest_port: 8080,
            },
            ForwardSpec {
                proto: ForwardProto::Udp,
                host_ip: Ipv4Addr::LOCALHOST,
                host_port: 0,
                host_unix_path: None,
                guest_ip: GUEST_IP,
                guest_port: 8081,
            },
        ];
        let eng =
            NetEngine::bind_with_quotas(Arc::clone(&ch), DEFAULT_GUEST_MAC, &fwds, false, quota)
                .unwrap();
        assert_eq!(eng.limits().max_inbound_tcp, 8);
        assert_eq!(eng.limits().max_outbound_tcp, 12);
        assert_eq!(eng.limits().max_udp, 20);
        assert_eq!(eng.limits().tcp_buf_size, 512 * 1024);
        assert_eq!(eng.limits().max_tcp_mem_bytes, 16 * 1024 * 1024);
        // Forwarding listeners count toward active_host_fds().
        assert_eq!(eng.active_host_fds(), 2);
        let sock = eng.new_smol_tcp_socket(eng.choose_tcp_buf_size().unwrap());
        assert_eq!(sock.recv_capacity(), 512 * 1024);
        assert_eq!(sock.send_capacity(), 512 * 1024);
    }

    #[test]
    fn immediate_sub_ms_tcp_rst_for_unknown_post_fork_packets_and_no_rst_on_rst() {
        use std::sync::atomic::AtomicUsize;

        let ch = NetChannel::new();
        let rx_wakes = Arc::new(AtomicUsize::new(0));
        let rx_wakes_cb = Arc::clone(&rx_wakes);
        ch.set_wake_guest_rx(Arc::new(move || {
            rx_wakes_cb.fetch_add(1, Ordering::AcqRel);
        }));
        let mut eng = NetEngine::bind(Arc::clone(&ch), DEFAULT_GUEST_MAC, &[], false).unwrap();
        let mut ev = Vec::new();
        let mut tx = Vec::new();
        let mut gc = StdInstant::now();

        let ext_ip = Ipv4Addr::new(93, 184, 216, 34);
        let guest_mac = [0x02, 0xdc, 0x72, 0xaa, 0xbb, 0xcc];

        // Warm up once before timing.
        let check_rst = |eng: &mut NetEngine,
                         ch: &Arc<NetChannel>,
                         ev: &mut Vec<PollEvent>,
                         tx: &mut Vec<NetPacket>,
                         gc: &mut StdInstant,
                         frame: Vec<u8>,
                         expect_src_ip: Ipv4Addr,
                         expect_src_port: u16,
                         expect_dst_port: u16,
                         expect_ack_flag: bool,
                         expect_seq: i32,
                         expect_ack: i32| {
            let wakes_before = rx_wakes.load(Ordering::Acquire);
            let t0 = StdInstant::now();
            ch.push_tx_from_guest(frame);
            eng.step(ev, tx, gc, false);
            let elapsed = t0.elapsed();
            assert!(
                elapsed < Duration::from_millis(10),
                "RST synthesis took too long: {elapsed:?}"
            );
            assert!(
                rx_wakes.load(Ordering::Acquire) > wakes_before,
                "guest RX must be woken for synthesized RST"
            );
            let reply = ch.pop_rx_for_guest().expect("expected immediate TCP RST");
            assert!(ch.pop_rx_for_guest().is_none(), "expected exactly 1 RST frame");
            let reth = EthernetFrame::new_checked(&reply).unwrap();
            assert_eq!(reth.src_addr().0, ROUTER_MAC);
            assert_eq!(reth.dst_addr().0, guest_mac);
            assert_eq!(reth.ethertype(), EthernetProtocol::Ipv4);
            let rip = Ipv4Packet::new_checked(reth.payload()).unwrap();
            assert!(rip.verify_checksum(), "IPv4 checksum must be valid");
            assert_eq!(std_ipv4(rip.src_addr()), expect_src_ip);
            assert_eq!(std_ipv4(rip.dst_addr()), GUEST_IP);
            assert_eq!(rip.next_header(), IpProtocol::Tcp);
            let rtcp = TcpPacket::new_checked(rip.payload()).unwrap();
            assert!(
                rtcp.verify_checksum(
                    &IpAddress::Ipv4(rip.src_addr()),
                    &IpAddress::Ipv4(rip.dst_addr()),
                ),
                "TCP checksum must be valid"
            );
            assert!(rtcp.rst(), "RST flag must be set");
            assert!(!rtcp.syn(), "SYN flag must be clear");
            assert!(!rtcp.fin(), "FIN flag must be clear");
            assert_eq!(rtcp.ack(), expect_ack_flag);
            assert_eq!(rtcp.src_port(), expect_src_port);
            assert_eq!(rtcp.dst_port(), expect_dst_port);
            assert_eq!(rtcp.seq_number().0, expect_seq);
            if expect_ack_flag {
                assert_eq!(rtcp.ack_number().0, expect_ack);
            }
            elapsed
        };

        // 1. Bare ACK (stale post-fork established socket): RFC 9293 -> RST (no ACK), seq = incoming.ack.
        let ack_pkt = make_tcp_eth(
            guest_mac,
            ROUTER_MAC,
            GUEST_IP,
            40001,
            ext_ip,
            443,
            TcpControl::None,
            1000,
            Some(7777),
            &[],
        );
        check_rst(&mut eng, &ch, &mut ev, &mut tx, &mut gc, ack_pkt, ext_ip, 443, 40001, false, 7777, 0);

        // 2. PSH+ACK with payload: RFC 9293 -> RST (no ACK), seq = incoming.ack.
        let mut psh_ack = make_tcp_eth(
            guest_mac,
            ROUTER_MAC,
            GUEST_IP,
            40002,
            ext_ip,
            443,
            TcpControl::Psh,
            2000,
            Some(8888),
            b"GET / HTTP/1.1\r\n",
        );
        // Run 5 warm RST iterations and assert median latency is well under 1 ms
        // (avoids single-sample OS thread preemption flakes under parallel `cargo test`).
        let mut samples = [Duration::ZERO; 5];
        for sample in &mut samples {
            *sample = check_rst(
                &mut eng,
                &ch,
                &mut ev,
                &mut tx,
                &mut gc,
                psh_ack.clone(),
                ext_ip,
                443,
                40002,
                false,
                8888,
                0,
            );
        }
        samples.sort();
        assert!(
            samples[2] < Duration::from_millis(1),
            "median warm RST must be < 1 ms, got {:?} (all={samples:?})",
            samples[2]
        );

        // 3. FIN+ACK: RFC 9293 -> RST (no ACK), seq = incoming.ack.
        let fin_ack = make_tcp_eth(
            guest_mac,
            ROUTER_MAC,
            GUEST_IP,
            40003,
            ext_ip,
            80,
            TcpControl::Fin,
            3000,
            Some(9999),
            &[],
        );
        check_rst(&mut eng, &ch, &mut ev, &mut tx, &mut gc, fin_ack, ext_ip, 80, 40003, false, 9999, 0);

        // 4. SYN+ACK: RFC 9293 -> RST (no ACK), seq = incoming.ack.
        let syn_ack = make_tcp_eth(
            guest_mac,
            ROUTER_MAC,
            GUEST_IP,
            40004,
            ext_ip,
            8443,
            TcpControl::Syn,
            4000,
            Some(12345),
            &[],
        );
        check_rst(&mut eng, &ch, &mut ev, &mut tx, &mut gc, syn_ack, ext_ip, 8443, 40004, false, 12345, 0);

        // 5. Bare data without ACK (PSH only): RFC 9293 -> RST|ACK, seq = 0, ack = seq + payload_len.
        let bare_data = make_tcp_eth(
            guest_mac,
            ROUTER_MAC,
            GUEST_IP,
            40005,
            ext_ip,
            8080,
            TcpControl::Psh,
            5000,
            None,
            b"hello-world!!",
        );
        check_rst(
            &mut eng,
            &ch,
            &mut ev,
            &mut tx,
            &mut gc,
            bare_data,
            ext_ip,
            8080,
            40005,
            true,
            0,
            5013,
        );

        // 6. Bare FIN without ACK (FIN + 5B payload): RFC 9293 -> RST|ACK, seq = 0, ack = seq + 5 + 1.
        let bare_fin = make_tcp_eth(
            guest_mac,
            ROUTER_MAC,
            GUEST_IP,
            40006,
            ext_ip,
            8080,
            TcpControl::Fin,
            6000,
            None,
            b"12345",
        );
        check_rst(
            &mut eng,
            &ch,
            &mut ev,
            &mut tx,
            &mut gc,
            bare_fin,
            ext_ip,
            8080,
            40006,
            true,
            0,
            6006,
        );

        // 7. Stale pre-fork inbound connection to GATEWAY_IP also gets immediate RST.
        let stale_gw = make_tcp_eth(
            guest_mac,
            ROUTER_MAC,
            GUEST_IP,
            1023,
            GATEWAY_IP,
            45123,
            TcpControl::Psh,
            7000,
            Some(3333),
            b"stale",
        );
        check_rst(
            &mut eng,
            &ch,
            &mut ev,
            &mut tx,
            &mut gc,
            stale_gw,
            GATEWAY_IP,
            45123,
            1023,
            false,
            3333,
            0,
        );

        // 8. Incoming RST and RST+ACK MUST be dropped silently (NEVER send RST-on-RST!).
        let rst_only = make_tcp_eth(
            guest_mac,
            ROUTER_MAC,
            GUEST_IP,
            40007,
            ext_ip,
            443,
            TcpControl::Rst,
            9000,
            None,
            &[],
        );
        ch.push_tx_from_guest(rst_only);
        eng.step(&mut ev, &mut tx, &mut gc, false);
        assert!(ch.pop_rx_for_guest().is_none(), "must never send RST-on-RST");

        let rst_ack = make_tcp_eth(
            guest_mac,
            ROUTER_MAC,
            GUEST_IP,
            40008,
            ext_ip,
            443,
            TcpControl::Rst,
            9001,
            Some(9002),
            &[],
        );
        ch.push_tx_from_guest(rst_ack);
        eng.step(&mut ev, &mut tx, &mut gc, false);
        assert!(ch.pop_rx_for_guest().is_none(), "must never send RST-on-RST+ACK");

        // 9. Normal SYN to a live outbound session is unaffected (does not synthesize immediate RST).
        let srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let srv_port = srv.local_addr().unwrap().port();
        let (stream, _) = connect_nonblocking_tcp(Ipv4Addr::LOCALHOST, srv_port).unwrap();
        let syn_frame = make_tcp_syn_eth(GUEST_IP, 40009, ext_ip, 80, 12000);
        assert!(eng.register_outbound_tcp(
            GUEST_IP,
            40009,
            ext_ip,
            80,
            stream,
            true,
            12001,
            syn_frame.clone(),
        ));
        ch.push_tx_from_guest(syn_frame);
        eng.step(&mut ev, &mut tx, &mut gc, false);
        while let Some(f) = ch.pop_rx_for_guest() {
            let reth = EthernetFrame::new_checked(&f).unwrap();
            if reth.ethertype() == EthernetProtocol::Ipv4 {
                let rip = Ipv4Packet::new_checked(reth.payload()).unwrap();
                if rip.next_header() == IpProtocol::Tcp {
                    let rtcp = TcpPacket::new_checked(rip.payload()).unwrap();
                    assert!(!rtcp.rst(), "normal SYN must not be RST");
                }
            }
        }
        // Clean up the prior connecting session so its async SYN-ACK cannot race with broadcast drop checks.
        if let Some(&tok) = eng.tcp_by_tuple.get(&(GUEST_IP, 40009, ext_ip, 80)) {
            eng.remove_tcp_session(tok);
        }
        while ch.pop_rx_for_guest().is_some() {}

        // Corrupt checksum frame is silently dropped without RST.
        let last = psh_ack.len() - 1;
        psh_ack[last] ^= 0xff;
        ch.push_tx_from_guest(psh_ack);
        eng.step(&mut ev, &mut tx, &mut gc, false);
        assert!(ch.pop_rx_for_guest().is_none());

        // 10. L2 broadcast/multicast eth_dst, multicast/zero eth_src, and subnet broadcast 10.0.2.255
        // MUST be dropped silently without synthesizing RST.
        let ignored_frames = [
            make_tcp_eth(
                guest_mac,
                [0xff; 6],
                GUEST_IP,
                40010,
                ext_ip,
                443,
                TcpControl::None,
                10,
                Some(20),
                &[],
            ),
            make_tcp_eth(
                guest_mac,
                [0x01, 0x00, 0x5e, 0x00, 0x00, 0x01],
                GUEST_IP,
                40011,
                ext_ip,
                443,
                TcpControl::None,
                10,
                Some(20),
                &[],
            ),
            make_tcp_eth(
                [0x01, 0x02, 0x03, 0x04, 0x05, 0x06],
                ROUTER_MAC,
                GUEST_IP,
                40012,
                ext_ip,
                443,
                TcpControl::None,
                10,
                Some(20),
                &[],
            ),
            make_tcp_eth(
                [0; 6],
                ROUTER_MAC,
                GUEST_IP,
                40013,
                ext_ip,
                443,
                TcpControl::None,
                10,
                Some(20),
                &[],
            ),
            make_tcp_eth(
                guest_mac,
                ROUTER_MAC,
                GUEST_IP,
                40014,
                SUBNET_BCAST_IP,
                443,
                TcpControl::None,
                10,
                Some(20),
                &[],
            ),
        ];
        for f in ignored_frames {
            ch.push_tx_from_guest(f);
            eng.step(&mut ev, &mut tx, &mut gc, false);
            assert!(
                ch.pop_rx_for_guest().is_none(),
                "must not synthesize RST for broadcast/multicast/zero MAC or subnet broadcast"
            );
        }
    }

    #[test]
    fn tcp_memory_budget_adaptive_stepdown_deferred_connect_and_ephem_ports() {
        let ch = NetChannel::new();
        let quota = NetQuotaConfig {
            tcp_buf_size: 256 * 1024,
            max_tcp_mem_bytes: 2 * 1024 * 1024, // 2 MiB budget
            ..Default::default()
        };
        let mut eng =
            NetEngine::bind_with_quotas(Arc::clone(&ch), DEFAULT_GUEST_MAC, &[], false, quota)
                .unwrap();

        // 1. Half-open connecting outbound session allocates 0 bytes of smoltcp buffer!
        let srv = TcpListener::bind("127.0.0.1:0").unwrap();
        srv.set_nonblocking(true).unwrap();
        let srv_port = srv.local_addr().unwrap().port();
        let ext_ip = Ipv4Addr::new(93, 184, 216, 34);
        let (c_stream, _) = connect_nonblocking_tcp(Ipv4Addr::LOCALHOST, srv_port).unwrap();
        let syn_conn = make_tcp_syn_eth(GUEST_IP, 41000, ext_ip, 443, 1000);
        assert!(eng.register_outbound_tcp(
            GUEST_IP,
            41000,
            ext_ip,
            443,
            c_stream,
            true,
            1001,
            syn_conn,
        ));
        assert_eq!(
            eng.tcp_buf_bytes_used, 0,
            "half-open connecting session must not allocate smoltcp buffers"
        );
        let conn_tok = *eng
            .tcp_by_tuple
            .get(&(GUEST_IP, 41000, ext_ip, 443))
            .unwrap();
        eng.remove_tcp_session(conn_tok);
        let _ = srv.accept();

        // 2. Adaptive step-down from 256 KiB -> smaller sizes -> hard cap without exceeding 2 MiB.
        let mut allocated_sizes = Vec::new();
        let mut accepted = Vec::new();
        let mut created_tokens = Vec::new();
        for i in 0u16..32 {
            let (s, _) = connect_nonblocking_tcp(Ipv4Addr::LOCALHOST, srv_port).unwrap();
            if let Ok((a, _)) = srv.accept() {
                accepted.push(a);
            }
            let port = 42000 + i;
            let syn = make_tcp_syn_eth(GUEST_IP, port, ext_ip, 80, 5000 + i as i32);
            let before = eng.tcp_buf_bytes_used;
            if eng.register_outbound_tcp(
                GUEST_IP,
                port,
                ext_ip,
                80,
                s,
                false,
                5001 + i as i32,
                syn,
            ) {
                let delta = eng.tcp_buf_bytes_used - before;
                allocated_sizes.push(delta / 2);
                let tok = *eng.tcp_by_tuple.get(&(GUEST_IP, port, ext_ip, 80)).unwrap();
                created_tokens.push(tok);
                assert!(eng.tcp_buf_bytes_used <= 2 * 1024 * 1024);
            } else {
                // Budget exhausted -> verify remaining < 2 * MIN_TCP_BUF_BYTES.
                assert!(
                    (2 * 1024 * 1024) - eng.tcp_buf_bytes_used < MIN_TCP_BUF_BYTES * 2,
                    "rejected prematurely with {} bytes remaining",
                    (2 * 1024 * 1024) - eng.tcp_buf_bytes_used
                );
                break;
            }
        }
        assert!(allocated_sizes.len() >= 8);
        assert_eq!(allocated_sizes[0], 256 * 1024, "first stream must get full 256 KiB");
        assert!(
            allocated_sizes
                .iter()
                .any(|&sz| (MIN_TCP_BUF_BYTES..256 * 1024).contains(&sz)),
            "expected adaptive step-down below 256 KiB, got {allocated_sizes:?}"
        );
        assert!(eng.choose_tcp_buf_size().is_none(), "budget should be saturated");

        // 2b. Deferred connecting session completing under saturated max_tcp_mem_bytes MUST emit RST!
        eng.phy.clear_egress();
        while ch.pop_rx_for_guest().is_some() {}
        let (sat_stream, _) = connect_nonblocking_tcp(Ipv4Addr::LOCALHOST, srv_port).unwrap();
        if let Ok((a, _)) = srv.accept() {
            accepted.push(a);
        }
        let sat_syn = make_tcp_syn_eth(GUEST_IP, 43999, ext_ip, 443, 9900);
        assert!(eng.register_outbound_tcp(
            GUEST_IP,
            43999,
            ext_ip,
            443,
            sat_stream,
            true,
            9901,
            sat_syn,
        ));
        let sat_tok = *eng
            .tcp_by_tuple
            .get(&(GUEST_IP, 43999, ext_ip, 443))
            .unwrap();
        eng.handle_tcp_host_event(PollEvent {
            token: sat_tok,
            readable: false,
            writable: true,
            hup_or_err: false,
        });
        eng.flush_egress_to_guest();
        assert!(!eng.tcp_sessions.contains_key(&sat_tok));
        assert!(!eng.tcp_by_tuple.contains_key(&(GUEST_IP, 43999, ext_ip, 443)));
        let rst_frame = ch
            .pop_rx_for_guest()
            .expect("expected immediate RST when deferred connect finishes under saturated TCP budget");
        let reth = EthernetFrame::new_checked(&rst_frame).unwrap();
        let rip = Ipv4Packet::new_checked(reth.payload()).unwrap();
        let rtcp = TcpPacket::new_checked(rip.payload()).unwrap();
        assert!(rtcp.rst() && rtcp.ack());
        assert_eq!(rtcp.src_port(), 443);
        assert_eq!(rtcp.dst_port(), 43999);
        assert_eq!(rtcp.ack_number().0, 9901);

        // Closing all sessions reclaims 100% of tracked TCP buffer memory.
        for tok in created_tokens {
            eng.remove_tcp_session(tok);
        }
        assert_eq!(eng.tcp_buf_bytes_used, 0);
        assert_eq!(eng.choose_tcp_buf_size(), Some(256 * 1024));
        drop(accepted);

        // 3. O(1) ephemeral port allocator returns None when exhausted and reclaims freed ports.
        let mut ports = Vec::with_capacity(32767);
        for _ in 0..32767 {
            ports.push(eng.alloc_ephemeral_port().expect("should allocate unique port"));
        }
        assert!(eng.alloc_ephemeral_port().is_none(), "must return None when exhausted");
        let freed = ports[123];
        eng.used_ephem_ports.remove(&freed);
        assert_eq!(eng.alloc_ephemeral_port(), Some(freed));
    }

    #[test]
    fn egress_public_only_blocks_private_tcp_with_rst_and_filters_udp_dns_rebinding() {
        let ch = NetChannel::new();
        let pol = EgressPolicy::from_spec("public-only").unwrap();
        let mut eng = NetEngine::bind_with_policy(
            Arc::clone(&ch),
            DEFAULT_GUEST_MAC,
            &[],
            NetQuotaConfig::default(),
            pol,
        )
        .unwrap();
        let mut ev = Vec::new();
        let mut tx = Vec::new();
        let mut gc = StdInstant::now();

        // Private RFC 1918, CGNAT, IMDS, and loopback SYN packets must all receive immediate TCP RST.
        for (i, dst_ip) in [
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(172, 16, 0, 1),
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::new(100, 64, 0, 1),
            Ipv4Addr::new(169, 254, 169, 254),
            Ipv4Addr::new(127, 0, 0, 1),
        ]
        .into_iter()
        .enumerate()
        {
            let sport = 54000 + i as u16;
            let syn = make_tcp_syn_eth(GUEST_IP, sport, dst_ip, 80, 1000 + i as i32);
            ch.push_tx_from_guest(syn);
            eng.step(&mut ev, &mut tx, &mut gc, false);
            let rst = ch
                .pop_rx_for_guest()
                .unwrap_or_else(|| panic!("expected TCP RST for blocked {dst_ip}"));
            let eth = EthernetFrame::new_checked(&rst).unwrap();
            let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
            let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
            assert!(tcp.rst() && tcp.ack(), "expected RST+ACK for {dst_ip}");
            assert_eq!(std_ipv4(ip.src_addr()), dst_ip);
            assert_eq!(tcp.dst_port(), sport);
        }
        assert!(eng.tcp_sessions.is_empty());

        // UDP DNS reply resolving to 169.254.169.254 must be rewritten to RFC 1035 REFUSED.
        let fake_dns = UdpSocket::bind("127.0.0.1:0").unwrap();
        let fake_dns_port = fake_dns.local_addr().unwrap().port();
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_nonblocking(true).unwrap();
        let local_addr = sock.local_addr().unwrap();
        let tok = eng.alloc_udp_token();
        eng.poller.register(sock.as_raw_fd(), tok, EV_READ).unwrap();
        eng.udp_outbound_by_token.insert(
            tok,
            UdpOutboundSession {
                guest_src_ip: GUEST_IP,
                guest_src_port: 55123,
                virtual_dst_ip: DNS_IP,
                virtual_dst_port: 53,
                expected_peer: SocketAddrV4::new(Ipv4Addr::LOCALHOST, fake_dns_port),
                traffic_class: TrafficClass::OutboundPublic,
                is_dns: true,
                pending_dns: PendingDnsTracker::default(),
                socket: sock,
                last_active: StdInstant::now(),
            },
        );
        eng.sync_active_udp();

        let build_a_reply = |id: u16, ip: Ipv4Addr| -> Vec<u8> {
            let mut p = Vec::new();
            p.extend_from_slice(&id.to_be_bytes());
            p.extend_from_slice(&0x8180u16.to_be_bytes());
            p.extend_from_slice(&1u16.to_be_bytes());
            p.extend_from_slice(&1u16.to_be_bytes());
            p.extend_from_slice(&0u16.to_be_bytes());
            p.extend_from_slice(&0u16.to_be_bytes());
            p.extend_from_slice(b"\x04rebd\x07example\x00");
            p.extend_from_slice(&1u16.to_be_bytes());
            p.extend_from_slice(&1u16.to_be_bytes());
            p.extend_from_slice(&[0xc0, 0x0c]);
            p.extend_from_slice(&1u16.to_be_bytes());
            p.extend_from_slice(&1u16.to_be_bytes());
            p.extend_from_slice(&60u32.to_be_bytes());
            p.extend_from_slice(&4u16.to_be_bytes());
            p.extend_from_slice(&ip.octets());
            p
        };

        // 1. Rebinding reply -> 169.254.169.254 must become REFUSED (RCODE=5, ANCOUNT=0).
        let evil = build_a_reply(0xabcd, Ipv4Addr::new(169, 254, 169, 254));
        fake_dns.send_to(&evil, local_addr).unwrap();
        let mut got = None;
        let deadline = StdInstant::now() + Duration::from_secs(1);
        while got.is_none() && StdInstant::now() < deadline {
            eng.step(&mut ev, &mut tx, &mut gc, false);
            got = ch.pop_rx_for_guest();
            if got.is_none() {
                thread::sleep(Duration::from_millis(1));
            }
        }
        let frame = got.expect("expected REFUSED DNS reply");
        let eth = EthernetFrame::new_checked(&frame).unwrap();
        let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
        let udp = UdpPacket::new_checked(ip.payload()).unwrap();
        let dns = udp.payload();
        assert_eq!(&dns[0..2], &0xabcdu16.to_be_bytes());
        assert_eq!(u16::from_be_bytes([dns[2], dns[3]]) & 0x000f, 5);
        assert_eq!(u16::from_be_bytes([dns[6], dns[7]]), 0);

        // 2. Public reply -> 93.184.216.34 passes intact.
        let good = build_a_reply(0x1357, Ipv4Addr::new(93, 184, 216, 34));
        fake_dns.send_to(&good, local_addr).unwrap();
        let mut got_ok = None;
        let deadline = StdInstant::now() + Duration::from_secs(1);
        while got_ok.is_none() && StdInstant::now() < deadline {
            eng.step(&mut ev, &mut tx, &mut gc, false);
            got_ok = ch.pop_rx_for_guest();
            if got_ok.is_none() {
                thread::sleep(Duration::from_millis(1));
            }
        }
        let frame = got_ok.expect("expected public DNS reply");
        let eth = EthernetFrame::new_checked(&frame).unwrap();
        let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
        let udp = UdpPacket::new_checked(ip.payload()).unwrap();
        assert_eq!(udp.payload(), good.as_slice());
    }

    #[test]
    fn egress_tcp_dns_reply_inspection_and_active_conn_rate_ceilings() {
        let ch = NetChannel::new();
        let pol = EgressPolicy::from_spec("public-only,max-conns=1,max-conn-rate=10,max-conn-burst=1")
            .unwrap();
        let mut eng = NetEngine::bind_with_policy(
            Arc::clone(&ch),
            DEFAULT_GUEST_MAC,
            &[],
            NetQuotaConfig::default(),
            pol,
        )
        .unwrap();

        // Build a synthetic TCP DNS-over-TCP session to port 53 and verify private A reply is refused.
        let srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let srv_port = srv.local_addr().unwrap().port();
        let srv_thread = thread::spawn(move || {
            let (mut s, _) = srv.accept().unwrap();
            let mut reply = Vec::new();
            reply.extend_from_slice(&0x7777u16.to_be_bytes());
            reply.extend_from_slice(&0x8180u16.to_be_bytes());
            reply.extend_from_slice(&1u16.to_be_bytes());
            reply.extend_from_slice(&1u16.to_be_bytes());
            reply.extend_from_slice(&0u16.to_be_bytes());
            reply.extend_from_slice(&0u16.to_be_bytes());
            reply.extend_from_slice(b"\x03bad\x07example\x00");
            reply.extend_from_slice(&1u16.to_be_bytes());
            reply.extend_from_slice(&1u16.to_be_bytes());
            reply.extend_from_slice(&[0xc0, 0x0c]);
            reply.extend_from_slice(&1u16.to_be_bytes());
            reply.extend_from_slice(&1u16.to_be_bytes());
            reply.extend_from_slice(&60u32.to_be_bytes());
            reply.extend_from_slice(&4u16.to_be_bytes());
            reply.extend_from_slice(&[10, 0, 0, 1]);
            let mut framed = Vec::with_capacity(2 + reply.len());
            framed.extend_from_slice(&(reply.len() as u16).to_be_bytes());
            framed.extend_from_slice(&reply);
            // Send split across two writes to test TCP reassembly.
            s.write_all(&framed[..5]).unwrap();
            thread::sleep(Duration::from_millis(5));
            s.write_all(&framed[5..]).unwrap();
            let _ = s.shutdown(Shutdown::Write);
            thread::sleep(Duration::from_millis(50));
        });

        let (stream, _) = connect_nonblocking_tcp(Ipv4Addr::LOCALHOST, srv_port).unwrap();
        let mut guest_phy = VirtioPhy::new();
        let mut gcfg =
            IfaceConfig::new(HardwareAddress::Ethernet(EthernetAddress(DEFAULT_GUEST_MAC)));
        gcfg.random_seed = 0x4242;
        let mut guest_iface = Interface::new(gcfg, &mut guest_phy, SmolInstant::from_millis(0));
        guest_iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::Ipv4(smol_ipv4(GUEST_IP)), 24));
        });
        let _ = guest_iface
            .routes_mut()
            .add_default_ipv4_route(smol_ipv4(GATEWAY_IP));
        let mut guest_socks = SocketSet::new(vec![]);
        let mut gsock = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 4096]),
            TcpSocketBuffer::new(vec![0u8; 4096]),
        );
        gsock
            .connect(
                guest_iface.context(),
                IpEndpoint::new(IpAddress::Ipv4(smol_ipv4(DNS_IP)), 53),
                56000,
            )
            .unwrap();
        let gsock_h = guest_socks.add(gsock);
        // Pump ARP between guest_iface and eng until guest emits the real TCP SYN frame.
        let mut ev = Vec::new();
        let mut tx = Vec::new();
        let mut gc = StdInstant::now();
        let mut syn_frame = None;
        for step_ms in 0i64..20 {
            guest_iface.poll(
                SmolInstant::from_millis(step_ms),
                &mut guest_phy,
                &mut guest_socks,
            );
            while let Some(f) = guest_phy.egress.pop_front() {
                if let Ok(eth) = EthernetFrame::new_checked(&f) {
                    if eth.ethertype() == EthernetProtocol::Ipv4 {
                        syn_frame = Some(f);
                        break;
                    }
                }
                ch.push_tx_from_guest(f);
            }
            if syn_frame.is_some() {
                break;
            }
            eng.step(&mut ev, &mut tx, &mut gc, false);
            while let Some(f) = ch.pop_rx_for_guest() {
                guest_phy.ingress.push_back(f);
            }
        }
        let syn_frame = syn_frame.expect("guest TCP SYN");
        assert!(eng.register_outbound_tcp(
            GUEST_IP,
            56000,
            DNS_IP,
            53,
            stream,
            true,
            1,
            syn_frame,
        ));
        assert_eq!(eng.active_outbound_conns(), 1);

        // Second outbound SYN must be rejected immediately by max-conns=1 ceiling with TCP RST.
        let syn2 = make_tcp_syn_eth(GUEST_IP, 56001, Ipv4Addr::new(93, 184, 216, 34), 443, 500);
        ch.push_tx_from_guest(syn2);
        eng.step(&mut ev, &mut tx, &mut gc, false);
        let mut saw_ceiling_rst = false;
        let mut received = Vec::new();
        let deadline = StdInstant::now() + Duration::from_secs(2);
        let mut tick = 25i64;
        while StdInstant::now() < deadline {
            eng.step(&mut ev, &mut tx, &mut gc, false);
            while let Some(f) = ch.pop_rx_for_guest() {
                if let Ok(eth) = EthernetFrame::new_checked(&f) {
                    if let Ok(ip) = Ipv4Packet::new_checked(eth.payload()) {
                        if ip.next_header() == IpProtocol::Tcp {
                            if let Ok(tcp) = TcpPacket::new_checked(ip.payload()) {
                                if tcp.rst() && tcp.dst_port() == 56001 {
                                    saw_ceiling_rst = true;
                                    continue;
                                }
                            }
                        }
                    }
                }
                guest_phy.ingress.push_back(f);
            }
            guest_iface.poll(SmolInstant::from_millis(tick), &mut guest_phy, &mut guest_socks);
            while let Some(f) = guest_phy.egress.pop_front() {
                ch.push_tx_from_guest(f);
            }
            let s = guest_socks.get_mut::<TcpSocket>(gsock_h);
            let mut tmp = [0u8; 256];
            while s.can_recv() {
                let n = s.recv_slice(&mut tmp).unwrap_or(0);
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&tmp[..n]);
            }
            if received.len() >= 14 {
                break;
            }
            tick += 1;
            thread::sleep(Duration::from_millis(2));
        }
        assert!(saw_ceiling_rst, "expected RST from max-conns=1 ceiling");
        assert!(received.len() >= 14, "expected TCP DNS REFUSED reply, got {} bytes", received.len());
        let msg_len = u16::from_be_bytes([received[0], received[1]]) as usize;
        assert_eq!(received.len(), 2 + msg_len);
        let dns = &received[2..];
        assert_eq!(&dns[0..2], &0x7777u16.to_be_bytes());
        assert_eq!(u16::from_be_bytes([dns[2], dns[3]]) & 0x000f, 5);
        assert_eq!(u16::from_be_bytes([dns[6], dns[7]]), 0);
        let snap = eng.metrics().snapshot();
        assert_eq!(snap.blocked_conns, 1, "expected 1 blocked conn from max-conns=1");
        assert_eq!(snap.dns_refused, 1, "expected 1 refused TCP DNS reply");
        assert!(snap.tx_packets > 0 && snap.rx_packets > 0);
        drop(eng);
        let _ = srv_thread.join();
    }

    #[test]
    fn net_metrics_classifies_public_internal_inbound_and_excludes_agent_loopback() {
        let ch = NetChannel::new();
        let agent_fwd = ForwardSpec {
            proto: ForwardProto::Tcp,
            host_ip: Ipv4Addr::LOCALHOST,
            host_port: 0,
            host_unix_path: None,
            guest_ip: GUEST_IP,
            guest_port: AGENT_PORT,
        };
        let app_fwd = ForwardSpec {
            proto: ForwardProto::Tcp,
            host_ip: Ipv4Addr::LOCALHOST,
            host_port: 0,
            host_unix_path: None,
            guest_ip: GUEST_IP,
            guest_port: 8080,
        };
        let udp_fwd = ForwardSpec {
            proto: ForwardProto::Udp,
            host_ip: Ipv4Addr::LOCALHOST,
            host_port: 0,
            host_unix_path: None,
            guest_ip: GUEST_IP,
            guest_port: 9090,
        };
        // Mark 93.184.216.0/24 as configured internal CIDR while 1.1.1.1 stays public.
        let pol = EgressPolicy::from_spec("public-only,internal=93.184.216.0/24").unwrap();
        let mut eng = NetEngine::bind_with_policy(
            Arc::clone(&ch),
            DEFAULT_GUEST_MAC,
            &[agent_fwd, app_fwd, udp_fwd],
            NetQuotaConfig::default(),
            pol,
        )
        .unwrap();
        let metrics = eng.metrics();
        let agent_host_port = eng.bound_tcp_port(0).unwrap();
        let app_host_port = eng.bound_tcp_port(1).unwrap();
        let udp_host_port = eng.bound_udp_port(0).unwrap();

        // Build a guest smoltcp stack so TCP handshakes + payloads are 100% real.
        let mut guest_phy = VirtioPhy::new();
        let mut gcfg =
            IfaceConfig::new(HardwareAddress::Ethernet(EthernetAddress(DEFAULT_GUEST_MAC)));
        gcfg.random_seed = 0x5151;
        let mut guest_iface = Interface::new(gcfg, &mut guest_phy, SmolInstant::from_millis(0));
        guest_iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::Ipv4(smol_ipv4(GUEST_IP)), 24));
        });
        let _ = guest_iface
            .routes_mut()
            .add_default_ipv4_route(smol_ipv4(GATEWAY_IP));
        let mut guest_socks = SocketSet::new(vec![]);

        let mut agent_listen = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 4096]),
            TcpSocketBuffer::new(vec![0u8; 4096]),
        );
        agent_listen.listen(AGENT_PORT).unwrap();
        let agent_h = guest_socks.add(agent_listen);

        let mut app_listen = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 4096]),
            TcpSocketBuffer::new(vec![0u8; 4096]),
        );
        app_listen.listen(8080).unwrap();
        let app_h = guest_socks.add(app_listen);

        let mut ev = Vec::new();
        let mut tx = Vec::new();
        let mut gc = StdInstant::now();
        let mut tick = 1i64;

        let pump_both = |eng: &mut NetEngine,
                         ch: &NetChannel,
                         guest_iface: &mut Interface,
                         guest_phy: &mut VirtioPhy,
                         guest_socks: &mut SocketSet<'static>,
                         ev: &mut Vec<PollEvent>,
                         tx: &mut Vec<NetPacket>,
                         gc: &mut StdInstant,
                         tick: &mut i64| {
            eng.step(ev, tx, gc, false);
            while let Some(f) = ch.pop_rx_for_guest() {
                guest_phy.ingress.push_back(f);
            }
            guest_iface.poll(SmolInstant::from_millis(*tick), guest_phy, guest_socks);
            *tick += 1;
            while let Some(f) = guest_phy.egress.pop_front() {
                ch.push_tx_from_guest(f);
            }
            eng.step(ev, tx, gc, false);
            while let Some(f) = ch.pop_rx_for_guest() {
                guest_phy.ingress.push_back(f);
            }
        };

        // 1. Inbound loopback agent port 1023 must NOT bill to inbound or public/internal byte counters.
        let mut agent_client = TcpStream::connect((Ipv4Addr::LOCALHOST, agent_host_port)).unwrap();
        agent_client.set_nonblocking(true).unwrap();
        let agent_req = b"AGENT_EXEC_REQ_PAYLOAD_32_BYTES!";
        let agent_rsp = b"AGENT_EXEC_RSP_PAYLOAD_28B!!";
        let mut agent_sent = false;
        let mut agent_guest_replied = false;
        let mut agent_got = Vec::new();
        let deadline = StdInstant::now() + Duration::from_secs(2);
        while StdInstant::now() < deadline && agent_got.len() < agent_rsp.len() {
            if !agent_sent && agent_client.write_all(agent_req).is_ok() {
                agent_sent = true;
            }
            pump_both(
                &mut eng,
                &ch,
                &mut guest_iface,
                &mut guest_phy,
                &mut guest_socks,
                &mut ev,
                &mut tx,
                &mut gc,
                &mut tick,
            );
            let gs = guest_socks.get_mut::<TcpSocket>(agent_h);
            if gs.can_recv() && !agent_guest_replied {
                let mut tmp = [0u8; 64];
                if let Ok(n) = gs.recv_slice(&mut tmp) {
                    if n >= agent_req.len() {
                        gs.send_slice(agent_rsp).unwrap();
                        agent_guest_replied = true;
                    }
                }
            }
            let mut rbuf = [0u8; 64];
            if let Ok(n) = agent_client.read(&mut rbuf) {
                agent_got.extend_from_slice(&rbuf[..n]);
            }
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(agent_got, agent_rsp);
        let snap_after_agent = metrics.snapshot();
        assert_eq!(snap_after_agent.inbound_tx_bytes, 0);
        assert_eq!(snap_after_agent.inbound_rx_bytes, 0);
        assert_eq!(snap_after_agent.tx_bytes_public, 0);
        assert_eq!(snap_after_agent.rx_bytes_public, 0);
        assert_eq!(snap_after_agent.tx_bytes_internal, 0);
        assert_eq!(snap_after_agent.rx_bytes_internal, 0);
        assert_eq!(snap_after_agent.active_tcp, 1);
        drop(agent_client);

        // 2. Normal inbound TCP port forward (guest port 8080) MUST record inbound_rx/tx_bytes.
        let mut app_client = TcpStream::connect((Ipv4Addr::LOCALHOST, app_host_port)).unwrap();
        app_client.set_nonblocking(true).unwrap();
        let app_req = b"GET /health HTTP/1.1\r\n\r\n"; // 24 bytes host -> guest
        let app_rsp = b"HTTP/1.1 200 OK\r\n\r\n"; // 19 bytes guest -> host
        app_client.write_all(app_req).unwrap();
        let mut app_replied = false;
        let mut app_got = Vec::new();
        let deadline = StdInstant::now() + Duration::from_secs(2);
        while StdInstant::now() < deadline && app_got.len() < app_rsp.len() {
            pump_both(
                &mut eng,
                &ch,
                &mut guest_iface,
                &mut guest_phy,
                &mut guest_socks,
                &mut ev,
                &mut tx,
                &mut gc,
                &mut tick,
            );
            let gs = guest_socks.get_mut::<TcpSocket>(app_h);
            if gs.can_recv() && !app_replied {
                let mut tmp = [0u8; 64];
                if let Ok(n) = gs.recv_slice(&mut tmp) {
                    if n >= app_req.len() {
                        gs.send_slice(app_rsp).unwrap();
                        app_replied = true;
                    }
                }
            }
            let mut rbuf = [0u8; 64];
            if let Ok(n) = app_client.read(&mut rbuf) {
                app_got.extend_from_slice(&rbuf[..n]);
            }
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(app_got, app_rsp);
        let snap_after_app = metrics.snapshot();
        assert_eq!(snap_after_app.inbound_rx_bytes, app_req.len() as u64);
        assert_eq!(snap_after_app.inbound_tx_bytes, app_rsp.len() as u64);
        assert_eq!(snap_after_app.tx_bytes_public, 0);
        assert_eq!(snap_after_app.rx_bytes_public, 0);
        drop(app_client);

        // 3. Outbound public vs configured internal TCP traffic classification.
        let run_outbound_tcp = |eng: &mut NetEngine,
                                ch: &NetChannel,
                                guest_iface: &mut Interface,
                                guest_phy: &mut VirtioPhy,
                                guest_socks: &mut SocketSet<'static>,
                                ev: &mut Vec<PollEvent>,
                                tx: &mut Vec<NetPacket>,
                                gc: &mut StdInstant,
                                tick: &mut i64,
                                dst_ip: Ipv4Addr,
                                guest_port: u16,
                                req: &[u8],
                                rsp: &[u8]| {
            let srv = TcpListener::bind("127.0.0.1:0").unwrap();
            let srv_port = srv.local_addr().unwrap().port();
            let req_len = req.len();
            let rsp_vec = rsp.to_vec();
            let th = thread::spawn(move || {
                let (mut s, _) = srv.accept().unwrap();
                let mut got = vec![0u8; req_len];
                s.read_exact(&mut got).unwrap();
                s.write_all(&rsp_vec).unwrap();
                let _ = s.shutdown(Shutdown::Write);
                thread::sleep(Duration::from_millis(30));
            });
            let (stream, _) = connect_nonblocking_tcp(Ipv4Addr::LOCALHOST, srv_port).unwrap();
            let mut gsock = TcpSocket::new(
                TcpSocketBuffer::new(vec![0u8; 4096]),
                TcpSocketBuffer::new(vec![0u8; 4096]),
            );
            gsock
                .connect(
                    guest_iface.context(),
                    IpEndpoint::new(IpAddress::Ipv4(smol_ipv4(dst_ip)), 443),
                    guest_port,
                )
                .unwrap();
            let gh = guest_socks.add(gsock);
            let mut syn_frame = None;
            for _ in 0..20 {
                guest_iface.poll(SmolInstant::from_millis(*tick), guest_phy, guest_socks);
                *tick += 1;
                while let Some(f) = guest_phy.egress.pop_front() {
                    if EthernetFrame::new_checked(&f)
                        .is_ok_and(|e| e.ethertype() == EthernetProtocol::Ipv4)
                    {
                        syn_frame = Some(f);
                        break;
                    }
                    ch.push_tx_from_guest(f);
                }
                if syn_frame.is_some() {
                    break;
                }
                eng.step(ev, tx, gc, false);
                while let Some(f) = ch.pop_rx_for_guest() {
                    guest_phy.ingress.push_back(f);
                }
            }
            assert!(eng.register_outbound_tcp(
                GUEST_IP,
                guest_port,
                dst_ip,
                443,
                stream,
                true,
                1,
                syn_frame.expect("guest outbound SYN"),
            ));
            let mut sent = false;
            let mut got = Vec::new();
            let dl = StdInstant::now() + Duration::from_secs(2);
            while StdInstant::now() < dl && got.len() < rsp.len() {
                pump_both(eng, ch, guest_iface, guest_phy, guest_socks, ev, tx, gc, tick);
                let s = guest_socks.get_mut::<TcpSocket>(gh);
                if !sent && s.can_send() {
                    s.send_slice(req).unwrap();
                    sent = true;
                }
                let mut tmp = [0u8; 128];
                if s.can_recv() {
                    if let Ok(n) = s.recv_slice(&mut tmp) {
                        got.extend_from_slice(&tmp[..n]);
                    }
                }
                thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(got, rsp);
            guest_socks.remove(gh);
            let _ = th.join();
        };

        // Public destination (1.1.1.1) -> tx_bytes_public / rx_bytes_public.
        run_outbound_tcp(
            &mut eng,
            &ch,
            &mut guest_iface,
            &mut guest_phy,
            &mut guest_socks,
            &mut ev,
            &mut tx,
            &mut gc,
            &mut tick,
            Ipv4Addr::new(1, 1, 1, 1),
            57001,
            b"PUBLIC_TX_17BYTES",
            b"PUBLIC_RX_21_BYTES!!!",
        );
        let snap_pub = metrics.snapshot();
        assert_eq!(snap_pub.tx_bytes_public, 17);
        assert_eq!(snap_pub.rx_bytes_public, 21);
        assert_eq!(snap_pub.tx_bytes_internal, 0);
        assert_eq!(snap_pub.rx_bytes_internal, 0);

        // Configured internal CIDR (93.184.216.34 in internal=93.184.216.0/24) -> tx/rx_bytes_internal.
        run_outbound_tcp(
            &mut eng,
            &ch,
            &mut guest_iface,
            &mut guest_phy,
            &mut guest_socks,
            &mut ev,
            &mut tx,
            &mut gc,
            &mut tick,
            Ipv4Addr::new(93, 184, 216, 34),
            57002,
            b"INTERNAL_TX_19BYTES",
            b"INTERNAL_RX_23_BYTES!!!",
        );
        let snap_int = metrics.snapshot();
        assert_eq!(snap_int.tx_bytes_public, 17);
        assert_eq!(snap_int.rx_bytes_public, 21);
        assert_eq!(snap_int.tx_bytes_internal, 19);
        assert_eq!(snap_int.rx_bytes_internal, 23);

        // 4. Inbound UDP forward updates inbound_rx_bytes and active_udp.
        let udp_sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        udp_sender
            .send_to(b"UDP_INBOUND_16B!", (Ipv4Addr::LOCALHOST, udp_host_port))
            .unwrap();
        let dl = StdInstant::now() + Duration::from_secs(1);
        while StdInstant::now() < dl && metrics.snapshot().active_udp == 0 {
            eng.step(&mut ev, &mut tx, &mut gc, false);
            thread::sleep(Duration::from_millis(1));
        }
        let snap_udp = metrics.snapshot();
        assert_eq!(snap_udp.inbound_rx_bytes, app_req.len() as u64 + 16);
        assert_eq!(snap_udp.active_udp, 1);

        // 5. Blocked private TCP SYN and blocked private UDP datagram increment blocked_conns.
        let blocked_syn = make_tcp_syn_eth(GUEST_IP, 57100, Ipv4Addr::new(10, 20, 30, 40), 80, 1);
        ch.push_tx_from_guest(blocked_syn);
        eng.step(&mut ev, &mut tx, &mut gc, false);
        eng.handle_guest_udp(GUEST_IP, 57101, Ipv4Addr::new(192, 168, 1, 5), 5353, b"hi");
        let snap_final = metrics.snapshot();
        assert_eq!(snap_final.blocked_conns, 2);
        assert!(snap_final.tx_packets > 0 && snap_final.rx_packets > 0);
    }

    fn make_test_pq_client_hello(sni: &str, include_ech: bool) -> Vec<u8> {
        let mut exts = Vec::new();
        // Large post-quantum X25519MLKEM768 key_share (0x0033) before SNI (0x0000).
        exts.extend_from_slice(&0x0033u16.to_be_bytes());
        exts.extend_from_slice(&1258u16.to_be_bytes());
        exts.resize(exts.len() + 1258, 0xcd);
        // SNI extension (0x0000).
        let hbytes = sni.as_bytes();
        let list_len = 3 + hbytes.len();
        let ext_len = 2 + list_len;
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&(ext_len as u16).to_be_bytes());
        exts.extend_from_slice(&(list_len as u16).to_be_bytes());
        exts.push(0);
        exts.extend_from_slice(&(hbytes.len() as u16).to_be_bytes());
        exts.extend_from_slice(hbytes);
        if include_ech {
            exts.extend_from_slice(&0xfe0du16.to_be_bytes());
            exts.extend_from_slice(&4u16.to_be_bytes());
            exts.extend_from_slice(&[0x00, 0x01, 0xaa, 0xbb]);
        }

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0x55; 32]);
        body.push(32);
        body.extend_from_slice(&[0x22; 32]);
        body.extend_from_slice(&4u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01, 0x13, 0x02]);
        body.push(1);
        body.push(0);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = Vec::with_capacity(4 + body.len());
        hs.push(0x01); // ClientHello
        let blen = body.len();
        hs.push(((blen >> 16) & 0xff) as u8);
        hs.push(((blen >> 8) & 0xff) as u8);
        hs.push((blen & 0xff) as u8);
        hs.extend_from_slice(&body);

        let mut rec = Vec::with_capacity(5 + hs.len());
        rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    fn make_test_dns_query(id: u16, qname: &[u8], qtype: u16) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&id.to_be_bytes());
        p.extend_from_slice(&0x0100u16.to_be_bytes());
        p.extend_from_slice(&1u16.to_be_bytes());
        p.extend_from_slice(&0u16.to_be_bytes());
        p.extend_from_slice(&0u16.to_be_bytes());
        p.extend_from_slice(&0u16.to_be_bytes());
        p.extend_from_slice(qname);
        p.extend_from_slice(&qtype.to_be_bytes());
        p.extend_from_slice(&1u16.to_be_bytes());
        p
    }

    #[test]
    fn allow_domain_end_to_end_dns_sni_ech_http_host_and_bypass_blocks() {
        let ch = NetChannel::new();
        let pol =
            EgressPolicy::from_spec("allowlist,allow-domain=pypi.org,allow-domain=*.github.com")
                .unwrap();
        let mut eng = NetEngine::bind_with_policy(
            Arc::clone(&ch),
            DEFAULT_GUEST_MAC,
            &[],
            NetQuotaConfig::default(),
            pol,
        )
        .unwrap();

        let resolved_ip = Ipv4Addr::new(93, 184, 216, 34);
        let accepted_count = Arc::new(AtomicU64::new(0));
        let upstream_srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_port = upstream_srv.local_addr().unwrap().port();
        upstream_srv.set_nonblocking(true).unwrap();
        let stop_srv = Arc::new(AtomicBool::new(false));
        let stop_srv_th = Arc::clone(&stop_srv);
        let acc_th = Arc::clone(&accepted_count);
        let srv_th = thread::spawn(move || {
            while !stop_srv_th.load(Ordering::Relaxed) {
                match upstream_srv.accept() {
                    Ok((mut s, _)) => {
                        let _ = s.set_nonblocking(false);
                        acc_th.fetch_add(1, Ordering::Relaxed);
                        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 4096];
                        if let Ok(n) = s.read(&mut buf) {
                            if n > 0 {
                                let _ = s.write_all(b"OK_UPSTREAM");
                                let _ = s.shutdown(Shutdown::Write);
                                // Wait briefly for peer to drain FIN before closing fd.
                                let _ = s.read(&mut buf);
                            }
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1));
                    }
                    Err(_) => break,
                }
            }
        });
        eng.test_connect_overrides
            .insert(resolved_ip, SocketAddrV4::new(Ipv4Addr::LOCALHOST, upstream_port));

        let mut ev = Vec::new();
        let mut tx = Vec::new();
        let mut gc = StdInstant::now();

        // 1. Disallowed UDP/53 query for evil.com must receive immediate local REFUSED without upstream.
        let evil_q = make_test_dns_query(0x9001, b"\x04evil\x03com\x00", 1);
        eng.handle_guest_udp(GUEST_IP, 55001, DNS_IP, 53, &evil_q);
        eng.flush_egress_to_guest();
        let refused_frame = ch.pop_rx_for_guest().expect("expected local DNS REFUSED");
        let eth = EthernetFrame::new_checked(&refused_frame).unwrap();
        let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
        let udp = UdpPacket::new_checked(ip.payload()).unwrap();
        assert_eq!(&udp.payload()[0..2], &0x9001u16.to_be_bytes());
        assert_eq!(u16::from_be_bytes([udp.payload()[2], udp.payload()[3]]) & 0x000f, 5);
        assert!(eng.udp_outbound_by_token.is_empty());

        // 2. Simulate upstream UDP DNS replies:
        //    - api.github.com HTTPS RR with ECH key 5 + ipv4hint=93.184.216.34 -> ECH stripped & IP cached.
        //    - pypi.org A 93.184.216.34 -> cached for pypi.org too.
        //    - rebind.github.com A 10.0.0.1 -> REFUSED by anti-rebinding and never cached.
        let fake_dns = UdpSocket::bind("127.0.0.1:0").unwrap();
        let fake_dns_port = fake_dns.local_addr().unwrap().port();
        let dns_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        dns_sock.set_nonblocking(true).unwrap();
        let dns_local = dns_sock.local_addr().unwrap();
        let dns_tok = eng.alloc_udp_token();
        eng.poller
            .register(dns_sock.as_raw_fd(), dns_tok, EV_READ)
            .unwrap();
        let mut seeded_dns = PendingDnsTracker::default();
        let seed_now = StdInstant::now();
        seeded_dns.record_raw(0x9002, vec!["api.github.com".to_string()], seed_now);
        seeded_dns.record_raw(0x9003, vec!["pypi.org".to_string()], seed_now);
        eng.udp_outbound_by_token.insert(
            dns_tok,
            UdpOutboundSession {
                guest_src_ip: GUEST_IP,
                guest_src_port: 55002,
                virtual_dst_ip: DNS_IP,
                virtual_dst_port: 53,
                expected_peer: SocketAddrV4::new(Ipv4Addr::LOCALHOST, fake_dns_port),
                traffic_class: TrafficClass::OutboundPublic,
                is_dns: true,
                pending_dns: seeded_dns,
                socket: dns_sock,
                last_active: seed_now,
            },
        );
        eng.sync_active_udp();

        // HTTPS reply with ECH key 5 + ipv4hint 93.184.216.34
        let mut https_reply = Vec::new();
        https_reply.extend_from_slice(&0x9002u16.to_be_bytes());
        https_reply.extend_from_slice(&0x8180u16.to_be_bytes());
        https_reply.extend_from_slice(&1u16.to_be_bytes());
        https_reply.extend_from_slice(&1u16.to_be_bytes());
        https_reply.extend_from_slice(&0u16.to_be_bytes());
        https_reply.extend_from_slice(&0u16.to_be_bytes());
        https_reply.extend_from_slice(b"\x03api\x06github\x03com\x00");
        https_reply.extend_from_slice(&65u16.to_be_bytes());
        https_reply.extend_from_slice(&1u16.to_be_bytes());
        https_reply.extend_from_slice(&[0xc0, 0x0c]);
        https_reply.extend_from_slice(&65u16.to_be_bytes());
        https_reply.extend_from_slice(&1u16.to_be_bytes());
        https_reply.extend_from_slice(&120u32.to_be_bytes());
        let rdata: [u8; 21] = [
            0, 1, 0, // prio=1, target=.
            0, 4, 0, 4, 93, 184, 216, 34, // ipv4hint=93.184.216.34
            0, 5, 0, 6, 1, 2, 3, 4, 5, 6, // ech (key 5)
        ];
        https_reply.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        https_reply.extend_from_slice(&rdata);
        fake_dns.send_to(&https_reply, dns_local).unwrap();

        let mut got_https = None;
        let dl = StdInstant::now() + Duration::from_secs(1);
        while got_https.is_none() && StdInstant::now() < dl {
            eng.step(&mut ev, &mut tx, &mut gc, false);
            got_https = ch.pop_rx_for_guest();
            if got_https.is_none() {
                thread::sleep(Duration::from_millis(1));
            }
        }
        let https_frame = got_https.expect("expected rewritten HTTPS DNS reply");
        let https_payload = {
            let e = EthernetFrame::new_checked(&https_frame).unwrap();
            let i = Ipv4Packet::new_checked(e.payload()).unwrap();
            UdpPacket::new_checked(i.payload()).unwrap().payload().to_vec()
        };
        assert_ne!(https_payload, https_reply, "expected ECH key 5 to be stripped");
        assert!(
            https_payload.len() < https_reply.len() + 32
                && !https_payload.windows(10).any(|w| w == [0, 5, 0, 6, 1, 2, 3, 4, 5, 6])
        );

        // A reply for pypi.org -> 93.184.216.34
        let mut pypi_a = Vec::new();
        pypi_a.extend_from_slice(&0x9003u16.to_be_bytes());
        pypi_a.extend_from_slice(&0x8180u16.to_be_bytes());
        pypi_a.extend_from_slice(&1u16.to_be_bytes());
        pypi_a.extend_from_slice(&1u16.to_be_bytes());
        pypi_a.extend_from_slice(&0u16.to_be_bytes());
        pypi_a.extend_from_slice(&0u16.to_be_bytes());
        pypi_a.extend_from_slice(b"\x04pypi\x03org\x00");
        pypi_a.extend_from_slice(&1u16.to_be_bytes());
        pypi_a.extend_from_slice(&1u16.to_be_bytes());
        pypi_a.extend_from_slice(&[0xc0, 0x0c]);
        pypi_a.extend_from_slice(&1u16.to_be_bytes());
        pypi_a.extend_from_slice(&1u16.to_be_bytes());
        pypi_a.extend_from_slice(&60u32.to_be_bytes());
        pypi_a.extend_from_slice(&4u16.to_be_bytes());
        pypi_a.extend_from_slice(&resolved_ip.octets());
        fake_dns.send_to(&pypi_a, dns_local).unwrap();
        let dl = StdInstant::now() + Duration::from_secs(1);
        let mut got_a = None;
        while got_a.is_none() && StdInstant::now() < dl {
            eng.step(&mut ev, &mut tx, &mut gc, false);
            got_a = ch.pop_rx_for_guest();
            if got_a.is_none() {
                thread::sleep(Duration::from_millis(1));
            }
        }
        assert!(got_a.is_some());

        // Rebinding reply for allowed wildcard rebind.github.com -> 10.0.0.1 must be REFUSED.
        let mut rebind_a = Vec::new();
        rebind_a.extend_from_slice(&0x9004u16.to_be_bytes());
        rebind_a.extend_from_slice(&0x8180u16.to_be_bytes());
        rebind_a.extend_from_slice(&1u16.to_be_bytes());
        rebind_a.extend_from_slice(&1u16.to_be_bytes());
        rebind_a.extend_from_slice(&0u16.to_be_bytes());
        rebind_a.extend_from_slice(&0u16.to_be_bytes());
        rebind_a.extend_from_slice(b"\x06rebind\x06github\x03com\x00");
        rebind_a.extend_from_slice(&1u16.to_be_bytes());
        rebind_a.extend_from_slice(&1u16.to_be_bytes());
        rebind_a.extend_from_slice(&[0xc0, 0x0c]);
        rebind_a.extend_from_slice(&1u16.to_be_bytes());
        rebind_a.extend_from_slice(&1u16.to_be_bytes());
        rebind_a.extend_from_slice(&60u32.to_be_bytes());
        rebind_a.extend_from_slice(&4u16.to_be_bytes());
        rebind_a.extend_from_slice(&[10, 0, 0, 1]);
        fake_dns.send_to(&rebind_a, dns_local).unwrap();
        let dl = StdInstant::now() + Duration::from_secs(1);
        let mut got_rebind = None;
        while got_rebind.is_none() && StdInstant::now() < dl {
            eng.step(&mut ev, &mut tx, &mut gc, false);
            got_rebind = ch.pop_rx_for_guest();
            if got_rebind.is_none() {
                thread::sleep(Duration::from_millis(1));
            }
        }
        let rebind_frame = got_rebind.expect("expected REFUSED for rebind.github.com -> 10.0.0.1");
        let rebind_dns = {
            let e = EthernetFrame::new_checked(&rebind_frame).unwrap();
            let i = Ipv4Packet::new_checked(e.payload()).unwrap();
            UdpPacket::new_checked(i.payload()).unwrap().payload().to_vec()
        };
        assert_eq!(u16::from_be_bytes([rebind_dns[2], rebind_dns[3]]) & 0x000f, 5);
        assert!(!eng
            .domain_ip_cache
            .contains_active_ip(Ipv4Addr::new(10, 0, 0, 1), StdInstant::now()));

        // 3. Bypass blocks: raw-IP TCP SYN to unmapped IP -> immediate RST; UDP/443 QUIC -> dropped.
        let unmapped_syn = make_tcp_syn_eth(GUEST_IP, 56100, Ipv4Addr::new(1, 1, 1, 1), 443, 1);
        ch.push_tx_from_guest(unmapped_syn);
        eng.step(&mut ev, &mut tx, &mut gc, false);
        let rst = ch.pop_rx_for_guest().expect("expected RST for unmapped raw IP");
        let rtcp = TcpPacket::new_checked(
            Ipv4Packet::new_checked(EthernetFrame::new_checked(&rst).unwrap().payload())
                .unwrap()
                .payload(),
        )
        .unwrap();
        assert!(rtcp.rst() && rtcp.ack());

        let blocked_before_quic = eng.metrics().snapshot().blocked_conns;
        eng.handle_guest_udp(GUEST_IP, 56101, resolved_ip, 443, b"QUIC_INITIAL");
        assert_eq!(
            eng.metrics().snapshot().blocked_conns,
            blocked_before_quic + 1,
            "UDP/443 QUIC must be dropped fail-closed under allow-domain="
        );

        // Build guest smoltcp stack for full TCP stream tests.
        let mut guest_phy = VirtioPhy::new();
        let mut gcfg =
            IfaceConfig::new(HardwareAddress::Ethernet(EthernetAddress(DEFAULT_GUEST_MAC)));
        gcfg.random_seed = 0x7777;
        let mut guest_iface = Interface::new(gcfg, &mut guest_phy, SmolInstant::from_millis(0));
        guest_iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::Ipv4(smol_ipv4(GUEST_IP)), 24));
        });
        let _ = guest_iface
            .routes_mut()
            .add_default_ipv4_route(smol_ipv4(GATEWAY_IP));
        // Seed guest ARP cache with gateway MAC so outbound SYNs transmit on the first tick.
        {
            let arp_repr = ArpRepr::EthernetIpv4 {
                operation: ArpOperation::Reply,
                source_hardware_addr: EthernetAddress(ROUTER_MAC),
                source_protocol_addr: smol_ipv4(GATEWAY_IP),
                target_hardware_addr: EthernetAddress(DEFAULT_GUEST_MAC),
                target_protocol_addr: smol_ipv4(GUEST_IP),
            };
            let mut arp_frame = vec![0u8; 14 + arp_repr.buffer_len()];
            let mut eth = EthernetFrame::new_unchecked(&mut arp_frame);
            EthernetRepr {
                src_addr: EthernetAddress(ROUTER_MAC),
                dst_addr: EthernetAddress(DEFAULT_GUEST_MAC),
                ethertype: EthernetProtocol::Arp,
            }
            .emit(&mut eth);
            arp_repr.emit(&mut ArpPacket::new_unchecked(eth.payload_mut()));
            guest_phy.ingress.push_back(arp_frame);
            guest_iface.poll(
                SmolInstant::from_millis(0),
                &mut guest_phy,
                &mut SocketSet::new(vec![]),
            );
        }
        let mut guest_socks = SocketSet::new(vec![]);
        let mut tick = 1i64;

        let run_guest_tcp = |eng: &mut NetEngine,
                             ch: &NetChannel,
                             guest_iface: &mut Interface,
                             guest_phy: &mut VirtioPhy,
                             guest_socks: &mut SocketSet<'static>,
                             ev: &mut Vec<PollEvent>,
                             tx: &mut Vec<NetPacket>,
                             gc: &mut StdInstant,
                             tick: &mut i64,
                             src_port: u16,
                             dst_port: u16,
                             payload: &[u8],
                             split_chunks: usize|
         -> (Vec<u8>, bool) {
            let mut gsock = TcpSocket::new(
                TcpSocketBuffer::new(vec![0u8; 8192]),
                TcpSocketBuffer::new(vec![0u8; 8192]),
            );
            gsock
                .connect(
                    guest_iface.context(),
                    IpEndpoint::new(IpAddress::Ipv4(smol_ipv4(resolved_ip)), dst_port),
                    src_port,
                )
                .unwrap();
            let gh = guest_socks.add(gsock);
            let mut sent_off = 0usize;
            let mut got = Vec::new();
            let mut saw_rst_or_closed = false;
            let dl = StdInstant::now() + Duration::from_secs(3);
            while StdInstant::now() < dl {
                guest_iface.poll(SmolInstant::from_millis(*tick), guest_phy, guest_socks);
                *tick += 1;
                while let Some(f) = guest_phy.egress.pop_front() {
                    ch.push_tx_from_guest(f);
                }
                eng.step(ev, tx, gc, false);
                while let Some(f) = ch.pop_rx_for_guest() {
                    if let Ok(e) = EthernetFrame::new_checked(&f) {
                        if let Ok(ip) = Ipv4Packet::new_checked(e.payload()) {
                            if ip.next_header() == IpProtocol::Tcp {
                                if let Ok(t) = TcpPacket::new_checked(ip.payload()) {
                                    if t.rst() && t.dst_port() == src_port {
                                        saw_rst_or_closed = true;
                                    }
                                }
                            }
                        }
                    }
                    guest_phy.ingress.push_back(f);
                }
                guest_iface.poll(SmolInstant::from_millis(*tick), guest_phy, guest_socks);
                *tick += 1;
                while let Some(f) = guest_phy.egress.pop_front() {
                    ch.push_tx_from_guest(f);
                }
                let s = guest_socks.get_mut::<TcpSocket>(gh);
                if sent_off < payload.len() && s.can_send() {
                    let end = (sent_off + split_chunks).min(payload.len());
                    if let Ok(n) = s.send_slice(&payload[sent_off..end]) {
                        sent_off += n;
                    }
                }
                let mut tmp = [0u8; 256];
                while s.can_recv() {
                    let n = s.recv_slice(&mut tmp).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    got.extend_from_slice(&tmp[..n]);
                }
                if got.len() >= b"OK_UPSTREAM".len() {
                    break;
                }
                if saw_rst_or_closed && s.state() == State::Closed {
                    break;
                }
                thread::sleep(Duration::from_millis(1));
            }
            guest_socks.remove(gh);
            (got, saw_rst_or_closed)
        };

        // 4. Allowed PQ ClientHello (1,556+ B) split across chunks on port 443 -> succeeds!
        let pq_ok = make_test_pq_client_hello("api.github.com", false);
        assert!(pq_ok.len() > 1350);
        let (rsp, rst_seen) = run_guest_tcp(
            &mut eng,
            &ch,
            &mut guest_iface,
            &mut guest_phy,
            &mut guest_socks,
            &mut ev,
            &mut tx,
            &mut gc,
            &mut tick,
            56201,
            443,
            &pq_ok,
            128,
        );
        assert!(!rst_seen);
        assert_eq!(rsp, b"OK_UPSTREAM");
        assert_eq!(accepted_count.load(Ordering::Relaxed), 1);

        // 5. Domain fronting SNI evil.com on port 443 -> RST before upstream connect!
        let pq_evil = make_test_pq_client_hello("evil.com", false);
        let (rsp, rst_seen) = run_guest_tcp(
            &mut eng,
            &ch,
            &mut guest_iface,
            &mut guest_phy,
            &mut guest_socks,
            &mut ev,
            &mut tx,
            &mut gc,
            &mut tick,
            56202,
            443,
            &pq_evil,
            256,
        );
        assert!(rsp.is_empty() && rst_seen, "expected RST for evil.com SNI");
        assert_eq!(accepted_count.load(Ordering::Relaxed), 1);

        // 6. TLS ECH (0xfe0d) on port 443 -> RST before upstream connect!
        let pq_ech = make_test_pq_client_hello("api.github.com", true);
        let (rsp, rst_seen) = run_guest_tcp(
            &mut eng,
            &ch,
            &mut guest_iface,
            &mut guest_phy,
            &mut guest_socks,
            &mut ev,
            &mut tx,
            &mut gc,
            &mut tick,
            56203,
            443,
            &pq_ech,
            256,
        );
        assert!(rsp.is_empty() && rst_seen, "expected RST for TLS ECH 0xfe0d");
        assert_eq!(accepted_count.load(Ordering::Relaxed), 1);

        // 7. Allowed HTTP Host: pypi.org on port 80 -> succeeds; Host: evil.com -> RST!
        let (rsp, rst_seen) = run_guest_tcp(
            &mut eng,
            &ch,
            &mut guest_iface,
            &mut guest_phy,
            &mut guest_socks,
            &mut ev,
            &mut tx,
            &mut gc,
            &mut tick,
            56204,
            80,
            b"GET /simple/ HTTP/1.1\r\nHost: pypi.org:80\r\n\r\n",
            7,
        );
        assert!(!rst_seen);
        assert_eq!(rsp, b"OK_UPSTREAM");
        assert_eq!(accepted_count.load(Ordering::Relaxed), 2);

        let (rsp, rst_seen) = run_guest_tcp(
            &mut eng,
            &ch,
            &mut guest_iface,
            &mut guest_phy,
            &mut guest_socks,
            &mut ev,
            &mut tx,
            &mut gc,
            &mut tick,
            56205,
            80,
            b"GET / HTTP/1.1\r\nHost: evil.com\r\n\r\n",
            16,
        );
        assert!(rsp.is_empty() && rst_seen, "expected RST for evil.com Host");
        assert_eq!(accepted_count.load(Ordering::Relaxed), 2);

        // 8. Raw non-TLS protocol (SSH) to resolved IP port 22 -> RST before upstream connect!
        let (rsp, rst_seen) = run_guest_tcp(
            &mut eng,
            &ch,
            &mut guest_iface,
            &mut guest_phy,
            &mut guest_socks,
            &mut ev,
            &mut tx,
            &mut gc,
            &mut tick,
            56206,
            22,
            b"SSH-2.0-OpenSSH_9.6\r\n",
            32,
        );
        assert!(rsp.is_empty() && rst_seen, "expected RST for SSH on domain IP");
        assert_eq!(accepted_count.load(Ordering::Relaxed), 2);

        // 9. TCP/53 outgoing query for evil.com must receive local TCP DNS REFUSED without upstream.
        let dns_tcp_srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let dns_tcp_port = dns_tcp_srv.local_addr().unwrap().port();
        let dns_upstream_bytes = Arc::new(AtomicU64::new(0));
        let dns_up_th = Arc::clone(&dns_upstream_bytes);
        let dns_th = thread::spawn(move || {
            if let Ok((mut s, _)) = dns_tcp_srv.accept() {
                let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
                let mut b = [0u8; 256];
                if let Ok(n) = s.read(&mut b) {
                    dns_up_th.fetch_add(n as u64, Ordering::Relaxed);
                }
            }
        });
        let (dns_stream, _) = connect_nonblocking_tcp(Ipv4Addr::LOCALHOST, dns_tcp_port).unwrap();
        let mut g_dns = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 4096]),
            TcpSocketBuffer::new(vec![0u8; 4096]),
        );
        g_dns
            .connect(
                guest_iface.context(),
                IpEndpoint::new(IpAddress::Ipv4(smol_ipv4(DNS_IP)), 53),
                56207,
            )
            .unwrap();
        let gdns_h = guest_socks.add(g_dns);
        let mut syn_frame = None;
        for _ in 0..20 {
            guest_iface.poll(SmolInstant::from_millis(tick), &mut guest_phy, &mut guest_socks);
            tick += 1;
            while let Some(f) = guest_phy.egress.pop_front() {
                if EthernetFrame::new_checked(&f)
                    .is_ok_and(|e| e.ethertype() == EthernetProtocol::Ipv4)
                {
                    syn_frame = Some(f);
                    break;
                }
                ch.push_tx_from_guest(f);
            }
            if syn_frame.is_some() {
                break;
            }
            eng.step(&mut ev, &mut tx, &mut gc, false);
            while let Some(f) = ch.pop_rx_for_guest() {
                guest_phy.ingress.push_back(f);
            }
        }
        assert!(eng.register_outbound_tcp(
            GUEST_IP,
            56207,
            DNS_IP,
            53,
            dns_stream,
            true,
            1,
            syn_frame.unwrap(),
        ));
        let mut framed_evil = Vec::with_capacity(2 + evil_q.len());
        framed_evil.extend_from_slice(&(evil_q.len() as u16).to_be_bytes());
        framed_evil.extend_from_slice(&evil_q);
        let mut sent_tcp_q = false;
        let mut got_tcp_dns = Vec::new();
        let dl = StdInstant::now() + Duration::from_secs(2);
        while StdInstant::now() < dl && got_tcp_dns.len() < 14 {
            eng.step(&mut ev, &mut tx, &mut gc, false);
            while let Some(f) = ch.pop_rx_for_guest() {
                guest_phy.ingress.push_back(f);
            }
            guest_iface.poll(SmolInstant::from_millis(tick), &mut guest_phy, &mut guest_socks);
            tick += 1;
            while let Some(f) = guest_phy.egress.pop_front() {
                ch.push_tx_from_guest(f);
            }
            let s = guest_socks.get_mut::<TcpSocket>(gdns_h);
            if !sent_tcp_q && s.can_send() {
                s.send_slice(&framed_evil).unwrap();
                sent_tcp_q = true;
            }
            let mut tmp = [0u8; 256];
            while s.can_recv() {
                let n = s.recv_slice(&mut tmp).unwrap_or(0);
                if n == 0 {
                    break;
                }
                got_tcp_dns.extend_from_slice(&tmp[..n]);
            }
            thread::sleep(Duration::from_millis(1));
        }
        assert!(got_tcp_dns.len() >= 14);
        assert_eq!(u16::from_be_bytes([got_tcp_dns[4], got_tcp_dns[5]]) & 0x000f, 5);
        drop(eng);
        stop_srv.store(true, Ordering::Relaxed);
        let _ = srv_th.join();
        let _ = dns_th.join();
        assert_eq!(
            dns_upstream_bytes.load(Ordering::Relaxed),
            0,
            "disallowed TCP/53 query must never be forwarded upstream"
        );
    }

    #[test]
    fn bandwidth_shaping_egress_ceiling_deny_ports_and_agent_internal_exemption() {
        let sock_path = PathBuf::from(format!("/tmp/kido-bw-agent-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock_path);
        let agent_fwd = parse_forward(&format!("unix:{}:1023", sock_path.display())).unwrap();
        // 80 kbps = 10,000 B/s, 250 ms burst = 2,500 B; hard public egress ceiling = 4,096 B.
        let pol = EgressPolicy::from_spec(
            "public-only,internal=198.51.100.0/24,allow=198.51.100.0/24,deny-port=25,deny-port=465,deny-port=587,max-egress-bps=80000,max-ingress-bps=80000,max-egress-bytes=4096",
        )
        .unwrap();

        let ch = NetChannel::new();
        let mut eng = NetEngine::bind_with_policy(
            Arc::clone(&ch),
            DEFAULT_GUEST_MAC,
            &[agent_fwd],
            NetQuotaConfig::default(),
            pol,
        )
        .unwrap();
        let metrics = eng.metrics();

        let mut ev = Vec::new();
        let mut tx = Vec::new();
        let mut gc = StdInstant::now();

        // 1. Denied SMTP ports (25, 465, 587) on public IPs receive immediate TCP RST & UDP drop.
        for (i, port) in [25u16, 465, 587].into_iter().enumerate() {
            let syn = make_tcp_syn_eth(GUEST_IP, 58000 + i as u16, Ipv4Addr::new(1, 1, 1, 1), port, 1);
            ch.push_tx_from_guest(syn);
            eng.step(&mut ev, &mut tx, &mut gc, false);
            let rst = ch
                .pop_rx_for_guest()
                .unwrap_or_else(|| panic!("expected TCP RST for denied port {port}"));
            let tcp = TcpPacket::new_checked(
                Ipv4Packet::new_checked(EthernetFrame::new_checked(&rst).unwrap().payload())
                    .unwrap()
                    .payload(),
            )
            .unwrap();
            assert!(tcp.rst() && tcp.ack());
        }
        eng.handle_guest_udp(GUEST_IP, 58010, Ipv4Addr::new(1, 1, 1, 1), 25, b"HELO");
        assert_eq!(metrics.snapshot().blocked_conns, 4);

        // Prepare guest smoltcp stack + local echo server.
        let echo_srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let echo_port = echo_srv.local_addr().unwrap().port();
        echo_srv.set_nonblocking(true).unwrap();
        let stop_echo = Arc::new(AtomicBool::new(false));
        let stop_echo_th = Arc::clone(&stop_echo);
        let echo_th = thread::spawn(move || {
            let mut handlers = Vec::new();
            while !stop_echo_th.load(Ordering::Relaxed) {
                match echo_srv.accept() {
                    Ok((mut s, _)) => {
                        let _ = s.set_nonblocking(false);
                        handlers.push(thread::spawn(move || {
                            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                            let mut buf = [0u8; 2048];
                            loop {
                                match s.read(&mut buf) {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        if s.write_all(&buf[..n]).is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                        }));
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1));
                    }
                    Err(_) => break,
                }
            }
            for h in handlers {
                let _ = h.join();
            }
        });

        let pub_ip = Ipv4Addr::new(1, 1, 1, 1);
        let int_ip = Ipv4Addr::new(198, 51, 100, 10);
        eng.test_connect_overrides
            .insert(pub_ip, SocketAddrV4::new(Ipv4Addr::LOCALHOST, echo_port));
        eng.test_connect_overrides
            .insert(int_ip, SocketAddrV4::new(Ipv4Addr::LOCALHOST, echo_port));

        let mut guest_phy = VirtioPhy::new();
        let mut gcfg =
            IfaceConfig::new(HardwareAddress::Ethernet(EthernetAddress(DEFAULT_GUEST_MAC)));
        gcfg.random_seed = 0x8888;
        let mut guest_iface = Interface::new(gcfg, &mut guest_phy, SmolInstant::from_millis(0));
        guest_iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::Ipv4(smol_ipv4(GUEST_IP)), 24));
        });
        let _ = guest_iface
            .routes_mut()
            .add_default_ipv4_route(smol_ipv4(GATEWAY_IP));
        // Seed guest ARP cache with gateway MAC so outbound SYNs transmit on the first tick.
        {
            let arp_repr = ArpRepr::EthernetIpv4 {
                operation: ArpOperation::Reply,
                source_hardware_addr: EthernetAddress(ROUTER_MAC),
                source_protocol_addr: smol_ipv4(GATEWAY_IP),
                target_hardware_addr: EthernetAddress(DEFAULT_GUEST_MAC),
                target_protocol_addr: smol_ipv4(GUEST_IP),
            };
            let mut arp_frame = vec![0u8; 14 + arp_repr.buffer_len()];
            let mut eth = EthernetFrame::new_unchecked(&mut arp_frame);
            EthernetRepr {
                src_addr: EthernetAddress(ROUTER_MAC),
                dst_addr: EthernetAddress(DEFAULT_GUEST_MAC),
                ethertype: EthernetProtocol::Arp,
            }
            .emit(&mut eth);
            arp_repr.emit(&mut ArpPacket::new_unchecked(eth.payload_mut()));
            guest_phy.ingress.push_back(arp_frame);
            guest_iface.poll(
                SmolInstant::from_millis(0),
                &mut guest_phy,
                &mut SocketSet::new(vec![]),
            );
        }
        let mut guest_socks = SocketSet::new(vec![]);
        let mut tick = 1i64;

        let mut agent_sock = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 16384]),
            TcpSocketBuffer::new(vec![0u8; 16384]),
        );
        agent_sock.listen(AGENT_PORT).unwrap();
        let agent_h = guest_socks.add(agent_sock);

        // 2. Public TCP flow exceeding 2,500 B burst (3,200 B) paces smoothly with zero corruption.
        let mut pub_sock = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 16384]),
            TcpSocketBuffer::new(vec![0u8; 16384]),
        );
        pub_sock
            .connect(
                guest_iface.context(),
                IpEndpoint::new(IpAddress::Ipv4(smol_ipv4(pub_ip)), 443),
                58100,
            )
            .unwrap();
        let pub_h = guest_socks.add(pub_sock);
        let payload_3200: Vec<u8> = (0..3200usize).map(|i| (i % 251) as u8).collect();
        let mut sent = 0usize;
        let mut recvd = Vec::new();
        let t_start = StdInstant::now();
        let dl = t_start + Duration::from_secs(3);
        while StdInstant::now() < dl && recvd.len() < payload_3200.len() {
            guest_iface.poll(SmolInstant::from_millis(tick), &mut guest_phy, &mut guest_socks);
            tick += 1;
            while let Some(f) = guest_phy.egress.pop_front() {
                ch.push_tx_from_guest(f);
            }
            eng.step(&mut ev, &mut tx, &mut gc, false);
            while let Some(f) = ch.pop_rx_for_guest() {
                guest_phy.ingress.push_back(f);
            }
            let s = guest_socks.get_mut::<TcpSocket>(pub_h);
            if sent < payload_3200.len() && s.can_send() {
                sent += s.send_slice(&payload_3200[sent..]).unwrap_or(0);
            }
            let mut tmp = [0u8; 1024];
            while s.can_recv() {
                let n = s.recv_slice(&mut tmp).unwrap_or(0);
                if n == 0 {
                    break;
                }
                recvd.extend_from_slice(&tmp[..n]);
            }
            thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(recvd, payload_3200, "paced TCP stream must arrive bit-identical");
        assert!(
            t_start.elapsed() >= Duration::from_millis(40),
            "expected smooth pacing delay beyond 2,500 B burst"
        );
        assert_eq!(metrics.snapshot().tx_bytes_public, 3200);

        // 3. Pushing 2,000 more bytes exceeds max-egress-bytes=4096 -> active flow aborted,
        //    tx_bytes_public never exceeds 4096, and new public SYNs receive immediate RST.
        let extra = vec![0x77u8; 2000];
        let mut extra_sent = 0usize;
        let dl = StdInstant::now() + Duration::from_secs(2);
        while StdInstant::now() < dl && !eng.egress_ceiling_exceeded {
            guest_iface.poll(SmolInstant::from_millis(tick), &mut guest_phy, &mut guest_socks);
            tick += 1;
            while let Some(f) = guest_phy.egress.pop_front() {
                ch.push_tx_from_guest(f);
            }
            eng.step(&mut ev, &mut tx, &mut gc, false);
            while let Some(f) = ch.pop_rx_for_guest() {
                guest_phy.ingress.push_back(f);
            }
            let s = guest_socks.get_mut::<TcpSocket>(pub_h);
            if extra_sent < extra.len() && s.can_send() {
                extra_sent += s.send_slice(&extra[extra_sent..]).unwrap_or(0);
            }
            thread::sleep(Duration::from_millis(2));
        }
        assert!(eng.egress_ceiling_exceeded, "expected max-egress-bytes ceiling to trip");
        assert!(
            metrics.snapshot().tx_bytes_public <= 4096,
            "public egress exceeded ceiling: {}",
            metrics.snapshot().tx_bytes_public
        );
        guest_socks.remove(pub_h);

        let blocked_syn = make_tcp_syn_eth(GUEST_IP, 58101, pub_ip, 443, 99);
        ch.push_tx_from_guest(blocked_syn);
        eng.step(&mut ev, &mut tx, &mut gc, false);
        let rst = ch.pop_rx_for_guest().expect("expected RST after egress ceiling");
        let rtcp = TcpPacket::new_checked(
            Ipv4Packet::new_checked(EthernetFrame::new_checked(&rst).unwrap().payload())
                .unwrap()
                .payload(),
        )
        .unwrap();
        assert!(rtcp.rst() && rtcp.ack());
        let pub_bytes_frozen = metrics.snapshot().tx_bytes_public;

        // 4. Even after public ceiling is tripped, OutboundInternal (on denied port 25!)
        //    AND AgentLoopback (unix socket port 1023) remain 100% exempt and unthrottled.
        let mut int_sock = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 16384]),
            TcpSocketBuffer::new(vec![0u8; 16384]),
        );
        int_sock
            .connect(
                guest_iface.context(),
                IpEndpoint::new(IpAddress::Ipv4(smol_ipv4(int_ip)), 25),
                58102,
            )
            .unwrap();
        let int_h = guest_socks.add(int_sock);
        let int_payload = vec![0x33u8; 6144];
        let mut int_sent = 0usize;
        let mut int_got = Vec::new();
        let dl = StdInstant::now() + Duration::from_secs(2);
        while StdInstant::now() < dl && int_got.len() < int_payload.len() {
            guest_iface.poll(SmolInstant::from_millis(tick), &mut guest_phy, &mut guest_socks);
            tick += 1;
            while let Some(f) = guest_phy.egress.pop_front() {
                ch.push_tx_from_guest(f);
            }
            eng.step(&mut ev, &mut tx, &mut gc, false);
            while let Some(f) = ch.pop_rx_for_guest() {
                guest_phy.ingress.push_back(f);
            }
            let s = guest_socks.get_mut::<TcpSocket>(int_h);
            if int_sent < int_payload.len() && s.can_send() {
                int_sent += s.send_slice(&int_payload[int_sent..]).unwrap_or(0);
            }
            let mut tmp = [0u8; 2048];
            while s.can_recv() {
                let n = s.recv_slice(&mut tmp).unwrap_or(0);
                if n == 0 {
                    break;
                }
                int_got.extend_from_slice(&tmp[..n]);
            }
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(int_got, int_payload);
        guest_socks.remove(int_h);

        let mut agent_client = UnixStream::connect(&sock_path).unwrap();
        agent_client.set_nonblocking(true).unwrap();
        let agent_payload = vec![0x99u8; 6144];
        let mut agent_written = 0usize;
        let mut agent_got = Vec::new();
        let mut guest_echo_buf = VecDeque::new();
        let dl = StdInstant::now() + Duration::from_secs(2);
        while StdInstant::now() < dl && agent_got.len() < agent_payload.len() {
            if agent_written < agent_payload.len() {
                if let Ok(n) = agent_client.write(&agent_payload[agent_written..]) {
                    agent_written += n;
                }
            }
            eng.step(&mut ev, &mut tx, &mut gc, false);
            while let Some(f) = ch.pop_rx_for_guest() {
                guest_phy.ingress.push_back(f);
            }
            guest_iface.poll(SmolInstant::from_millis(tick), &mut guest_phy, &mut guest_socks);
            tick += 1;
            while let Some(f) = guest_phy.egress.pop_front() {
                ch.push_tx_from_guest(f);
            }
            let gs = guest_socks.get_mut::<TcpSocket>(agent_h);
            let mut tmp = [0u8; 2048];
            while gs.can_recv() {
                let n = gs.recv_slice(&mut tmp).unwrap_or(0);
                if n == 0 {
                    break;
                }
                guest_echo_buf.extend(&tmp[..n]);
            }
            while !guest_echo_buf.is_empty() && gs.can_send() {
                let (a, _) = guest_echo_buf.as_slices();
                let n = gs.send_slice(a).unwrap_or(0);
                if n == 0 {
                    break;
                }
                guest_echo_buf.drain(..n);
            }
            let mut rbuf = [0u8; 2048];
            if let Ok(n) = agent_client.read(&mut rbuf) {
                agent_got.extend_from_slice(&rbuf[..n]);
            }
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(agent_got, agent_payload);
        let snap = metrics.snapshot();
        assert_eq!(snap.tx_bytes_public, pub_bytes_frozen);
        assert_eq!(snap.inbound_tx_bytes, 0);
        assert_eq!(snap.inbound_rx_bytes, 0);
        assert_eq!(snap.tx_bytes_internal, int_payload.len() as u64);

        drop(agent_client);
        drop(eng);
        stop_echo.store(true, Ordering::Relaxed);
        let _ = echo_th.join();
        assert!(!sock_path.exists(), "unix forward socket must unlink on Drop");
    }

    #[test]
    fn unix_forward_bind_0600_stale_cleanup_bridge_and_drop_unlink() {
        let pid = std::process::id();
        let agent_path = PathBuf::from(format!("/tmp/kido-uf-agent-{pid}.sock"));
        let app_path = PathBuf::from(format!("/tmp/kido-uf-app-{pid}.sock"));
        let reg_file = PathBuf::from(format!("/tmp/kido-uf-reg-{pid}.txt"));
        let _ = std::fs::remove_file(&agent_path);
        let _ = std::fs::remove_file(&app_path);
        let _ = std::fs::remove_file(&reg_file);

        // Parse unix:<path>:<guest_port> and unix:<path>:<guest_ip>:<guest_port>.
        let f_agent = parse_forward(&format!("unix:{}:1023", agent_path.display())).unwrap();
        assert_eq!(f_agent.proto, ForwardProto::Unix);
        assert_eq!(f_agent.host_unix_path, Some(agent_path.clone()));
        assert_eq!(f_agent.guest_ip, GUEST_IP);
        assert_eq!(f_agent.guest_port, AGENT_PORT);
        assert_eq!(classify_inbound_forward(&f_agent), TrafficClass::AgentLoopback);

        let f_app =
            parse_forward(&format!("unix:{}:10.0.2.15:8080", app_path.display())).unwrap();
        assert_eq!(f_app.proto, ForwardProto::Unix);
        assert_eq!(f_app.guest_port, 8080);
        assert_eq!(classify_inbound_forward(&f_app), TrafficClass::InboundForward);

        for bad in [
            "unix::1023",
            "unix:/tmp/dir/:1023",
            "unix:/tmp/a.sock:0",
            "unix:/tmp/a.sock",
            &format!("unix:/tmp/{}.sock:1023", "x".repeat(120)),
        ] {
            assert!(
                parse_forward(bad).is_err(),
                "expected malformed unix forward '{bad}' to fail closed"
            );
        }

        // Refuses to unlink an existing non-socket regular file.
        std::fs::write(&reg_file, b"keep").unwrap();
        let bad_fwd = parse_forward(&format!("unix:{}:1023", reg_file.display())).unwrap();
        assert!(NetEngine::bind(NetChannel::new(), DEFAULT_GUEST_MAC, &[bad_fwd], true).is_err());
        assert_eq!(std::fs::read(&reg_file).unwrap(), b"keep");
        let _ = std::fs::remove_file(&reg_file);

        // Pre-create a stale Unix socket and verify NetEngine safely unlinks & rebinds with 0600.
        {
            let _stale = UnixListener::bind(&agent_path).unwrap();
        }
        assert!(agent_path.exists());

        let ch = NetChannel::new();
        let mut eng = NetEngine::bind(
            Arc::clone(&ch),
            DEFAULT_GUEST_MAC,
            &[f_agent, f_app],
            true,
        )
        .unwrap();
        let metrics = eng.metrics();

        for p in [&agent_path, &app_path] {
            let meta = std::fs::symlink_metadata(p).unwrap();
            assert!(meta.file_type().is_socket());
            assert_eq!(
                meta.permissions().mode() & 0o777,
                0o600,
                "unix forward socket '{}' must have 0600 mode",
                p.display()
            );
        }
        // Verify FD_CLOEXEC and O_NONBLOCK on unix listener FD.
        let listener_fd = eng.unix_forwards[0].listener.as_raw_fd();
        let fd_flags = unsafe { libc::fcntl(listener_fd, libc::F_GETFD) };
        let fl_flags = unsafe { libc::fcntl(listener_fd, libc::F_GETFL) };
        assert_ne!(fd_flags & libc::FD_CLOEXEC, 0);
        assert_ne!(fl_flags & libc::O_NONBLOCK, 0);

        // Bridge accepted Unix client -> guest smoltcp port 1023 and port 8080.
        let mut guest_phy = VirtioPhy::new();
        let mut gcfg =
            IfaceConfig::new(HardwareAddress::Ethernet(EthernetAddress(DEFAULT_GUEST_MAC)));
        gcfg.random_seed = 0x9999;
        let mut guest_iface = Interface::new(gcfg, &mut guest_phy, SmolInstant::from_millis(0));
        guest_iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::Ipv4(smol_ipv4(GUEST_IP)), 24));
        });
        let _ = guest_iface
            .routes_mut()
            .add_default_ipv4_route(smol_ipv4(GATEWAY_IP));
        let mut guest_socks = SocketSet::new(vec![]);

        let mut agent_listen = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 4096]),
            TcpSocketBuffer::new(vec![0u8; 4096]),
        );
        agent_listen.listen(AGENT_PORT).unwrap();
        let agent_h = guest_socks.add(agent_listen);

        let mut app_listen = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 4096]),
            TcpSocketBuffer::new(vec![0u8; 4096]),
        );
        app_listen.listen(8080).unwrap();
        let app_h = guest_socks.add(app_listen);

        let mut ev = Vec::new();
        let mut tx = Vec::new();
        let mut gc = StdInstant::now();
        let mut tick = 1i64;

        let mut run_unix_roundtrip = |sock: &Path, guest_h: SocketHandle, req: &[u8], rsp: &[u8]| {
            let mut client = UnixStream::connect(sock).unwrap();
            client.set_nonblocking(true).unwrap();
            client.write_all(req).unwrap();
            let mut guest_replied = false;
            let mut got = Vec::new();
            let dl = StdInstant::now() + Duration::from_secs(2);
            while StdInstant::now() < dl && got.len() < rsp.len() {
                eng.step(&mut ev, &mut tx, &mut gc, false);
                while let Some(f) = ch.pop_rx_for_guest() {
                    guest_phy.ingress.push_back(f);
                }
                guest_iface.poll(SmolInstant::from_millis(tick), &mut guest_phy, &mut guest_socks);
                tick += 1;
                while let Some(f) = guest_phy.egress.pop_front() {
                    ch.push_tx_from_guest(f);
                }
                let gs = guest_socks.get_mut::<TcpSocket>(guest_h);
                if gs.can_recv() && !guest_replied {
                    let mut tmp = [0u8; 64];
                    if let Ok(n) = gs.recv_slice(&mut tmp) {
                        if n >= req.len() {
                            gs.send_slice(rsp).unwrap();
                            guest_replied = true;
                        }
                    }
                }
                let mut rbuf = [0u8; 64];
                if let Ok(n) = client.read(&mut rbuf) {
                    got.extend_from_slice(&rbuf[..n]);
                }
                thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(got, rsp);
        };

        run_unix_roundtrip(&agent_path, agent_h, b"UNIX_AGENT_PING", b"UNIX_AGENT_PONG");
        assert_eq!(metrics.snapshot().inbound_rx_bytes, 0);
        assert_eq!(metrics.snapshot().inbound_tx_bytes, 0);

        run_unix_roundtrip(&app_path, app_h, b"UNIX_APP_REQ", b"UNIX_APP_RSP!");
        assert_eq!(metrics.snapshot().inbound_rx_bytes, 12);
        assert_eq!(metrics.snapshot().inbound_tx_bytes, 13);

        // Drop must unlink both Unix sockets cleanly.
        drop(eng);
        assert!(!agent_path.exists());
        assert!(!app_path.exists());
    }

    #[test]
    fn bind_private_unix_socket_avoids_umask_race_and_serves_after_rename() {
        let pid = std::process::id();
        let root = PathBuf::from(format!("/tmp/kido-priv-sock-{pid}"));
        let _ = std::fs::remove_dir_all(&root);
        // Intentionally make parent group/world-traversable (0755) to exercise private temp subdir.
        let mut dir_builder = std::fs::DirBuilder::new();
        dir_builder.mode(0o755);
        dir_builder.create(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let mut dir_threads = Vec::new();
        for tid in 0..4usize {
            let stop_c = Arc::clone(&stop);
            let root_c = root.clone();
            dir_threads.push(thread::spawn(move || {
                for i in 0..120usize {
                    if stop_c.load(Ordering::Relaxed) {
                        break;
                    }
                    let d = root_c.join(format!("d-{tid}-{i}"));
                    std::fs::create_dir_all(&d).unwrap();
                    let f = d.join("probe.bin");
                    std::fs::write(&f, b"ok").unwrap();
                    let d_mode = std::fs::metadata(&d).unwrap().permissions().mode() & 0o700;
                    assert_eq!(d_mode, 0o700, "concurrent dir creation lost owner rwx bits");
                    let _ = std::fs::remove_dir_all(&d);
                }
            }));
        }

        let mut bind_threads = Vec::new();
        for tid in 0..4usize {
            let root_c = root.clone();
            bind_threads.push(thread::spawn(move || {
                for i in 0..40usize {
                    let p = root_c.join(format!("s-{tid}-{i}.sock"));
                    let listener = bind_private_unix_socket(&p, "test socket").unwrap();
                    let meta = std::fs::symlink_metadata(&p).unwrap();
                    assert!(meta.file_type().is_socket());
                    assert_eq!(meta.permissions().mode() & 0o777, 0o600);

                    if i % 10 == 0 {
                        let mut client = UnixStream::connect(&p).unwrap();
                        client.write_all(b"ping").unwrap();
                        let (mut srv, _) = loop {
                            match listener.accept() {
                                Ok(pair) => break pair,
                                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                    thread::sleep(Duration::from_millis(1));
                                }
                                Err(e) => panic!("accept after rename failed: {e}"),
                            }
                        };
                        let mut buf = [0u8; 4];
                        srv.read_exact(&mut buf).unwrap();
                        assert_eq!(&buf, b"ping");
                    }
                    drop(listener);
                    std::fs::remove_file(&p).unwrap();
                }
            }));
        }

        for h in bind_threads {
            h.join().unwrap();
        }
        stop.store(true, Ordering::Relaxed);
        for h in dir_threads {
            h.join().unwrap();
        }

        // Verify zero leftover `.u*` temp subdirs remain.
        let leftover: Vec<_> = std::fs::read_dir(&root)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name())
            .collect();
        assert!(leftover.is_empty(), "leftover entries in {root:?}: {leftover:?}");

        // Exercise near-MAX_UNIX_SOCK_PATH_LEN fallback inside a private 0700 directory.
        let mut priv_builder = std::fs::DirBuilder::new();
        priv_builder.mode(0o700);
        let pad_len = MAX_UNIX_SOCK_PATH_LEN
            .saturating_sub(root.as_os_str().as_bytes().len() + 1 + 4);
        let long_priv_dir = root.join("p".repeat(pad_len.max(1)));
        priv_builder.create(&long_priv_dir).unwrap();
        std::fs::set_permissions(&long_priv_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let long_sock = long_priv_dir.join("a.s");
        assert!(long_sock.as_os_str().as_bytes().len() <= MAX_UNIX_SOCK_PATH_LEN);
        let long_listener = bind_private_unix_socket(&long_sock, "long socket").unwrap();
        let long_meta = std::fs::symlink_metadata(&long_sock).unwrap();
        assert!(long_meta.file_type().is_socket());
        assert_eq!(long_meta.permissions().mode() & 0o777, 0o600);
        let _conn = UnixStream::connect(&long_sock).unwrap();
        drop(long_listener);
        std::fs::remove_file(&long_sock).unwrap();

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn dns_deny_port_53_txid_qname_matching_and_http_keepalive_gate() {
        // 1. deny-port=53 blocks virtual DNS 10.0.2.3:53 for both UDP and TCP.
        let ch = NetChannel::new();
        let pol_no_dns = EgressPolicy::from_spec("public-only,deny-port=53").unwrap();
        let mut eng_no_dns = NetEngine::bind_with_policy(
            Arc::clone(&ch),
            DEFAULT_GUEST_MAC,
            &[],
            NetQuotaConfig::default(),
            pol_no_dns,
        )
        .unwrap();
        let mut ev = Vec::new();
        let mut tx = Vec::new();
        let mut gc = StdInstant::now();

        let q = make_test_dns_query(0x3131, b"\x04pypi\x03org\x00", 1);
        eng_no_dns.handle_guest_udp(GUEST_IP, 54001, DNS_IP, 53, &q);
        assert!(eng_no_dns.udp_outbound_by_token.is_empty());
        assert_eq!(eng_no_dns.metrics().snapshot().blocked_conns, 1);

        let dns_syn = make_tcp_syn_eth(GUEST_IP, 54002, DNS_IP, 53, 1);
        ch.push_tx_from_guest(dns_syn);
        eng_no_dns.step(&mut ev, &mut tx, &mut gc, false);
        assert_eq!(eng_no_dns.metrics().snapshot().blocked_conns, 2);

        // 2. Unsolicited / wrong-TXID / wrong-QNAME DNS replies must NOT populate domain_ip_cache.
        let ch2 = NetChannel::new();
        let pol_dom = EgressPolicy::from_spec("allowlist,allow-domain=pypi.org").unwrap();
        let mut eng = NetEngine::bind_with_policy(
            Arc::clone(&ch2),
            DEFAULT_GUEST_MAC,
            &[],
            NetQuotaConfig::default(),
            pol_dom,
        )
        .unwrap();
        let fake_dns = UdpSocket::bind("127.0.0.1:0").unwrap();
        let fake_dns_port = fake_dns.local_addr().unwrap().port();
        let dns_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        dns_sock.set_nonblocking(true).unwrap();
        let dns_local = dns_sock.local_addr().unwrap();
        let dns_tok = eng.alloc_udp_token();
        eng.poller
            .register(dns_sock.as_raw_fd(), dns_tok, EV_READ)
            .unwrap();
        let now = StdInstant::now();
        let mut tracker = PendingDnsTracker::default();
        tracker.record_raw(0xAAAA, vec!["pypi.org".to_string()], now);
        eng.udp_outbound_by_token.insert(
            dns_tok,
            UdpOutboundSession {
                guest_src_ip: GUEST_IP,
                guest_src_port: 54010,
                virtual_dst_ip: DNS_IP,
                virtual_dst_port: 53,
                expected_peer: SocketAddrV4::new(Ipv4Addr::LOCALHOST, fake_dns_port),
                traffic_class: TrafficClass::OutboundPublic,
                is_dns: true,
                pending_dns: tracker,
                socket: dns_sock,
                last_active: now,
            },
        );

        let make_a_reply = |txid: u16, qname: &[u8], ip: Ipv4Addr| -> Vec<u8> {
            let mut r = Vec::new();
            r.extend_from_slice(&txid.to_be_bytes());
            r.extend_from_slice(&0x8180u16.to_be_bytes());
            r.extend_from_slice(&1u16.to_be_bytes());
            r.extend_from_slice(&1u16.to_be_bytes());
            r.extend_from_slice(&0u16.to_be_bytes());
            r.extend_from_slice(&0u16.to_be_bytes());
            r.extend_from_slice(qname);
            r.extend_from_slice(&1u16.to_be_bytes());
            r.extend_from_slice(&1u16.to_be_bytes());
            r.extend_from_slice(&[0xc0, 0x0c]);
            r.extend_from_slice(&1u16.to_be_bytes());
            r.extend_from_slice(&1u16.to_be_bytes());
            r.extend_from_slice(&60u32.to_be_bytes());
            r.extend_from_slice(&4u16.to_be_bytes());
            r.extend_from_slice(&ip.octets());
            r
        };

        let spoof_ip = Ipv4Addr::new(93, 184, 216, 99);
        let legit_ip = Ipv4Addr::new(93, 184, 216, 34);
        // Wrong TXID -> ignored for domain_ip_cache.
        fake_dns
            .send_to(&make_a_reply(0xBBBB, b"\x04pypi\x03org\x00", spoof_ip), dns_local)
            .unwrap();
        // Right TXID, wrong QNAME -> ignored for domain_ip_cache.
        fake_dns
            .send_to(
                &make_a_reply(0xAAAA, b"\x05other\x03org\x00", spoof_ip),
                dns_local,
            )
            .unwrap();
        for _ in 0..20 {
            eng.step(&mut ev, &mut tx, &mut gc, false);
            thread::sleep(Duration::from_millis(1));
        }
        assert!(
            !eng.domain_ip_cache
                .contains_active_ip(spoof_ip, StdInstant::now()),
            "mismatched TXID/QNAME reply must not populate domain_ip_cache"
        );

        // Exact matching (0xAAAA, pypi.org) populates domain_ip_cache once.
        fake_dns
            .send_to(&make_a_reply(0xAAAA, b"\x04pypi\x03org\x00", legit_ip), dns_local)
            .unwrap();
        let dl = StdInstant::now() + Duration::from_secs(1);
        while StdInstant::now() < dl
            && !eng
                .domain_ip_cache
                .contains_active_ip(legit_ip, StdInstant::now())
        {
            eng.step(&mut ev, &mut tx, &mut gc, false);
            thread::sleep(Duration::from_millis(1));
        }
        assert!(eng
            .domain_ip_cache
            .allows_ip_for_host(legit_ip, "pypi.org", StdInstant::now()));

        // Replaying the consumed TXID 0xAAAA with a new IP must NOT poison domain_ip_cache.
        let replay_ip = Ipv4Addr::new(93, 184, 216, 100);
        fake_dns
            .send_to(&make_a_reply(0xAAAA, b"\x04pypi\x03org\x00", replay_ip), dns_local)
            .unwrap();
        for _ in 0..20 {
            eng.step(&mut ev, &mut tx, &mut gc, false);
            thread::sleep(Duration::from_millis(1));
        }
        assert!(!eng
            .domain_ip_cache
            .contains_active_ip(replay_ip, StdInstant::now()));
    }

    #[test]
    fn net_engine_restores_domain_cache_and_tcp_anchor_hook() {
        let ch = NetChannel::new();
        let mut pol = EgressPolicy::from_spec("public-only,allow-domain=pypi.org").unwrap();
        pol.add_blocked_host_ipv4(Ipv4Addr::new(198, 51, 100, 7));
        let mut eng = NetEngine::bind_with_policy(
            Arc::clone(&ch),
            DEFAULT_GUEST_MAC,
            &[],
            NetQuotaConfig::default(),
            pol,
        )
        .unwrap();

        let restored = eng.restore_domain_ip_cache(&[
            DomainIpSnapshotEntry {
                domain: "pypi.org".to_string(),
                ipv4: [151, 101, 0, 223],
                remaining_ttl_secs: 180,
            },
            DomainIpSnapshotEntry {
                domain: "pypi.org".to_string(),
                ipv4: [198, 51, 100, 7], // blocked host IPv4
                remaining_ttl_secs: 180,
            },
            DomainIpSnapshotEntry {
                domain: "pypi.org".to_string(),
                ipv4: [127, 0, 0, 1], // loopback
                remaining_ttl_secs: 180,
            },
            DomainIpSnapshotEntry {
                domain: "evil.example".to_string(), // disallowed domain
                ipv4: [93, 184, 216, 34],
                remaining_ttl_secs: 180,
            },
        ]);
        assert_eq!(restored, 1);
        assert!(eng.domain_ip_cache.allows_ip_for_host(
            Ipv4Addr::new(151, 101, 0, 223),
            "pypi.org",
            StdInstant::now()
        ));

        // Default export is empty; FastRst accepts valid bundle returning 0, AnchoredMux fails closed.
        assert!(eng.export_anchored_tcp_flows().is_empty());
        let bundle = AnchoredTcpSnapshotBundle {
            flows: vec![AnchoredTcpFlowSnapshot {
                flow_id: [0x44; 16],
                guest_ip: GUEST_IP,
                guest_port: 50001,
                remote_ip: Ipv4Addr::new(151, 101, 0, 223),
                remote_port: 443,
                state: AnchoredTcpState::Established,
                local_seq: 1,
                remote_seq: 2,
                recv_wnd: 32768,
                send_wnd: 32768,
                rx_buffered: Vec::new(),
                tx_buffered: Vec::new(),
                anchor_token_id: "tok-1".to_string(),
            }],
        };
        assert_eq!(
            eng.prepare_restored_tcp_flows(&bundle, TcpAnchorRestoreMode::FastRst)
                .unwrap(),
            0
        );
        assert!(eng
            .prepare_restored_tcp_flows(&bundle, TcpAnchorRestoreMode::AnchoredMux)
            .is_err());

        // Pause hook exports quiesced domain_ip_cache via NetPauseControl.
        let shutdown = Arc::new(AtomicBool::new(false));
        let (pause_ctrl, handle) = eng.spawn(Arc::clone(&shutdown)).unwrap();
        pause_ctrl.pause();
        let snap_dns = pause_ctrl.domain_ip_cache_snapshot();
        assert_eq!(snap_dns.len(), 1);
        assert_eq!(snap_dns[0].domain, "pypi.org");
        assert_eq!(snap_dns[0].ipv4, [151, 101, 0, 223]);
        shutdown.store(true, Ordering::Release);
        pause_ctrl.wake_shutdown();
        let _ = handle.join();
    }

    #[test]
    fn pump_tcp_sessions_reuses_scratch_skips_idle_and_avoids_redundant_poller_modify() {
        let ch = NetChannel::new();
        let fwd = parse_forward("tcp:127.0.0.1:0:2025").unwrap();
        let mut eng = NetEngine::bind(Arc::clone(&ch), DEFAULT_GUEST_MAC, &[fwd], true).unwrap();
        let host_port = eng.bound_tcp_port(0).unwrap();

        let mut guest_phy = VirtioPhy::new();
        let mut gcfg =
            IfaceConfig::new(HardwareAddress::Ethernet(EthernetAddress(DEFAULT_GUEST_MAC)));
        gcfg.random_seed = 0x55aa;
        let mut guest_iface = Interface::new(gcfg, &mut guest_phy, SmolInstant::from_millis(0));
        guest_iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::Ipv4(smol_ipv4(GUEST_IP)), 24));
        });
        let _ = guest_iface
            .routes_mut()
            .add_default_ipv4_route(smol_ipv4(GATEWAY_IP));
        let mut guest_socks = SocketSet::new(vec![]);

        const NUM_CONNS: usize = 17; // 16 idle + 1 active
        let mut guest_handles = Vec::with_capacity(NUM_CONNS);
        for _ in 0..NUM_CONNS {
            let mut s = TcpSocket::new(
                TcpSocketBuffer::new(vec![0u8; 8192]),
                TcpSocketBuffer::new(vec![0u8; 8192]),
            );
            s.listen(2025).unwrap();
            guest_handles.push(guest_socks.add(s));
        }

        let mut host_streams = Vec::with_capacity(NUM_CONNS);
        for _ in 0..NUM_CONNS {
            let s = TcpStream::connect(SocketAddrV4::new(Ipv4Addr::LOCALHOST, host_port)).unwrap();
            s.set_nonblocking(true).unwrap();
            host_streams.push(s);
        }

        let mut ev = Vec::new();
        let mut tx = Vec::new();
        let mut gc = StdInstant::now();
        let start = StdInstant::now();

        let drive_once = |eng: &mut NetEngine,
                          ch: &Arc<NetChannel>,
                          guest_phy: &mut VirtioPhy,
                          guest_iface: &mut Interface,
                          guest_socks: &mut SocketSet<'static>,
                          ev: &mut Vec<PollEvent>,
                          tx: &mut Vec<NetPacket>,
                          gc: &mut StdInstant| {
            eng.step(ev, tx, gc, false);
            while let Some(frame) = ch.pop_rx_for_guest() {
                guest_phy.ingress.push_back(frame);
            }
            let now = SmolInstant::from_millis(start.elapsed().as_millis() as i64);
            guest_iface.poll(now, guest_phy, guest_socks);
            while let Some(frame) = guest_phy.egress.pop_front() {
                ch.push_tx_from_guest(frame);
            }
        };

        // Drive all 17 connections to steady-state Established.
        let hs_deadline = StdInstant::now() + Duration::from_secs(3);
        while StdInstant::now() < hs_deadline {
            drive_once(
                &mut eng,
                &ch,
                &mut guest_phy,
                &mut guest_iface,
                &mut guest_socks,
                &mut ev,
                &mut tx,
                &mut gc,
            );
            let all_est = guest_handles
                .iter()
                .all(|&h| guest_socks.get::<TcpSocket>(h).state() == State::Established);
            if all_est && eng.tcp_sessions.len() == NUM_CONNS && eng.timed_tcp_sessions.is_empty() {
                break;
            }
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(eng.tcp_sessions.len(), NUM_CONNS);
        assert!(
            eng.timed_tcp_sessions.is_empty(),
            "all established sessions must exit timed_tcp_sessions"
        );

        // Settle any residual handshake dirty flags with one extra step.
        drive_once(
            &mut eng,
            &ch,
            &mut guest_phy,
            &mut guest_iface,
            &mut guest_socks,
            &mut ev,
            &mut tx,
            &mut gc,
        );
        // Push housekeeping timestamp to now so no periodic sweep runs during the idle check.
        eng.last_tcp_housekeeping = StdInstant::now();

        let rx_buf_ptr = eng.tcp_rx_buf.as_ptr();
        let rx_buf_len = eng.tcp_rx_buf.len();
        assert_eq!(rx_buf_len, TCP_RX_SCRATCH_BYTES);
        let modify_before = eng.poller.modify_calls();
        let visits_before = eng.tcp_pump_visits;

        // 1. Completely idle steps MUST visit 0 sessions and issue 0 poller.modify calls.
        for _ in 0..10 {
            eng.step(&mut ev, &mut tx, &mut gc, false);
        }
        assert_eq!(
            eng.tcp_pump_visits, visits_before,
            "idle steps must not scan idle TCP sessions"
        );
        assert_eq!(
            eng.poller.modify_calls(),
            modify_before,
            "idle steps must issue zero poller.modify calls"
        );
        assert_eq!(
            eng.tcp_rx_buf.as_ptr(),
            rx_buf_ptr,
            "scratch rx_buf must be reused without reallocation"
        );

        // 2. Drive bidirectional traffic on ONLY 1 active connection (index 0) while 16 stay idle.
        host_streams[0].write_all(b"ping-active-0").unwrap();
        let mut guest_active_idx: Option<usize> = None;
        let mut guest_received = Vec::new();
        let active_deadline = StdInstant::now() + Duration::from_secs(2);
        while guest_received.len() < b"ping-active-0".len() && StdInstant::now() < active_deadline {
            drive_once(
                &mut eng,
                &ch,
                &mut guest_phy,
                &mut guest_iface,
                &mut guest_socks,
                &mut ev,
                &mut tx,
                &mut gc,
            );
            for (idx, &h) in guest_handles.iter().enumerate() {
                let gs = guest_socks.get_mut::<TcpSocket>(h);
                if gs.can_recv() {
                    let mut tmp = [0u8; 64];
                    if let Ok(n) = gs.recv_slice(&mut tmp) {
                        if n > 0 {
                            guest_active_idx = Some(idx);
                            guest_received.extend_from_slice(&tmp[..n]);
                        }
                    }
                }
            }
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(guest_received, b"ping-active-0");

        let active_h = guest_handles[guest_active_idx.unwrap()];
        guest_socks
            .get_mut::<TcpSocket>(active_h)
            .send_slice(b"pong-active-0")
            .unwrap();
        let now = SmolInstant::from_millis(start.elapsed().as_millis() as i64);
        guest_iface.poll(now, &mut guest_phy, &mut guest_socks);
        while let Some(frame) = guest_phy.egress.pop_front() {
            ch.push_tx_from_guest(frame);
        }

        let mut host_received = Vec::new();
        let mut tmp = [0u8; 64];
        let pong_deadline = StdInstant::now() + Duration::from_secs(2);
        while host_received.len() < b"pong-active-0".len() && StdInstant::now() < pong_deadline {
            drive_once(
                &mut eng,
                &ch,
                &mut guest_phy,
                &mut guest_iface,
                &mut guest_socks,
                &mut ev,
                &mut tx,
                &mut gc,
            );
            if let Ok(n) = host_streams[0].read(&mut tmp) {
                host_received.extend_from_slice(&tmp[..n]);
            }
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(host_received, b"pong-active-0");

        assert_eq!(
            eng.tcp_rx_buf.as_ptr(),
            rx_buf_ptr,
            "active TCP traffic must reuse pre-allocated scratch rx_buf"
        );
        assert_eq!(
            eng.poller.modify_calls(),
            modify_before,
            "steady-state active session with unchanged EV_READ interest must issue 0 poller.modify calls"
        );
        let active_visits = eng.tcp_pump_visits - visits_before;
        assert!(
            active_visits > 0 && active_visits < (NUM_CONNS as u64),
            "expected O(1) visits for 1 active connection among {NUM_CONNS}, got {active_visits}"
        );

        // 3. Previously idle connection (index 10) wakes immediately when host sends data.
        host_streams[10].write_all(b"wake-idle-10").unwrap();
        let mut idle_woke = Vec::new();
        let wake_deadline = StdInstant::now() + Duration::from_secs(2);
        while idle_woke.len() < b"wake-idle-10".len() && StdInstant::now() < wake_deadline {
            drive_once(
                &mut eng,
                &ch,
                &mut guest_phy,
                &mut guest_iface,
                &mut guest_socks,
                &mut ev,
                &mut tx,
                &mut gc,
            );
            for &h in &guest_handles {
                let gs = guest_socks.get_mut::<TcpSocket>(h);
                if gs.can_recv() {
                    let mut buf = [0u8; 64];
                    if let Ok(n) = gs.recv_slice(&mut buf) {
                        if n > 0 {
                            idle_woke.extend_from_slice(&buf[..n]);
                        }
                    }
                }
            }
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(idle_woke, b"wake-idle-10");
    }

    #[test]
    fn tcp_tso4_and_checksum_offload_egress_segmentation_and_guest_tx_ingest() {
        use crate::virtio::net::{
            VIRTIO_NET_F_CSUM, VIRTIO_NET_F_HOST_TSO4, VIRTIO_NET_F_MRG_RXBUF,
        };

        // 1. Unit-test `prepare_egress_packets` across all 4 offload feature modes.
        let payload: Vec<u8> = (0..5000usize).map(|i| ((i * 29 + 11) & 0xff) as u8).collect();
        let make_tso4_frame = |data: &[u8], fin: bool, psh: bool| -> Vec<u8> {
            let ip_total = 20 + 20 + data.len();
            let mut frame = vec![0u8; 14 + ip_total];
            let mut eth = EthernetFrame::new_unchecked(&mut frame);
            eth.set_src_addr(EthernetAddress(ROUTER_MAC));
            eth.set_dst_addr(EthernetAddress(DEFAULT_GUEST_MAC));
            eth.set_ethertype(EthernetProtocol::Ipv4);
            let mut ip = Ipv4Packet::new_unchecked(eth.payload_mut());
            ip.set_version(4);
            ip.set_header_len(20);
            ip.set_total_len(ip_total as u16);
            ip.set_ident(0x1234);
            ip.set_dont_frag(true);
            ip.set_hop_limit(64);
            ip.set_next_header(IpProtocol::Tcp);
            ip.set_src_addr(smol_ipv4(GATEWAY_IP));
            ip.set_dst_addr(smol_ipv4(GUEST_IP));
            ip.fill_checksum();
            let mut tcp = TcpPacket::new_unchecked(ip.payload_mut());
            tcp.set_src_port(443);
            tcp.set_dst_port(50001);
            tcp.set_seq_number(smoltcp::wire::TcpSeqNumber(1000));
            tcp.set_ack_number(smoltcp::wire::TcpSeqNumber(2000));
            tcp.set_header_len(20);
            tcp.set_ack(true);
            tcp.set_fin(fin);
            tcp.set_psh(psh);
            tcp.set_window_len(32768);
            tcp.payload_mut().copy_from_slice(data);
            tcp.set_checksum(0);
            frame
        };

        // 1a. GUEST_CSUM | GUEST_TSO4: single GSO_TCPV4 superframe with full tcp_len seed.
        let mut out = Vec::new();
        prepare_egress_packets(
            make_tso4_frame(&payload, true, true),
            PhyEgressMeta {
                gso_size: 1460,
                needs_tcp_csum: true,
            },
            VIRTIO_NET_F_GUEST_CSUM | VIRTIO_NET_F_GUEST_TSO4,
            &mut out,
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].hdr.flags, VIRTIO_NET_HDR_F_NEEDS_CSUM);
        assert_eq!(out[0].hdr.gso_type, VIRTIO_NET_HDR_GSO_TCPV4);
        assert_eq!(out[0].hdr.hdr_len, 54);
        assert_eq!(out[0].hdr.gso_size, 1460);
        assert_eq!(out[0].hdr.csum_start, 34);
        assert_eq!(out[0].hdr.csum_offset, 16);
        let eth0 = EthernetFrame::new_checked(&out[0].data).unwrap();
        let ip0 = Ipv4Packet::new_checked(eth0.payload()).unwrap();
        let tcp0 = TcpPacket::new_checked(ip0.payload()).unwrap();
        let expected_tcp_len = (20 + payload.len()) as u16;
        assert_eq!(
            tcp0.checksum(),
            ipv4_pseudo_header_partial_sum(
                GATEWAY_IP.octets(),
                GUEST_IP.octets(),
                6,
                expected_tcp_len,
            )
        );
        // Completing the partial checksum directly (as `skb_checksum_help` does when forwarding)
        // must produce a valid TCP checksum across the full superframe.
        let mut completed_superframe = out[0].data.clone();
        assert!(complete_partial_checksum(
            &mut completed_superframe,
            usize::from(out[0].hdr.csum_start),
            usize::from(out[0].hdr.csum_offset),
        ));
        {
            let ceth = EthernetFrame::new_checked(&completed_superframe).unwrap();
            let cip = Ipv4Packet::new_checked(ceth.payload()).unwrap();
            let ctcp = TcpPacket::new_checked(cip.payload()).unwrap();
            assert!(ctcp.verify_checksum(
                &IpAddress::Ipv4(cip.src_addr()),
                &IpAddress::Ipv4(cip.dst_addr()),
            ));
        }

        // 1b. GUEST_CSUM only (no GUEST_TSO4): segmented into 4 frames with NEEDS_CSUM.
        out.clear();
        prepare_egress_packets(
            make_tso4_frame(&payload, true, true),
            PhyEgressMeta {
                gso_size: 1460,
                needs_tcp_csum: true,
            },
            VIRTIO_NET_F_GUEST_CSUM,
            &mut out,
        );
        assert_eq!(out.len(), 4);
        let mut reassembled = Vec::new();
        for (idx, pkt) in out.iter_mut().enumerate() {
            assert_eq!(pkt.hdr.flags, VIRTIO_NET_HDR_F_NEEDS_CSUM);
            assert_eq!(pkt.hdr.gso_type, VIRTIO_NET_HDR_GSO_NONE);
            assert_eq!(pkt.hdr.csum_start, 34);
            assert_eq!(pkt.hdr.csum_offset, 16);
            assert!(complete_partial_checksum(
                &mut pkt.data,
                usize::from(pkt.hdr.csum_start),
                usize::from(pkt.hdr.csum_offset),
            ));
            let eth = EthernetFrame::new_checked(&pkt.data).unwrap();
            let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
            assert!(ip.verify_checksum());
            assert_eq!(ip.ident(), 0x1234u16.wrapping_add(idx as u16));
            let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
            assert!(tcp.verify_checksum(
                &IpAddress::Ipv4(ip.src_addr()),
                &IpAddress::Ipv4(ip.dst_addr()),
            ));
            assert_eq!(tcp.seq_number().0, 1000 + (idx * 1460) as i32);
            assert_eq!(tcp.fin(), idx == 3);
            assert_eq!(tcp.psh(), idx == 3);
            reassembled.extend_from_slice(tcp.payload());
        }
        assert_eq!(reassembled, payload);

        // 1c. Legacy guest (features == 0): segmented into 4 plain frames with full checksums.
        out.clear();
        prepare_egress_packets(
            make_tso4_frame(&payload, false, true),
            PhyEgressMeta {
                gso_size: 1460,
                needs_tcp_csum: true,
            },
            0,
            &mut out,
        );
        assert_eq!(out.len(), 4);
        for (idx, pkt) in out.iter().enumerate() {
            assert_eq!(pkt.hdr, VirtioNetHdr::default());
            let eth = EthernetFrame::new_checked(&pkt.data).unwrap();
            let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
            assert!(ip.verify_checksum());
            let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
            assert!(tcp.verify_checksum(
                &IpAddress::Ipv4(ip.src_addr()),
                &IpAddress::Ipv4(ip.dst_addr()),
            ));
            assert_eq!(tcp.psh(), idx == 3);
        }

        // 1d. Non-GSO TCP frame: GUEST_CSUM sets partial checksum, legacy sets full checksum.
        out.clear();
        prepare_egress_packets(
            make_tso4_frame(&payload[..200], false, true),
            PhyEgressMeta {
                gso_size: 0,
                needs_tcp_csum: true,
            },
            VIRTIO_NET_F_GUEST_CSUM,
            &mut out,
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].hdr.flags, VIRTIO_NET_HDR_F_NEEDS_CSUM);
        assert!(complete_partial_checksum(&mut out[0].data, 34, 16));
        {
            let eth = EthernetFrame::new_checked(&out[0].data).unwrap();
            let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
            let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
            assert!(tcp.verify_checksum(
                &IpAddress::Ipv4(ip.src_addr()),
                &IpAddress::Ipv4(ip.dst_addr()),
            ));
        }

        // 2. End-to-end NetEngine TSO4 egress + guest HOST_TSO4 superframe TX ingest.
        let ch = NetChannel::new();
        ch.set_guest_features(
            VIRTIO_NET_F_CSUM
                | VIRTIO_NET_F_GUEST_CSUM
                | VIRTIO_NET_F_HOST_TSO4
                | VIRTIO_NET_F_GUEST_TSO4
                | VIRTIO_NET_F_MRG_RXBUF,
        );
        let fwd = parse_forward("tcp:127.0.0.1:0:4040").unwrap();
        let mut eng = NetEngine::bind(Arc::clone(&ch), DEFAULT_GUEST_MAC, &[fwd], true).unwrap();
        let host_port = eng.bound_tcp_port(0).unwrap();

        let mut host_sock =
            TcpStream::connect(SocketAddrV4::new(Ipv4Addr::LOCALHOST, host_port)).unwrap();
        host_sock.set_nonblocking(true).unwrap();

        let mut ev = Vec::new();
        let mut tx = Vec::new();
        let mut gc = StdInstant::now();

        // Wait for SYN from NetEngine to guest port 4040.
        let mut syn_pkt = None;
        let deadline = StdInstant::now() + Duration::from_secs(2);
        while syn_pkt.is_none() && StdInstant::now() < deadline {
            eng.step(&mut ev, &mut tx, &mut gc, false);
            if let Some(pkt) = ch.pop_rx_packet_for_guest() {
                let eth = EthernetFrame::new_checked(&pkt.data).unwrap();
                if eth.ethertype() == EthernetProtocol::Ipv4 {
                    let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
                    if ip.next_header() == IpProtocol::Tcp {
                        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
                        if tcp.syn() && tcp.dst_port() == 4040 {
                            syn_pkt = Some(pkt);
                        }
                    }
                }
            }
            thread::sleep(Duration::from_millis(1));
        }
        let syn_pkt = syn_pkt.expect("expected inbound SYN to guest port 4040");
        assert_eq!(syn_pkt.hdr.flags, VIRTIO_NET_HDR_F_NEEDS_CSUM);
        let (peer_ip, peer_port, peer_isn) = {
            let eth = EthernetFrame::new_checked(&syn_pkt.data).unwrap();
            let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
            let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
            (std_ipv4(ip.src_addr()), tcp.src_port(), tcp.seq_number().0)
        };

        // Send guest SYN-ACK (with NEEDS_CSUM and zero TCP checksum) to complete handshake.
        let guest_isn: i32 = 50000;
        let build_guest_tcp = |seq: i32, ack: i32, syn: bool, data: &[u8], zero_ip_len: bool| {
            let tcp_hdr_len = if syn { 24 } else { 20 };
            let ip_total = 20 + tcp_hdr_len + data.len();
            let mut frame = vec![0u8; 14 + ip_total];
            let mut eth = EthernetFrame::new_unchecked(&mut frame);
            eth.set_src_addr(EthernetAddress(DEFAULT_GUEST_MAC));
            eth.set_dst_addr(EthernetAddress(ROUTER_MAC));
            eth.set_ethertype(EthernetProtocol::Ipv4);
            let mut ip = Ipv4Packet::new_unchecked(eth.payload_mut());
            ip.set_version(4);
            ip.set_header_len(20);
            ip.set_total_len(ip_total as u16);
            ip.set_hop_limit(64);
            ip.set_next_header(IpProtocol::Tcp);
            ip.set_src_addr(smol_ipv4(GUEST_IP));
            ip.set_dst_addr(smol_ipv4(peer_ip));
            ip.set_checksum(0);
            let mut tcp = TcpPacket::new_unchecked(ip.payload_mut());
            tcp.set_src_port(4040);
            tcp.set_dst_port(peer_port);
            tcp.set_seq_number(smoltcp::wire::TcpSeqNumber(seq));
            tcp.set_ack_number(smoltcp::wire::TcpSeqNumber(ack));
            tcp.set_header_len(tcp_hdr_len as u8);
            tcp.set_syn(syn);
            tcp.set_ack(true);
            tcp.set_window_len(65535);
            if syn {
                // Standard TCP MSS=1460 option so smoltcp negotiates 1460-byte TSO4 segments.
                tcp.options_mut()[..4].copy_from_slice(&[2, 4, 0x05, 0xb4]);
            }
            tcp.payload_mut().copy_from_slice(data);
            tcp.set_checksum(0);
            if zero_ip_len {
                frame[16..18].copy_from_slice(&0u16.to_be_bytes());
            }
            frame
        };

        ch.push_tx_packets_from_guest(std::iter::once(NetPacket {
            hdr: VirtioNetHdr {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                gso_type: VIRTIO_NET_HDR_GSO_NONE,
                hdr_len: 54,
                gso_size: 0,
                csum_start: 34,
                csum_offset: 16,
                num_buffers: 0,
            },
            data: build_guest_tcp(guest_isn, peer_isn.wrapping_add(1), true, &[], false),
        }));
        eng.step(&mut ev, &mut tx, &mut gc, false);

        // Drain handshake ACK from NetEngine and write 32 KiB from host -> guest.
        while ch.pop_rx_packet_for_guest().is_some() {}
        let host_tx_data: Vec<u8> = (0..32_768usize)
            .map(|i| ((i.wrapping_mul(17).wrapping_add(3)) & 0xff) as u8)
            .collect();
        host_sock.write_all(&host_tx_data).unwrap();

        let mut saw_tso4_egress = false;
        let mut guest_rx_bytes = Vec::new();
        let mut next_peer_seq = peer_isn.wrapping_add(1);
        let tso_deadline = StdInstant::now() + Duration::from_secs(2);
        while guest_rx_bytes.len() < host_tx_data.len() && StdInstant::now() < tso_deadline {
            eng.step(&mut ev, &mut tx, &mut gc, false);
            let mut progressed = false;
            while let Some(pkt) = ch.pop_rx_packet_for_guest() {
                let eth = EthernetFrame::new_checked(&pkt.data).unwrap();
                if eth.ethertype() != EthernetProtocol::Ipv4 {
                    continue;
                }
                let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
                if ip.next_header() != IpProtocol::Tcp {
                    continue;
                }
                let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
                if !tcp.payload().is_empty() {
                    if pkt.hdr.gso_type == VIRTIO_NET_HDR_GSO_TCPV4 && pkt.data.len() > MAX_FRAME_LEN
                    {
                        assert_eq!(pkt.hdr.flags, VIRTIO_NET_HDR_F_NEEDS_CSUM);
                        assert_eq!(pkt.hdr.gso_size, 1460);
                        saw_tso4_egress = true;
                    }
                    if tcp.seq_number().0 == next_peer_seq {
                        guest_rx_bytes.extend_from_slice(tcp.payload());
                        next_peer_seq = next_peer_seq.wrapping_add(tcp.payload().len() as i32);
                        progressed = true;
                    }
                }
            }
            if progressed {
                ch.push_tx_packets_from_guest(std::iter::once(NetPacket {
                    hdr: VirtioNetHdr {
                        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                        gso_type: VIRTIO_NET_HDR_GSO_NONE,
                        hdr_len: 54,
                        gso_size: 0,
                        csum_start: 34,
                        csum_offset: 16,
                        num_buffers: 0,
                    },
                    data: build_guest_tcp(guest_isn.wrapping_add(1), next_peer_seq, false, &[], false),
                }));
            }
            thread::sleep(Duration::from_millis(1));
        }
        assert!(
            saw_tso4_egress,
            "expected smoltcp segmentation-offload to emit GSO_TCPV4 superframes >1514 bytes"
        );
        assert_eq!(guest_rx_bytes, host_tx_data);

        // Guest sends a 16 KiB HOST_TSO4 + NEEDS_CSUM superframe with IPv4 total_len == 0.
        let guest_tx_data: Vec<u8> = (0..16_384usize)
            .map(|i| ((i.wrapping_mul(41).wrapping_add(9)) & 0xff) as u8)
            .collect();
        ch.push_tx_packets_from_guest(std::iter::once(NetPacket {
            hdr: VirtioNetHdr {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
                hdr_len: 54,
                gso_size: 1460,
                csum_start: 34,
                csum_offset: 16,
                num_buffers: 0,
            },
            data: build_guest_tcp(
                guest_isn.wrapping_add(1),
                next_peer_seq,
                false,
                &guest_tx_data,
                true,
            ),
        }));

        let mut host_rx = Vec::new();
        let mut tmp = [0u8; 4096];
        let rx_deadline = StdInstant::now() + Duration::from_secs(2);
        while host_rx.len() < guest_tx_data.len() && StdInstant::now() < rx_deadline {
            eng.step(&mut ev, &mut tx, &mut gc, false);
            loop {
                match host_sock.read(&mut tmp) {
                    Ok(0) => break,
                    Ok(n) => host_rx.extend_from_slice(&tmp[..n]),
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => panic!("host read failed: {e}"),
                }
            }
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(host_rx, guest_tx_data);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn tx_ioevent_wakes_net_engine_and_drains_virtio_tx_callback() {
        let ch = NetChannel::new();
        let mut eng = NetEngine::bind(Arc::clone(&ch), DEFAULT_GUEST_MAC, &[], true).unwrap();
        let efd = crate::virtio::blk::create_nonblock_eventfd().unwrap();
        let raw_efd = efd.as_raw_fd();
        let fired = Arc::new(AtomicU64::new(0));
        let fired_cb = Arc::clone(&fired);
        eng.attach_tx_ioevent(
            efd,
            Arc::new(move || {
                fired_cb.fetch_add(1, Ordering::AcqRel);
                false
            }),
        )
        .unwrap();

        let one: u64 = 1;
        let written = unsafe {
            libc::write(
                raw_efd,
                (&one as *const u64).cast::<libc::c_void>(),
                std::mem::size_of::<u64>(),
            )
        };
        assert_eq!(written as usize, std::mem::size_of::<u64>());

        let mut ev = Vec::new();
        let mut tx = Vec::new();
        let mut gc = StdInstant::now();
        eng.step(&mut ev, &mut tx, &mut gc, false);
        assert_eq!(fired.load(Ordering::Acquire), 1);
    }

    #[test]
    fn udp_tunneled_tx_with_inner_needs_csum_completes_inner_checksum() {
        let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        srv.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let srv_port = srv.local_addr().unwrap().port();

        let ch = NetChannel::new();
        let mut eng = NetEngine::bind(Arc::clone(&ch), DEFAULT_GUEST_MAC, &[], false).unwrap();
        let ext_ip = Ipv4Addr::new(93, 184, 216, 34);
        let out_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        out_sock.set_nonblocking(true).unwrap();
        out_sock
            .connect(SocketAddrV4::new(Ipv4Addr::LOCALHOST, srv_port))
            .unwrap();
        let utok = eng.alloc_udp_token();
        eng.udp_outbound_by_token.insert(
            utok,
            UdpOutboundSession {
                guest_src_ip: GUEST_IP,
                guest_src_port: 54789,
                virtual_dst_ip: ext_ip,
                virtual_dst_port: 4789,
                expected_peer: SocketAddrV4::new(Ipv4Addr::LOCALHOST, srv_port),
                traffic_class: TrafficClass::OutboundPublic,
                is_dns: false,
                pending_dns: PendingDnsTracker::default(),
                socket: out_sock,
                last_active: StdInstant::now(),
            },
        );
        eng.udp_outbound_by_key
            .insert((GUEST_IP, 54789, ext_ip, 4789), utok);

        // Construct an outer IPv4/UDP packet carrying an 8-byte VXLAN header + inner IPv4/TCP
        // frame whose TCP checksum is seeded with its pseudo-header partial sum and marked via
        // VIRTIO_NET_HDR_F_NEEDS_CSUM pointing inside the outer UDP payload.
        let inner_src = Ipv4Addr::new(10, 99, 0, 1);
        let inner_dst = Ipv4Addr::new(10, 99, 0, 2);
        let inner_payload = b"vxlan-inner-tcp-data";
        let inner_ip_total = 20 + 20 + inner_payload.len();
        let mut inner = vec![0u8; 8 + inner_ip_total];
        inner[0] = 0x08; // VXLAN I-flag
        {
            let mut iip = Ipv4Packet::new_unchecked(&mut inner[8..]);
            iip.set_version(4);
            iip.set_header_len(20);
            iip.set_total_len(inner_ip_total as u16);
            iip.set_hop_limit(64);
            iip.set_next_header(IpProtocol::Tcp);
            iip.set_src_addr(smol_ipv4(inner_src));
            iip.set_dst_addr(smol_ipv4(inner_dst));
            iip.fill_checksum();
            let mut itcp = TcpPacket::new_unchecked(iip.payload_mut());
            itcp.set_src_port(12345);
            itcp.set_dst_port(8080);
            itcp.set_header_len(20);
            itcp.set_ack(true);
            itcp.payload_mut().copy_from_slice(inner_payload);
            let partial = ipv4_pseudo_header_partial_sum(
                inner_src.octets(),
                inner_dst.octets(),
                6,
                (20 + inner_payload.len()) as u16,
            );
            itcp.set_checksum(partial);
        }

        let outer_udp_len = 8 + inner.len();
        let outer_ip_total = 20 + outer_udp_len;
        let mut frame = vec![0u8; 14 + outer_ip_total];
        {
            let mut eth = EthernetFrame::new_unchecked(&mut frame);
            eth.set_src_addr(EthernetAddress(DEFAULT_GUEST_MAC));
            eth.set_dst_addr(EthernetAddress(ROUTER_MAC));
            eth.set_ethertype(EthernetProtocol::Ipv4);
            let mut ip = Ipv4Packet::new_unchecked(eth.payload_mut());
            ip.set_version(4);
            ip.set_header_len(20);
            ip.set_total_len(outer_ip_total as u16);
            ip.set_hop_limit(64);
            ip.set_next_header(IpProtocol::Udp);
            ip.set_src_addr(smol_ipv4(GUEST_IP));
            ip.set_dst_addr(smol_ipv4(ext_ip));
            ip.fill_checksum();
            let mut udp = UdpPacket::new_unchecked(ip.payload_mut());
            udp.set_src_port(54789);
            udp.set_dst_port(4789);
            udp.set_len(outer_udp_len as u16);
            udp.payload_mut().copy_from_slice(&inner);
            udp.set_checksum(0);
        }

        // csum_start = 14 (eth) + 20 (outer ip) + 8 (outer udp) + 8 (vxlan) + 20 (inner ip) = 70.
        let pkt = NetPacket {
            hdr: VirtioNetHdr {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                gso_type: VIRTIO_NET_HDR_GSO_NONE,
                hdr_len: 0,
                gso_size: 0,
                csum_start: 70,
                csum_offset: 16,
                num_buffers: 0,
            },
            data: frame,
        };
        eng.ingest_guest_packet(pkt);

        let mut got = vec![0u8; 256];
        let (n, _) = srv.recv_from(&mut got).unwrap();
        assert_eq!(n, inner.len());
        let rx_ip = Ipv4Packet::new_checked(&got[8..n]).unwrap();
        let rx_tcp = TcpPacket::new_checked(rx_ip.payload()).unwrap();
        assert!(
            rx_tcp.verify_checksum(
                &IpAddress::Ipv4(rx_ip.src_addr()),
                &IpAddress::Ipv4(rx_ip.dst_addr()),
            ),
            "outer UDP tunnel TX must complete inner NEEDS_CSUM before forwarding"
        );
        assert_eq!(rx_tcp.payload(), inner_payload);
    }

    #[test]
    fn non_ioeventfd_saturated_tx_resumes_after_channel_drain_without_guest_kick() {
        use crate::irq::{SpiBackend, SpiMux};
        use crate::memory::{GuestMemory, RAM_BASE};
        use crate::virtio::net::{
            VirtioNet, VIRTIO_NET_F_CSUM, VIRTIO_NET_F_HOST_TSO4, VIRTIO_NET_HDR_F_NEEDS_CSUM,
            VIRTIO_NET_HDR_GSO_TCPV4, VIRTIO_NET_HDR_LEN,
        };
        use crate::virtio::pci::{
            VirtioPciDevice, COMMON_DEVICE_STATUS, COMMON_DRIVER_FEATURE,
            COMMON_DRIVER_FEATURE_SELECT, COMMON_QUEUE_DESC, COMMON_QUEUE_DEVICE,
            COMMON_QUEUE_DRIVER, COMMON_QUEUE_ENABLE, COMMON_QUEUE_SELECT, COMMON_QUEUE_SIZE,
        };
        use crate::virtio::{
            VIRTIO_F_VERSION_1, VIRTIO_RING_F_EVENT_IDX, VIRTIO_STATUS_ACKNOWLEDGE,
            VIRTIO_STATUS_DRIVER, VIRTIO_STATUS_DRIVER_OK, VIRTIO_STATUS_FEATURES_OK,
        };

        struct NoopIrq;
        impl SpiBackend for NoopIrq {
            fn set_spi_level(&self, _spi: u32, _level: bool) {}
        }

        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 256 * 1024]));
        let ch = NetChannel::new();
        let dev = VirtioNet::new(DEFAULT_GUEST_MAC, Arc::clone(&ch));
        let mux = SpiMux::new(Arc::new(NoopIrq));
        let vpci = Arc::new(VirtioPciDevice::new(
            Box::new(dev),
            Arc::clone(&mem),
            mux.line(5, 0),
        ));

        let feats = VIRTIO_F_VERSION_1
            | VIRTIO_RING_F_EVENT_IDX
            | VIRTIO_NET_F_CSUM
            | VIRTIO_NET_F_HOST_TSO4;
        vpci.bar_write(COMMON_DRIVER_FEATURE_SELECT, &0u32.to_le_bytes());
        vpci.bar_write(COMMON_DRIVER_FEATURE, &(feats as u32).to_le_bytes());
        vpci.bar_write(COMMON_DRIVER_FEATURE_SELECT, &1u32.to_le_bytes());
        vpci.bar_write(COMMON_DRIVER_FEATURE, &((feats >> 32) as u32).to_le_bytes());
        vpci.bar_write(
            COMMON_DEVICE_STATUS,
            &[VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK],
        );

        let desc_gpa = RAM_BASE + 0x1000;
        let avail_gpa = RAM_BASE + 0x3000;
        let used_gpa = RAM_BASE + 0x5000;
        let q_size: u16 = 256;
        vpci.bar_write(COMMON_QUEUE_SELECT, &1u16.to_le_bytes());
        vpci.bar_write(COMMON_QUEUE_SIZE, &q_size.to_le_bytes());
        vpci.bar_write(COMMON_QUEUE_DESC, &desc_gpa.to_le_bytes());
        vpci.bar_write(COMMON_QUEUE_DRIVER, &avail_gpa.to_le_bytes());
        vpci.bar_write(COMMON_QUEUE_DEVICE, &used_gpa.to_le_bytes());
        vpci.bar_write(COMMON_QUEUE_ENABLE, &1u16.to_le_bytes());
        vpci.bar_write(
            COMMON_DEVICE_STATUS,
            &[VIRTIO_STATUS_ACKNOWLEDGE
                | VIRTIO_STATUS_DRIVER
                | VIRTIO_STATUS_FEATURES_OK
                | VIRTIO_STATUS_DRIVER_OK],
        );

        let vpci_tx = Arc::clone(&vpci);
        let ch_tx = Arc::clone(&ch);
        ch.set_wake_guest_tx(Arc::new(move || {
            if vpci_tx.inject_queue_bounded(1, 1) {
                ch_tx.set_tx_budget_paused();
            }
        }));

        // Bind NetEngine without attaching any KVM ioeventfd (same path as HVF / non-ioeventfd).
        let mut eng = NetEngine::bind(Arc::clone(&ch), DEFAULT_GUEST_MAC, &[], false).unwrap();

        // Saturate NetChannel so a 65,000-byte TSO4 descriptor exceeds remaining TX budget.
        let fill_frame = vec![0x44u8; 64 * 1024];
        while ch.tx_remaining_bytes() > 64 * 1024 + VIRTIO_NET_HDR_LEN {
            ch.push_tx_packets_from_guest(std::iter::once(NetPacket::plain(fill_frame.clone())));
        }

        // Post 160 x 65,000-byte TSO4 descriptors (~10.4 MiB > 8 MiB per-slice TX cap) in ring 1.
        let pkt_buf = RAM_BASE + 0x10000;
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 54,
            gso_size: 1460,
            csum_start: 34,
            csum_offset: 16,
            num_buffers: 0,
        };
        let mut raw = Vec::with_capacity(VIRTIO_NET_HDR_LEN + 65000);
        raw.extend_from_slice(&hdr.to_le_bytes());
        raw.resize(VIRTIO_NET_HDR_LEN + 65000, 0x5a);
        mem.write_slice(pkt_buf, &raw).unwrap();

        let total_descs: u16 = 160;
        for i in 0..total_descs {
            let mut d = [0u8; 16];
            d[0..8].copy_from_slice(&pkt_buf.to_le_bytes());
            d[8..12].copy_from_slice(&(raw.len() as u32).to_le_bytes());
            mem.write_slice(desc_gpa + (i as u64) * 16, &d).unwrap();
            mem.store_u16_le(avail_gpa + 4 + (i as u64) * 2, i, Ordering::Release)
                .unwrap();
        }
        mem.store_u16_le(avail_gpa + 2, total_descs, Ordering::Release)
            .unwrap();
        let avail_event_gpa = used_gpa + 4 + (q_size as u64) * 8;
        mem.store_u16_le(avail_event_gpa, 0, Ordering::Release)
            .unwrap();

        // Single guest MMIO kick while channel is saturated must pause without consuming descriptors.
        vpci.inject_queue(1);
        assert_eq!(
            mem.load_u16_le(used_gpa + 2, Ordering::Acquire).unwrap(),
            0,
            "saturated TX channel must pause before consuming descriptors"
        );
        assert!(
            ch.is_tx_budget_paused(),
            "saturated non-ioeventfd TX kick must arm tx_budget_paused"
        );

        // Without any new guest kick, step() drains NetChannel and resumes TX slice 1.
        let mut ev = Vec::new();
        let mut tx = Vec::new();
        let mut gc = StdInstant::now();
        eng.step(&mut ev, &mut tx, &mut gc, false);
        let used_after_slice1 = mem.load_u16_le(used_gpa + 2, Ordering::Acquire).unwrap();
        assert!(
            used_after_slice1 > 0 && used_after_slice1 < total_descs,
            "first resumed TX slice should consume a bounded subset, got {used_after_slice1}/{total_descs}"
        );
        assert!(
            ch.is_tx_budget_paused(),
            "remaining descriptors beyond slice budget must keep tx_budget_paused armed"
        );

        // Second step() resumes slice 2 without any guest kick and drains the rest cleanly.
        eng.step(&mut ev, &mut tx, &mut gc, false);
        assert_eq!(
            mem.load_u16_le(used_gpa + 2, Ordering::Acquire).unwrap(),
            total_descs,
            "resumed non-ioeventfd TX queue must drain all remaining descriptors without another kick"
        );
        assert!(
            !ch.is_tx_budget_paused(),
            "fully drained TX queue must clear tx_budget_paused"
        );
        assert_eq!(
            mem.load_u16_le(avail_event_gpa, Ordering::Acquire).unwrap(),
            total_descs,
            "fully drained TX queue must realign EVENT_IDX avail_event"
        );
    }

    fn bind_test_net_unix_listener(tag: &str) -> (PathBuf, PathBuf, UnixListener) {
        let seq = UNIX_TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("kido-nu-{tag}-{}-{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("net.sock");
        let listener = UnixListener::bind(&path).unwrap();
        (dir, path, listener)
    }

    fn step_net_until(
        eng: &mut NetEngine,
        ch: &NetChannel,
        found: impl Fn(&[u8]) -> bool,
    ) -> Option<Vec<u8>> {
        let (mut ev, mut tx, mut gc) = (Vec::new(), Vec::new(), StdInstant::now());
        let deadline = StdInstant::now() + Duration::from_secs(3);
        while StdInstant::now() < deadline {
            eng.step(&mut ev, &mut tx, &mut gc, false);
            while let Some(frame) = ch.pop_rx_for_guest() {
                if found(&frame) {
                    return Some(frame);
                }
            }
            thread::sleep(Duration::from_millis(2));
        }
        None
    }

    fn frame_tcp_flags(frame: &[u8]) -> Option<(bool, bool, bool)> {
        let eth = EthernetFrame::new_checked(frame).ok()?;
        let ip = Ipv4Packet::new_checked(eth.payload()).ok()?;
        let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
        Some((tcp.syn(), tcp.ack(), tcp.rst()))
    }

    #[test]
    fn net_unix_tcp_connect_accept_refuse_and_bidirectional_stream() {
        let ch = NetChannel::new();
        let (dir, path, listener) = bind_test_net_unix_listener("tcp");
        let fwd = parse_forward("tcp:127.0.0.1:0:1023").unwrap();
        let mut eng = NetEngine::bind_with_policy_and_unix(
            Arc::clone(&ch),
            DEFAULT_GUEST_MAC,
            &[fwd],
            NetQuotaConfig::default(),
            EgressPolicy::deny_all(),
            Some(path),
        )
        .unwrap();
        let fwd_port = eng.bound_tcp_port(0).unwrap();

        // 1. Refused connection ('-') produces TCP RST without hitting host TCP.
        let refuse_listener = listener.try_clone().unwrap();
        let refuse_srv = thread::spawn(move || {
            let (mut peer, _) = refuse_listener.accept().unwrap();
            let mut line = Vec::new();
            let mut b = [0u8; 1];
            while peer.read(&mut b).unwrap() == 1 && b[0] != b'\n' {
                line.push(b[0]);
            }
            peer.write_all(b"-").unwrap();
            String::from_utf8(line).unwrap()
        });
        ch.push_tx_from_guest(make_tcp_syn_eth(
            GUEST_IP,
            50001,
            Ipv4Addr::new(10, 1, 2, 3),
            22,
            100,
        ));
        let rst = step_net_until(&mut eng, &ch, |f| frame_tcp_flags(f).is_some_and(|t| t.2));
        assert!(rst.is_some(), "refused unix proxy connect must emit RST");
        assert_eq!(refuse_srv.join().unwrap(), "connect 10.1.2.3 22");

        // 2. Accepted connection ('+' + banner) carries bidirectional guest bytes.
        let echo_srv = thread::spawn(move || {
            let (mut peer, _) = listener.accept().unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            peer.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut line = Vec::new();
            let mut b = [0u8; 1];
            while peer.read(&mut b).unwrap() == 1 && b[0] != b'\n' {
                line.push(b[0]);
            }
            // Write '+' together with an initial banner to verify byte-exact framing after verdict.
            peer.write_all(b"+HELLO:").unwrap();
            let mut req = [0u8; 4];
            peer.read_exact(&mut req).unwrap();
            peer.write_all(&req).unwrap();
            let _ = peer.shutdown(Shutdown::Write);
            String::from_utf8(line).unwrap()
        });

        let mut guest_phy = VirtioPhy::new();
        let mut gcfg =
            IfaceConfig::new(HardwareAddress::Ethernet(EthernetAddress(DEFAULT_GUEST_MAC)));
        gcfg.random_seed = 0x5555;
        let mut guest_iface = Interface::new(gcfg, &mut guest_phy, SmolInstant::from_millis(0));
        guest_iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::Ipv4(smol_ipv4(GUEST_IP)), 24));
        });
        let _ = guest_iface
            .routes_mut()
            .add_default_ipv4_route(smol_ipv4(GATEWAY_IP));
        let mut guest_socks = SocketSet::new(vec![]);
        let mut cli = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 4096]),
            TcpSocketBuffer::new(vec![0u8; 4096]),
        );
        let remote = Ipv4Addr::new(93, 184, 216, 34);
        cli.connect(
            guest_iface.context(),
            IpEndpoint::new(IpAddress::Ipv4(smol_ipv4(remote)), 443),
            50002,
        )
        .unwrap();
        let cli_h = guest_socks.add(cli);

        let (mut ev, mut tx, mut gc) = (Vec::new(), Vec::new(), StdInstant::now());
        let start = StdInstant::now();
        let mut sent = false;
        let mut got = Vec::new();
        while start.elapsed() < Duration::from_secs(3) {
            let now = SmolInstant::from_millis(start.elapsed().as_millis() as i64);
            guest_iface.poll(now, &mut guest_phy, &mut guest_socks);
            while let Some(frame) = guest_phy.egress.pop_front() {
                ch.push_tx_from_guest(frame);
            }
            eng.step(&mut ev, &mut tx, &mut gc, false);
            while let Some(frame) = ch.pop_rx_for_guest() {
                guest_phy.ingress.push_back(frame);
            }
            guest_iface.poll(now, &mut guest_phy, &mut guest_socks);
            {
                let gs = guest_socks.get_mut::<TcpSocket>(cli_h);
                if !sent && gs.state() == State::Established && gs.can_send() {
                    gs.send_slice(b"PING").unwrap();
                    sent = true;
                }
                while gs.can_recv() {
                    let mut buf = [0u8; 64];
                    match gs.recv_slice(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                    }
                }
                if got == b"HELLO:PING" {
                    break;
                }
            }
            thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(got, b"HELLO:PING");
        assert_eq!(echo_srv.join().unwrap(), "connect 93.184.216.34 443");

        // 3. Inbound host-to-guest forward (agent port 1023) stays local and never touches net_unix.
        let _fwd_client = TcpStream::connect(SocketAddrV4::new(Ipv4Addr::LOCALHOST, fwd_port))
            .expect("published port forward must stay local under --net-unix");
        let syn_to_guest = step_net_until(&mut eng, &ch, |f| {
            let Ok(eth) = EthernetFrame::new_checked(f) else {
                return false;
            };
            let Ok(ip) = Ipv4Packet::new_checked(eth.payload()) else {
                return false;
            };
            let Ok(tcp) = TcpPacket::new_checked(ip.payload()) else {
                return false;
            };
            tcp.syn() && !tcp.ack() && tcp.dst_port() == 1023
        });
        assert!(
            syn_to_guest.is_some(),
            "inbound agent forward must reach guest directly under --net-unix"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn net_unix_dns_lookup_nxdomain_servfail_other_udp_drop_and_dhcp_dns() {
        let ch = NetChannel::new();
        let (dir, path, listener) = bind_test_net_unix_listener("dns");
        let mut eng = NetEngine::bind_with_policy_and_unix(
            Arc::clone(&ch),
            DEFAULT_GUEST_MAC,
            &[],
            NetQuotaConfig::default(),
            EgressPolicy::deny_all(),
            Some(path),
        )
        .unwrap();

        let oversized_reply = {
            let mut v = vec![b' '; unix::MAX_ANSWER + 16];
            v.push(b'\n');
            v
        };
        let server = thread::spawn(move || {
            let mut seen = Vec::new();
            for reply in [
                b"198.18.0.7\n".as_slice(),
                b"\n".as_slice(),
                b"".as_slice(),
                oversized_reply.as_slice(),
            ] {
                let (mut peer, _) = listener.accept().unwrap();
                let mut line = Vec::new();
                let mut b = [0u8; 1];
                while peer.read(&mut b).unwrap() == 1 && b[0] != b'\n' {
                    line.push(b[0]);
                }
                seen.push(String::from_utf8(line).unwrap());
                if !reply.is_empty() {
                    peer.write_all(reply).unwrap();
                }
            }
            seen
        });

        let query = |name: &str, qtype: u16| {
            let mut q = vec![0xab, 0xcd, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
            for label in name.split('.') {
                q.push(label.len() as u8);
                q.extend_from_slice(label.as_bytes());
            }
            q.extend_from_slice(&[0, (qtype >> 8) as u8, qtype as u8, 0, 1]);
            q
        };
        let udp_dns_payload = |frame: &[u8]| -> Option<Vec<u8>> {
            let eth = EthernetFrame::new_checked(frame).ok()?;
            let ip = Ipv4Packet::new_checked(eth.payload()).ok()?;
            let udp = UdpPacket::new_checked(ip.payload()).ok()?;
            (udp.src_port() == 53).then(|| udp.payload().to_vec())
        };
        let send_dns = |q: &[u8]| {
            ch.push_tx_from_guest(make_udp_eth(
                DEFAULT_GUEST_MAC,
                ROUTER_MAC,
                GUEST_IP,
                5353,
                DNS_IP,
                53,
                q,
            ));
        };

        // Malformed DNS query and non-DNS UDP are dropped silently; AAAA gets empty NOERROR.
        send_dns(&[0u8; 4]);
        ch.push_tx_from_guest(make_udp_eth(
            DEFAULT_GUEST_MAC,
            ROUTER_MAC,
            GUEST_IP,
            5000,
            Ipv4Addr::new(8, 8, 8, 8),
            53,
            &query("direct.example", 1),
        ));
        send_dns(&query("c2.example.test", 28));
        let empty = step_net_until(&mut eng, &ch, |f| udp_dns_payload(f).is_some()).unwrap();
        let empty = udp_dns_payload(&empty).unwrap();
        assert_eq!(u16::from_be_bytes([empty[2], empty[3]]), 0x8180);
        assert_eq!(u16::from_be_bytes([empty[6], empty[7]]), 0);

        // 1. Valid A lookup returns IPv4 answer.
        send_dns(&query("c2.example.test", 1));
        let answer = step_net_until(&mut eng, &ch, |f| udp_dns_payload(f).is_some()).unwrap();
        let answer = udp_dns_payload(&answer).unwrap();
        assert_eq!(&answer[0..2], &[0xab, 0xcd]);
        assert_eq!(u16::from_be_bytes([answer[6], answer[7]]), 1);
        assert_eq!(&answer[answer.len() - 4..], &[198, 18, 0, 7]);

        // 2. Empty answer line returns NXDOMAIN (rcode 3).
        send_dns(&query("missing.example.test", 1));
        let nx = step_net_until(&mut eng, &ch, |f| udp_dns_payload(f).is_some()).unwrap();
        let nx = udp_dns_payload(&nx).unwrap();
        assert_eq!(u16::from_be_bytes([nx[2], nx[3]]) & 0x000f, 3);

        // 3. Close without newline returns SERVFAIL (rcode 2).
        send_dns(&query("broken.example.test", 1));
        let sf = step_net_until(&mut eng, &ch, |f| udp_dns_payload(f).is_some()).unwrap();
        let sf = udp_dns_payload(&sf).unwrap();
        assert_eq!(u16::from_be_bytes([sf[2], sf[3]]) & 0x000f, 2);

        // 4. Oversized single-write answer (> MAX_ANSWER bytes before '\n') returns SERVFAIL.
        send_dns(&query("oversized.example.test", 1));
        let ov = step_net_until(&mut eng, &ch, |f| udp_dns_payload(f).is_some()).unwrap();
        let ov = udp_dns_payload(&ov).unwrap();
        assert_eq!(u16::from_be_bytes([ov[2], ov[3]]) & 0x000f, 2);

        // TCP to virtual DNS_IP:53 is reset locally without contacting the proxy.
        ch.push_tx_from_guest(make_tcp_syn_eth(GUEST_IP, 54053, DNS_IP, 53, 1));
        let dns_rst = step_net_until(&mut eng, &ch, |f| {
            let Ok(eth) = EthernetFrame::new_checked(f) else {
                return false;
            };
            let Ok(ip) = Ipv4Packet::new_checked(eth.payload()) else {
                return false;
            };
            let Ok(tcp) = TcpPacket::new_checked(ip.payload()) else {
                return false;
            };
            tcp.src_port() == 53 && tcp.dst_port() == 54053 && tcp.rst()
        });
        assert!(
            dns_rst.is_some(),
            "TCP SYN to virtual DNS_IP:53 under --net-unix must RST locally"
        );

        assert_eq!(
            server.join().unwrap(),
            vec![
                "lookup c2.example.test",
                "lookup missing.example.test",
                "lookup broken.example.test",
                "lookup oversized.example.test",
            ]
        );

        // 4. DHCP still advertises virtual DNS_IP (option 6 = 10.0.2.3) under --net-unix.
        let mut discover = vec![0u8; 300];
        discover[0] = 1;
        discover[1] = 1;
        discover[2] = 6;
        discover[4..8].copy_from_slice(&[1, 2, 3, 4]);
        discover[28..34].copy_from_slice(&DEFAULT_GUEST_MAC);
        discover[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);
        discover[240..244].copy_from_slice(&[53, 1, DHCP_DISCOVER, 255]);
        ch.push_tx_from_guest(make_udp_eth(
            DEFAULT_GUEST_MAC,
            [0xff; 6],
            Ipv4Addr::UNSPECIFIED,
            68,
            Ipv4Addr::BROADCAST,
            67,
            &discover,
        ));
        let offer_frame = step_net_until(&mut eng, &ch, |f| {
            let Ok(eth) = EthernetFrame::new_checked(f) else {
                return false;
            };
            let Ok(ip) = Ipv4Packet::new_checked(eth.payload()) else {
                return false;
            };
            let Ok(udp) = UdpPacket::new_checked(ip.payload()) else {
                return false;
            };
            udp.src_port() == 67 && udp.dst_port() == 68
        })
        .expect("DHCP offer must be returned under --net-unix");
        let eth = EthernetFrame::new_checked(&offer_frame).unwrap();
        let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
        let udp = UdpPacket::new_checked(ip.payload()).unwrap();
        let dhcp = udp.payload();
        assert!(
            dhcp[240..].windows(6).any(|w| w == [6, 4, 10, 0, 2, 3]),
            "DHCP offer under --net-unix must advertise DNS_IP 10.0.2.3"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
