pub mod egress;
mod poll;

#[allow(unused_imports)]
pub use egress::{EgressMode, EgressPolicy};
use egress::{filter_dns_reply, ConnRateLimiter, DnsFilterDecision};

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant as StdInstant};

use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer as TcpSocketBuffer, State};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    ArpOperation, ArpPacket, ArpRepr, EthernetAddress, EthernetFrame, EthernetProtocol,
    EthernetRepr, HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpProtocol, Ipv4Address,
    Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr, UdpPacket, UdpRepr,
};

use crate::boot::read_urandom_seed;
use crate::net::poll::{PollEvent, Poller, Wakeup, Waker, EV_READ, EV_WRITE};
use crate::virtio::net::{NetChannel, VIRTIO_NET_MAX_FRAME};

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
fn classify_inbound_forward(spec: ForwardSpec) -> TrafficClass {
    if spec.host_ip.is_loopback() && spec.guest_port == AGENT_PORT {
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
    fn inc_rx_packet(&self) {
        self.rx_packets.fetch_add(1, Ordering::Relaxed);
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
const DEF_TCP_BUF_BYTES: usize = 256 * 1024;
const MIN_TCP_BUF_BYTES: usize = 16 * 1024;
const MAX_TCP_BUF_BYTES: usize = 4 * 1024 * 1024;
const DEF_TCP_MEM_BYTES: usize = 256 * 1024 * 1024;
const MAX_TCP_MEM_BYTES: usize = 2 * 1024 * 1024 * 1024;
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const TCP_LISTEN_TIMEOUT: Duration = Duration::from_secs(10);
const TCP_CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_FRAME_LEN: usize = 1514;

/// Optional control-plane network quotas. A field value of `0` selects the
/// unrestricted OSS default (dynamic `RLIMIT_NOFILE` scaling / 256 KiB TCP buffers / 256 MiB TCP mem budget).
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NetQuotaConfig {
    pub max_inbound_tcp: usize,
    pub max_outbound_tcp: usize,
    pub max_udp: usize,
    pub tcp_buf_size: usize,
    pub max_tcp_mem_bytes: usize,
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
            quota.max_inbound_tcp
        } else {
            fd_budget
        };
        let max_outbound_tcp = if quota.max_outbound_tcp > 0 {
            quota.max_outbound_tcp
        } else {
            fd_budget
        };
        let max_udp = if quota.max_udp > 0 {
            quota.max_udp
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
const TOKEN_KIND_MASK: u64 = 0xfu64 << TOKEN_KIND_SHIFT;

const TOKEN_WAKE: u64 = KIND_WAKE;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardProto {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForwardSpec {
    pub proto: ForwardProto,
    pub host_ip: Ipv4Addr,
    pub host_port: u16,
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
    let parts: Vec<&str> = spec.split(':').collect();
    let (proto_s, host_ip_s, host_port_s, guest_ip_s, guest_port_s) = match parts.as_slice() {
        [p, hip, hp, gp] => (*p, *hip, *hp, None, *gp),
        [p, hip, hp, gip, gp] => (*p, *hip, *hp, Some(*gip), *gp),
        _ => {
            return Err(format!(
                "invalid --forward '{spec}': expected tcp|udp:HOST_IP:HOST_PORT:[GUEST_IP:]GUEST_PORT"
            ))
        }
    };
    let proto = match proto_s {
        "tcp" => ForwardProto::Tcp,
        "udp" => ForwardProto::Udp,
        _ => {
            return Err(format!(
                "invalid --forward protocol '{proto_s}' (expected tcp or udp)"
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

struct VirtioPhy {
    ingress: VecDeque<Vec<u8>>,
    egress: VecDeque<Vec<u8>>,
}

impl VirtioPhy {
    fn new() -> Self {
        Self {
            ingress: VecDeque::with_capacity(64),
            egress: VecDeque::with_capacity(64),
        }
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
    egress: &'a mut VecDeque<Vec<u8>>,
}

impl<'a> TxToken for PhyTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.egress.push_back(buf);
        res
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
                egress: &mut self.egress,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(PhyTxToken {
            egress: &mut self.egress,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = MAX_FRAME_LEN;
        caps.checksum = ChecksumCapabilities::default();
        caps
    }
}

struct TcpForwardListener {
    spec: ForwardSpec,
    listener: TcpListener,
}

struct UdpForwardListener {
    spec: ForwardSpec,
    socket: UdpSocket,
}

struct TcpSession {
    token: u64,
    handle: Option<SocketHandle>,
    buf_bytes: usize,
    local_ephem_port: Option<u16>,
    is_inbound: bool,
    traffic_class: TrafficClass,
    dns_inspect: bool,
    dns_rx_buf: Vec<u8>,
    dns_tx_buf: VecDeque<u8>,
    host: Option<TcpStream>,
    host_fd: RawFd,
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
    socket: UdpSocket,
    last_active: StdInstant,
}

const MAX_TCP_DNS_MSG_LEN: usize = 65535;
const TCP_DNS_INSPECT_OVERHEAD_BYTES: usize = (MAX_TCP_DNS_MSG_LEN + 2) * 2;

pub struct NetEngine {
    channel: Arc<NetChannel>,
    guest_mac: [u8; 6],
    pause_ctrl: Option<Arc<NetPauseControl>>,
    metrics: Arc<NetMetrics>,
    egress: EgressPolicy,
    conn_rate_limiter: ConnRateLimiter,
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
    tcp_forwards: Vec<TcpForwardListener>,
    udp_forwards: Vec<UdpForwardListener>,
    tcp_sessions: HashMap<u64, TcpSession>,
    tcp_by_tuple: HashMap<(Ipv4Addr, u16, Ipv4Addr, u16), u64>,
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
}

impl Drop for NetEngine {
    fn drop(&mut self) {
        self.channel.clear_wake_net();
    }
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
        let limits = NetLimits::probe_current(quotas);
        let host_dns = read_resolv_conf_ipv4();
        let dns_upstreams = egress.resolve_dns_upstreams(&host_dns);
        let conn_rate_limiter =
            ConnRateLimiter::new(egress.max_conn_rate_per_sec, egress.max_conn_burst);
        let wakeup = Wakeup::new().map_err(|e| format!("create net wakeup fd: {e}"))?;
        let mut poller = Poller::new().map_err(|e| format!("create net poller: {e}"))?;
        poller
            .register(wakeup.raw_fd(), TOKEN_WAKE, EV_READ)
            .map_err(|e| format!("register wakeup fd: {e}"))?;

        let mut tcp_forwards = Vec::new();
        let mut udp_forwards = Vec::new();

        for &spec in forwards {
            let bind_addr = SocketAddrV4::new(spec.host_ip, spec.host_port);
            match spec.proto {
                ForwardProto::Tcp => {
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
                    let mut actual_spec = spec;
                    actual_spec.host_port = actual_port;
                    tcp_forwards.push(TcpForwardListener {
                        spec: actual_spec,
                        listener,
                    });
                }
                ForwardProto::Udp => {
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
                    let mut actual_spec = spec;
                    actual_spec.host_port = actual_port;
                    udp_forwards.push(UdpForwardListener {
                        spec: actual_spec,
                        socket,
                    });
                }
            }
        }

        let seed_bytes = read_urandom_seed()?;
        let random_seed = u64::from_le_bytes(seed_bytes[0..8].try_into().unwrap());
        let ephem_start = 32768u16 + (u16::from_le_bytes([seed_bytes[8], seed_bytes[9]]) % 27000);
        let init_ip_id = u16::from_le_bytes([seed_bytes[10], seed_bytes[11]]).max(1);
        let start_instant = StdInstant::now();
        let mut phy = VirtioPhy::new();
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
            conn_rate_limiter,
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
            tcp_forwards,
            udp_forwards,
            tcp_sessions: HashMap::new(),
            tcp_by_tuple: HashMap::new(),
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
        };
        eng.seed_guest_neighbor(GUEST_IP);
        Ok(eng)
    }

    #[allow(dead_code)]
    pub fn start_with_quotas(
        channel: Arc<NetChannel>,
        guest_mac: [u8; 6],
        forwards: &[ForwardSpec],
        restrict: bool,
        quotas: NetQuotaConfig,
        shutdown: Arc<AtomicBool>,
    ) -> Result<(Arc<NetPauseControl>, JoinHandle<()>), String> {
        let eng = Self::bind_with_quotas(channel, guest_mac, forwards, restrict, quotas)?;
        eng.spawn(shutdown)
    }

    #[allow(dead_code)]
    pub fn start_with_policy(
        channel: Arc<NetChannel>,
        guest_mac: [u8; 6],
        forwards: &[ForwardSpec],
        quotas: NetQuotaConfig,
        egress: EgressPolicy,
        shutdown: Arc<AtomicBool>,
    ) -> Result<(Arc<NetPauseControl>, JoinHandle<()>), String> {
        let eng = Self::bind_with_policy(channel, guest_mac, forwards, quotas, egress)?;
        eng.spawn(shutdown)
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

    #[inline]
    fn classify_outbound_ip(&self, ip: Ipv4Addr) -> TrafficClass {
        if self.egress.is_internal_ipv4(ip) {
            TrafficClass::OutboundInternal
        } else {
            TrafficClass::OutboundPublic
        }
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
            + self
                .tcp_sessions
                .values()
                .filter(|s| s.host.is_some())
                .count()
            + self.udp_outbound_by_token.len()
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
                self.run_loop(&shutdown, &pause_thread);
                pause_thread.mark_stopped();
            })
            .map_err(|e| format!("spawn virtio-net thread: {e}"))?;
        Ok((pause_ctrl, handle))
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
            {
                let mut st = pause_ctrl.state.lock().unwrap();
                if st.pause_requested {
                    let pause_start = StdInstant::now();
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

    pub fn step(
        &mut self,
        events: &mut Vec<PollEvent>,
        tx_batch: &mut Vec<Vec<u8>>,
        last_gc: &mut StdInstant,
        block: bool,
    ) {
        tx_batch.clear();
        self.channel.drain_tx_to_net(tx_batch);
        for frame in tx_batch.drain(..) {
            self.ingest_guest_frame(frame);
        }

        let now = self.now_smol();
        self.iface.poll(now, &mut self.phy, &mut self.sockets);
        self.pump_tcp_sessions();
        let now = self.now_smol();
        self.iface.poll(now, &mut self.phy, &mut self.sockets);
        self.flush_egress_to_guest();

        if last_gc.elapsed() >= Duration::from_secs(5) {
            self.gc_udp_sessions();
            *last_gc = StdInstant::now();
        }

        let timeout_ms = if !block {
            0
        } else if let Some(delay) = self.iface.poll_delay(now, &self.sockets) {
            let ms = delay.total_millis();
            ms.clamp(1, 50) as i32
        } else if !self.tcp_sessions.is_empty() || !self.udp_outbound_by_token.is_empty() {
            50
        } else {
            100
        };

        if self.poller.wait(events, timeout_ms).is_err() {
            return;
        }

        for ev in events.iter().copied() {
            match ev.token & TOKEN_KIND_MASK {
                KIND_WAKE => self.wakeup.drain(),
                KIND_TCP_FWD => {
                    let idx = (ev.token & TOKEN_ID_MASK) as usize;
                    self.accept_tcp_forward(idx);
                }
                KIND_UDP_FWD => {
                    let idx = (ev.token & TOKEN_ID_MASK) as usize;
                    self.recv_udp_forward(idx);
                }
                KIND_TCP_CONN => self.handle_tcp_host_event(ev),
                KIND_UDP_OUT => self.recv_udp_outbound_reply(ev.token),
                _ => {}
            }
        }

        tx_batch.clear();
        self.channel.drain_tx_to_net(tx_batch);
        for frame in tx_batch.drain(..) {
            self.ingest_guest_frame(frame);
        }
        let now = self.now_smol();
        self.iface.poll(now, &mut self.phy, &mut self.sockets);
        self.pump_tcp_sessions();
        let now = self.now_smol();
        self.iface.poll(now, &mut self.phy, &mut self.sockets);
        self.flush_egress_to_guest();
    }

    fn flush_egress_to_guest(&mut self) {
        while let Some(frame) = self.phy.egress.pop_front() {
            if frame.len() <= VIRTIO_NET_MAX_FRAME {
                self.channel.push_rx_to_guest(frame);
                self.metrics.inc_rx_packet();
            }
        }
    }

    fn ingest_guest_frame(&mut self, frame: Vec<u8>) {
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
                if ip.more_frags() || ip.frag_offset() != 0 || !ip.verify_checksum() {
                    return;
                }
                let src_ip = std_ipv4(ip.src_addr());
                let dst_ip = std_ipv4(ip.dst_addr());
                match ip.next_header() {
                    IpProtocol::Udp => {
                        if let Ok(udp) = UdpPacket::new_checked(ip.payload()) {
                            let src_port = udp.src_port();
                            let dst_port = udp.dst_port();
                            let payload = udp.payload().to_vec();
                            self.handle_guest_udp(src_ip, src_port, dst_ip, dst_port, &payload);
                        }
                    }
                    IpProtocol::Icmp => {
                        if dst_ip == GATEWAY_IP || dst_ip == DNS_IP {
                            self.phy.ingress.push_back(frame);
                        }
                    }
                    IpProtocol::Tcp => {
                        let Ok(tcp) = TcpPacket::new_checked(ip.payload()) else {
                            return;
                        };
                        if !tcp.verify_checksum(
                            &IpAddress::Ipv4(ip.src_addr()),
                            &IpAddress::Ipv4(ip.dst_addr()),
                        ) {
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
                                    self.phy.ingress.push_back(frame);
                                    return;
                                }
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
                            let connect_target = if dst_ip == DNS_IP && dst_port == 53 {
                                self.dns_upstreams.first().copied().map(|ip| (ip, 53))
                            } else if !self.egress.allows_ipv4(dst_ip) {
                                None
                            } else {
                                Some((dst_ip, dst_port))
                            };
                            let Some((host_ip, host_port)) = connect_target else {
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
                            if !self.open_outbound_tcp(
                                src_ip,
                                src_port,
                                dst_ip,
                                dst_port,
                                host_ip,
                                host_port,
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
                        } else if tcp.rst() {
                            // Deliver RST only to existing active sessions; never send RST-on-RST.
                            if let Some(&tok) = self.tcp_by_tuple.get(&tuple) {
                                if self.tcp_sessions.get(&tok).is_some_and(|s| s.handle.is_none()) {
                                    self.remove_tcp_session(tok);
                                } else {
                                    self.phy.ingress.push_back(frame);
                                }
                            }
                        } else if let Some(&tok) = self.tcp_by_tuple.get(&tuple) {
                            if self.tcp_sessions.get(&tok).is_some_and(|s| s.handle.is_some()) {
                                self.phy.ingress.push_back(frame);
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

    fn accept_tcp_forward(&mut self, fwd_idx: usize) {
        let Some(spec) = self.tcp_forwards.get(fwd_idx).map(|f| f.spec) else {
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
            if self.inbound_tcp_count() >= self.limits.max_inbound_tcp
                || self.active_host_fds() >= self.limits.fd_budget
            {
                drop(stream);
                continue;
            }
            let Some(buf_sz) = self.choose_tcp_buf_size() else {
                drop(stream);
                continue;
            };
            let _ = stream.set_nonblocking(true);
            let _ = stream.set_nodelay(true);

            self.seed_guest_neighbor(spec.guest_ip);
            let Some(local_port) = self.alloc_ephemeral_port() else {
                drop(stream);
                continue;
            };
            let mut sock = self.new_smol_tcp_socket(buf_sz);
            let remote =
                IpEndpoint::new(IpAddress::Ipv4(smol_ipv4(spec.guest_ip)), spec.guest_port);
            let local = IpEndpoint::new(IpAddress::Ipv4(smol_ipv4(GATEWAY_IP)), local_port);
            if sock.connect(self.iface.context(), remote, local).is_err() {
                self.used_ephem_ports.remove(&local_port);
                drop(stream);
                continue;
            }
            let token = self.alloc_tcp_token();
            let host_fd = stream.as_raw_fd();
            if self.poller.register(host_fd, token, EV_READ).is_err() {
                self.used_ephem_ports.remove(&local_port);
                drop(stream);
                continue;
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
                    dns_rx_buf: Vec::new(),
                    dns_tx_buf: VecDeque::new(),
                    host: Some(stream),
                    host_fd,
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
                    time_wait_since: None,
                    closing_drain_since: None,
                },
            );
            self.sync_active_tcp();
        }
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
        let Ok((stream, connecting)) = connect_nonblocking_tcp(connect_ip, connect_port) else {
            return false;
        };
        let traffic_class = self.classify_outbound_ip(connect_ip);
        self.register_outbound_tcp_classified(
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            traffic_class,
            stream,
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
            stream,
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
        stream: TcpStream,
        connecting: bool,
        rst_ack: i32,
        syn_frame: Vec<u8>,
    ) -> bool {
        let token = self.alloc_tcp_token();
        let host_fd = stream.as_raw_fd();
        let interest = if connecting { EV_WRITE } else { EV_READ };

        let dns_inspect = dst_port == 53 && self.egress.filters_dns_replies();
        let dns_overhead = if dns_inspect {
            TCP_DNS_INSPECT_OVERHEAD_BYTES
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
                dns_rx_buf: Vec::new(),
                dns_tx_buf: VecDeque::new(),
                host: Some(stream),
                host_fd,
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
                time_wait_since: None,
                closing_drain_since: None,
            },
        );
        self.sync_active_tcp();
        true
    }

    fn handle_tcp_host_event(&mut self, ev: PollEvent) {
        let mut rst_target = None;
        let mut feed_syn: Option<(u64, Vec<u8>)> = None;
        let mut remove_token: Option<u64> = None;
        let is_connecting = self
            .tcp_sessions
            .get(&ev.token)
            .is_some_and(|s| s.host_connecting);
        if is_connecting && (ev.writable || ev.hup_or_err) {
            let host_fd = self.tcp_sessions[&ev.token].host_fd;
            let dns_overhead = if self.tcp_sessions[&ev.token].dns_inspect {
                TCP_DNS_INSPECT_OVERHEAD_BYTES
            } else {
                0
            };
            let err = get_socket_error(host_fd);
            if err == 0 {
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
                            feed_syn = Some((ev.token, syn_frame));
                            let _ = self.poller.modify(sess.host_fd, sess.token, EV_READ);
                            promoted = true;
                        } else {
                            rst_target = Some((dst_ip, dst_port, src_ip, src_port, rst_ack));
                        }
                    } else {
                        rst_target = Some((dst_ip, dst_port, src_ip, src_port, rst_ack));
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
                        rst_target = Some((dst_ip, dst_port, src_ip, src_port, rst_ack));
                    }
                    sess.host_connecting = false;
                    sess.connecting_since = None;
                }
                remove_token = Some(ev.token);
            }
        } else {
            let Some(sess) = self.tcp_sessions.get_mut(&ev.token) else {
                return;
            };
            let Some(handle) = sess.handle else {
                return;
            };
            if ev.hup_or_err && sess.host.is_some() {
                let err = get_socket_error(sess.host_fd);
                if err != 0 {
                    self.sockets.get_mut::<TcpSocket>(handle).abort();
                    self.poller.deregister(sess.host_fd);
                    sess.host = None;
                    sess.pending_to_host.clear();
                    return;
                }
            }
            if ev.writable && !sess.pending_to_host.is_empty() {
                if let Some(ref mut stream) = sess.host {
                    while !sess.pending_to_host.is_empty() {
                        let (a, _) = sess.pending_to_host.as_slices();
                        match stream.write(a) {
                            Ok(0) => {
                                self.sockets.get_mut::<TcpSocket>(handle).abort();
                                self.poller.deregister(sess.host_fd);
                                sess.host = None;
                                sess.pending_to_host.clear();
                                return;
                            }
                            Ok(n) => {
                                self.metrics.record_tx(sess.traffic_class, n as u64);
                                sess.pending_to_host.drain(..n);
                            }
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                            Err(_) => {
                                self.sockets.get_mut::<TcpSocket>(handle).abort();
                                self.poller.deregister(sess.host_fd);
                                sess.host = None;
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
        if let Some((src_ip, src_port, dst_ip, dst_port, ack)) = rst_target {
            self.emit_tcp_rst(src_ip, src_port, dst_ip, dst_port, ack);
        }
    }

    fn pump_tcp_sessions(&mut self) {
        let tokens: Vec<u64> = self.tcp_sessions.keys().copied().collect();
        let mut dead = Vec::new();
        let mut rst_targets = Vec::new();
        let mut rx_buf = vec![0u8; 65536];

        for token in tokens {
            let Some(sess) = self.tcp_sessions.get_mut(&token) else {
                continue;
            };

            if sess.host_connecting {
                if sess
                    .connecting_since
                    .is_some_and(|t| t.elapsed() >= self.connect_timeout)
                {
                    if let (Some((src_ip, src_port, dst_ip, dst_port)), Some((_, rst_ack))) =
                        (sess.outbound_tuple, sess.pending_syn.take())
                    {
                        rst_targets.push((dst_ip, dst_port, src_ip, src_port, rst_ack));
                    }
                    if let Some(h) = sess.handle {
                        self.sockets.get_mut::<TcpSocket>(h).abort();
                    }
                    dead.push(token);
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
                }
                continue;
            }

            if state == State::Closed {
                if sess.host.is_some() && sock.can_recv() {
                    while let Ok(n) = sock.recv_slice(&mut rx_buf) {
                        if n == 0 {
                            break;
                        }
                        sess.pending_to_host.extend(&rx_buf[..n]);
                    }
                }
                if let Some(ref mut stream) = sess.host {
                    let mut failed = false;
                    while !sess.pending_to_host.is_empty() {
                        let (a, _) = sess.pending_to_host.as_slices();
                        match stream.write(a) {
                            Ok(0) => {
                                failed = true;
                                break;
                            }
                            Ok(n) => {
                                self.metrics.record_tx(sess.traffic_class, n as u64);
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
                            let _ = self.poller.modify(sess.host_fd, sess.token, EV_WRITE);
                            continue;
                        }
                    }
                }
                dead.push(token);
                continue;
            }

            if !sess.pending_to_host.is_empty() {
                if let Some(ref mut stream) = sess.host {
                    let mut failed = false;
                    while !sess.pending_to_host.is_empty() {
                        let (a, _) = sess.pending_to_host.as_slices();
                        match stream.write(a) {
                            Ok(0) => {
                                failed = true;
                                break;
                            }
                            Ok(n) => {
                                self.metrics.record_tx(sess.traffic_class, n as u64);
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

            if sess.pending_to_host.is_empty() {
                while sock.can_recv() {
                    let Some(stream) = sess.host.as_mut() else {
                        break;
                    };
                    let Ok(n) = sock.recv_slice(&mut rx_buf) else {
                        break;
                    };
                    if n == 0 {
                        break;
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
                        if !sess.syn_sent_has_data {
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
                                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                                    Err(_) => {
                                        sock.abort();
                                        dead.push(token);
                                        break;
                                    }
                                }
                            }
                        }
                    } else if sess.dns_inspect && sock.can_send() {
                        sess.syn_sent_has_data = false;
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
                                    let decision = filter_dns_reply(
                                        &sess.dns_rx_buf[2..2 + msg_len],
                                        &self.egress,
                                    );
                                    match decision {
                                        DnsFilterDecision::Allow => {
                                            sess.dns_tx_buf
                                                .extend(&sess.dns_rx_buf[..2 + msg_len]);
                                        }
                                        DnsFilterDecision::Refuse(refused) => {
                                            self.metrics.inc_dns_refused();
                                            if refused.len() > u16::MAX as usize {
                                                malformed = true;
                                            } else {
                                                let len_be = (refused.len() as u16).to_be_bytes();
                                                sess.dns_tx_buf.extend(len_be);
                                                sess.dns_tx_buf.extend(&refused);
                                            }
                                        }
                                        DnsFilterDecision::Drop => {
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
                                let rx_room = (MAX_TCP_DNS_MSG_LEN + 2)
                                    .saturating_sub(sess.dns_rx_buf.len());
                                if rx_room == 0 {
                                    sock.abort();
                                    dead.push(token);
                                    break;
                                }
                                let want = rx_room.min(rx_buf.len());
                                match stream.read(&mut rx_buf[..want]) {
                                    Ok(0) => {
                                        sess.host_eof = true;
                                        sess.dns_rx_buf.clear();
                                        break;
                                    }
                                    Ok(n) => {
                                        self.metrics.record_rx(sess.traffic_class, n as u64);
                                        sess.dns_rx_buf.extend_from_slice(&rx_buf[..n]);
                                        continue;
                                    }
                                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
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
                        sess.syn_sent_has_data = false;
                        loop {
                            let avail = sock.send_capacity().saturating_sub(sock.send_queue());
                            if avail == 0 {
                                break;
                            }
                            let want = avail.min(rx_buf.len());
                            match stream.read(&mut rx_buf[..want]) {
                                Ok(0) => {
                                    sess.host_eof = true;
                                    break;
                                }
                                Ok(n) => {
                                    self.metrics.record_rx(sess.traffic_class, n as u64);
                                    if sock.send_slice(&rx_buf[..n]).is_err() {
                                        sock.abort();
                                        dead.push(token);
                                        break;
                                    }
                                }
                                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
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
            if dead.last() == Some(&token) {
                continue;
            }

            if sess.host_eof
                && sess.dns_tx_buf.is_empty()
                && sock.send_queue() == 0
                && matches!(sock.state(), State::Established | State::CloseWait)
            {
                sock.close();
            }

            if sess.host.is_some() {
                let can_read_data = if sess.dns_inspect {
                    sock.can_send() && sess.dns_tx_buf.is_empty()
                } else {
                    sock.can_send() && sock.send_capacity() > sock.send_queue()
                };
                let want_read = !sess.host_eof
                    && ((sock.state() == State::SynSent && !sess.syn_sent_has_data)
                        || can_read_data);
                let want_write = !sess.pending_to_host.is_empty();
                let interest = (if want_read { EV_READ } else { 0 })
                    | (if want_write { EV_WRITE } else { 0 });
                let _ = self.poller.modify(sess.host_fd, sess.token, interest);
            }

            if sess.host_eof
                && sess.guest_eof
                && sess.pending_to_host.is_empty()
                && sess.dns_tx_buf.is_empty()
            {
                if sess.host.is_some() {
                    self.poller.deregister(sess.host_fd);
                    sess.host = None;
                }
                if sock.state() == State::TimeWait {
                    let since = *sess.time_wait_since.get_or_insert_with(StdInstant::now);
                    if since.elapsed() >= Duration::from_secs(2) {
                        sock.abort();
                        dead.push(token);
                    }
                }
            }
        }

        for token in dead {
            self.remove_tcp_session(token);
        }
        for (src_ip, src_port, dst_ip, dst_port, ack) in rst_targets {
            self.emit_tcp_rst(src_ip, src_port, dst_ip, dst_port, ack);
        }
    }

    fn recv_udp_forward(&mut self, fwd_idx: usize) {
        let Some(spec) = self.udp_forwards.get(fwd_idx).map(|f| f.spec) else {
            return;
        };
        let traffic_class = classify_inbound_forward(spec);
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
            if let Some((reply_dst_ip, reply_dst_mac, reply)) =
                build_dhcp_reply(payload, self.egress.denies_all() || self.dns_upstreams.is_empty())
            {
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
        if self.egress.denies_all() {
            self.metrics.inc_blocked_conn();
            return;
        }

        let is_dns = dst_ip == DNS_IP && dst_port == 53;
        let targets: Vec<SocketAddrV4> = if is_dns {
            self.dns_upstreams
                .iter()
                .map(|&ip| SocketAddrV4::new(ip, 53))
                .collect()
        } else {
            if !self.egress.allows_ipv4(dst_ip) {
                self.metrics.inc_blocked_conn();
                return;
            }
            vec![SocketAddrV4::new(dst_ip, dst_port)]
        };
        if targets.is_empty() {
            self.metrics.inc_blocked_conn();
            return;
        }

        let key = (src_ip, src_port, dst_ip, dst_port);
        if let Some(&tok) = self.udp_outbound_by_key.get(&key) {
            if let Some(sess) = self.udp_outbound_by_token.get_mut(&tok) {
                sess.last_active = StdInstant::now();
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
            let traffic_class = self.classify_outbound_ip(*target_addr.ip());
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
                    is_dns: is_dns || dst_port == 53,
                    socket: sock,
                    last_active: StdInstant::now(),
                },
            );
            self.sync_active_udp();
            return;
        }
    }

    fn recv_udp_outbound_reply(&mut self, token: u64) {
        let mut buf = [0u8; 4096];
        let mut replies = Vec::new();
        let filter_dns = self.egress.filters_dns_replies();
        if let Some(sess) = self.udp_outbound_by_token.get_mut(&token) {
            for _ in 0..MAX_UDP_RECV_TICK {
                match sess.socket.recv_from(&mut buf) {
                    Ok((n, std::net::SocketAddr::V4(peer))) => {
                        if peer != sess.expected_peer {
                            continue;
                        }
                        self.metrics.record_rx(sess.traffic_class, n as u64);
                        sess.last_active = StdInstant::now();
                        let payload = if sess.is_dns && filter_dns {
                            match filter_dns_reply(&buf[..n], &self.egress) {
                                DnsFilterDecision::Allow => buf[..n].to_vec(),
                                DnsFilterDecision::Refuse(refused) => {
                                    self.metrics.inc_dns_refused();
                                    refused
                                }
                                DnsFilterDecision::Drop => {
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

    fn gc_udp_sessions(&mut self) {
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
        self.phy.egress.push_back(buf);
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
        self.phy.egress.push_back(buf);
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
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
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
        let mut sent_req = false;
        let mut got = Vec::with_capacity(payload_len);
        let mut guest_saw_eof = false;

        while start.elapsed() < Duration::from_secs(5) {
            eng.step(&mut ev, &mut tx, &mut gc, false);
            while let Some(frame) = ch.pop_rx_for_guest() {
                guest_phy.ingress.push_back(frame);
            }
            let now = SmolInstant::from_millis(start.elapsed().as_millis() as i64);
            guest_iface.poll(now, &mut guest_phy, &mut guest_socks);
            {
                let gs = guest_socks.get_mut::<TcpSocket>(srv_h);
                if !sent_req && gs.state() == State::Established && gs.can_send() {
                    gs.send_slice(b"GET\n").unwrap();
                    gs.close();
                    sent_req = true;
                }
                while gs.can_recv() {
                    let mut tmp = [0u8; 4096];
                    match gs.recv_slice(&mut tmp) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => got.extend_from_slice(&tmp[..n]),
                    }
                }
                if sent_req && matches!(gs.state(), State::Closed | State::TimeWait) {
                    guest_saw_eof = true;
                }
            }
            guest_iface.poll(now, &mut guest_phy, &mut guest_socks);
            while let Some(frame) = guest_phy.egress.pop_front() {
                ch.push_tx_from_guest(frame);
            }
            if guest_saw_eof && host_thread.is_finished() {
                break;
            }
            thread::sleep(Duration::from_millis(1));
        }

        let host_done = host_thread.is_finished();
        host_thread.join().unwrap();
        let sess_diag: Vec<_> = eng
            .tcp_sessions
            .values()
            .map(|s| {
                let st = s.handle.map(|h| {
                    let sk = eng.sockets.get::<TcpSocket>(h);
                    (sk.state(), sk.send_queue())
                });
                (st, s.host_eof, s.guest_eof, s.host.is_some())
            })
            .collect();
        assert!(
            guest_saw_eof,
            "guest did not observe clean host FIN: sent_req={sent_req} got_len={} gs_state={:?} host_done={host_done} eng={sess_diag:?}",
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
        let lim1024 = NetLimits::from_nofile(1024, NetQuotaConfig::default());
        assert_eq!(lim1024.fd_budget, (1024 - NET_FD_HEADROOM) / 2);
        assert_eq!(lim1024.max_inbound_tcp, lim1024.fd_budget);
        assert_eq!(lim1024.max_outbound_tcp, lim1024.fd_budget);
        assert_eq!(lim1024.max_udp, lim1024.fd_budget);
        assert_eq!(lim1024.tcp_buf_size, 256 * 1024);
        assert_eq!(lim1024.max_tcp_mem_bytes, DEF_TCP_MEM_BYTES);

        let lim_big = NetLimits::from_nofile(131_072, NetQuotaConfig::default());
        assert_eq!(lim_big.fd_budget, (131_072 - NET_FD_HEADROOM) / 2);
        assert!(lim_big.max_outbound_tcp > 60_000);
        assert!(lim_big.max_inbound_tcp > 60_000);
        assert!(lim_big.max_udp > 60_000);

        // Extreme RLIMIT_NOFILE is capped by NET_FD_CEILING.
        let lim_huge = NetLimits::from_nofile(10_000_000, NetQuotaConfig::default());
        assert_eq!(lim_huge.fd_budget, NET_FD_CEILING);

        // Small RLIMIT_NOFILE never exceeds `nofile - headroom`.
        let lim_tiny = NetLimits::from_nofile(32, NetQuotaConfig::default());
        assert_eq!(lim_tiny.fd_budget, 8);
        let lim_small = NetLimits::from_nofile(128, NetQuotaConfig::default());
        assert_eq!(lim_small.fd_budget, 32);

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
                guest_ip: GUEST_IP,
                guest_port: 8080,
            },
            ForwardSpec {
                proto: ForwardProto::Udp,
                host_ip: Ipv4Addr::LOCALHOST,
                host_port: 0,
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
                         tx: &mut Vec<Vec<u8>>,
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
        eng.phy.egress.clear();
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
            guest_ip: GUEST_IP,
            guest_port: AGENT_PORT,
        };
        let app_fwd = ForwardSpec {
            proto: ForwardProto::Tcp,
            host_ip: Ipv4Addr::LOCALHOST,
            host_port: 0,
            guest_ip: GUEST_IP,
            guest_port: 8080,
        };
        let udp_fwd = ForwardSpec {
            proto: ForwardProto::Udp,
            host_ip: Ipv4Addr::LOCALHOST,
            host_port: 0,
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
                         tx: &mut Vec<Vec<u8>>,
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
                                tx: &mut Vec<Vec<u8>>,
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
}
