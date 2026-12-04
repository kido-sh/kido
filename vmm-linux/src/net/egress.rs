use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Instant;

use super::GATEWAY_IP;

pub const DEFAULT_PUBLIC_DNS_V4: [Ipv4Addr; 2] =
    [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)];

const MAX_ALLOW_CIDRS: usize = 4096;
const MAX_DNS_OVERRIDES: usize = 16;
const MAX_DNS_QUESTIONS: u16 = 64;
const MAX_DNS_RECORDS: usize = 1024;
const MAX_DNS_POINTER_JUMPS: usize = 64;
const MAX_DNS_NAME_LABELS: usize = 128;
const MAX_DNS_NAME_LEN: usize = 255;

const DNS_CLASS_IN: u16 = 1;
const DNS_TYPE_A: u16 = 1;
const DNS_TYPE_AAAA: u16 = 28;
const DNS_TYPE_SVCB: u16 = 64;
const DNS_TYPE_HTTPS: u16 = 65;
const DNS_SVCPARAM_IPV4HINT: u16 = 4;
const DNS_SVCPARAM_IPV6HINT: u16 = 6;
const DNS_RCODE_REFUSED: u16 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressMode {
    /// Standard NAT egress: blocks loopback, link-local/IMDS, guest virtual subnet,
    /// unspecified, multicast, and reserved ranges; allows public and RFC 1918 LAN IPs.
    Standard,
    /// Public-only SSRF-hardened egress: blocks RFC 1918, CGNAT, loopback, link-local/IMDS,
    /// unspecified, multicast, reserved, IPv6 ULA/link-local/loopback, and IPv4-mapped/NAT64/6to4
    /// embedded private addresses unless matched by an explicit CIDR allowlist entry.
    PublicOnly,
    /// Deny-all except explicit CIDR allowlist entries (still blocking always-forbidden ranges).
    Allowlist,
    /// Deny all outbound TCP/UDP/DNS traffic (inbound port forwards remain active).
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CidrV4 {
    net: u32,
    mask: u32,
    prefix: u8,
}

impl CidrV4 {
    pub fn new(ip: Ipv4Addr, prefix: u8) -> Result<Self, String> {
        if prefix > 32 {
            return Err(format!("invalid IPv4 prefix length /{prefix}"));
        }
        let mask = if prefix == 0 {
            0u32
        } else {
            u32::MAX << (32 - prefix)
        };
        Ok(Self {
            net: u32::from(ip) & mask,
            mask,
            prefix,
        })
    }

    #[inline]
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        (u32::from(ip) & self.mask) == self.net
    }

    #[inline]
    pub fn end(&self) -> u32 {
        self.net | !self.mask
    }

    #[inline]
    pub fn overlaps(&self, other: Self) -> bool {
        self.net <= other.end() && other.net <= self.end()
    }

    #[inline]
    pub fn contains_cidr(&self, other: Self) -> bool {
        self.prefix <= other.prefix && (other.net & self.mask) == self.net
    }

    #[allow(dead_code)]
    pub fn prefix_len(&self) -> u8 {
        self.prefix
    }

    const fn from_octets_unchecked(a: u8, b: u8, c: u8, d: u8, prefix: u8) -> Self {
        let mask = if prefix == 0 {
            0u32
        } else {
            u32::MAX << (32 - prefix)
        };
        let raw = u32::from_be_bytes([a, b, c, d]);
        Self {
            net: raw & mask,
            mask,
            prefix,
        }
    }
}

impl fmt::Display for CidrV4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", Ipv4Addr::from(self.net), self.prefix)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CidrV6 {
    net: u128,
    mask: u128,
    prefix: u8,
}

impl CidrV6 {
    pub fn new(ip: Ipv6Addr, prefix: u8) -> Result<Self, String> {
        if prefix > 128 {
            return Err(format!("invalid IPv6 prefix length /{prefix}"));
        }
        let mask = if prefix == 0 {
            0u128
        } else {
            u128::MAX << (128 - prefix)
        };
        Ok(Self {
            net: u128::from(ip) & mask,
            mask,
            prefix,
        })
    }

    #[inline]
    pub fn contains(&self, ip: Ipv6Addr) -> bool {
        (u128::from(ip) & self.mask) == self.net
    }

    #[inline]
    pub fn end(&self) -> u128 {
        self.net | !self.mask
    }

    #[inline]
    pub fn overlaps(&self, other: Self) -> bool {
        self.net <= other.end() && other.net <= self.end()
    }

    #[inline]
    pub fn contains_cidr(&self, other: Self) -> bool {
        self.prefix <= other.prefix && (other.net & self.mask) == self.net
    }

    #[allow(dead_code)]
    pub fn prefix_len(&self) -> u8 {
        self.prefix
    }

    const fn from_segments_unchecked(segs: [u16; 8], prefix: u8) -> Self {
        let mask = if prefix == 0 {
            0u128
        } else {
            u128::MAX << (128 - prefix)
        };
        let raw = ((segs[0] as u128) << 112)
            | ((segs[1] as u128) << 96)
            | ((segs[2] as u128) << 80)
            | ((segs[3] as u128) << 64)
            | ((segs[4] as u128) << 48)
            | ((segs[5] as u128) << 32)
            | ((segs[6] as u128) << 16)
            | (segs[7] as u128);
        Self {
            net: raw & mask,
            mask,
            prefix,
        }
    }
}

impl fmt::Display for CidrV6 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", Ipv6Addr::from(self.net), self.prefix)
    }
}

/// Returns true for IPv4 destinations that are never safe to reach from a guest VM
/// even when explicit allowlist overrides are configured.
#[inline]
pub fn is_always_forbidden_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    // 0.0.0.0/8 (unspecified / this-host)
    o[0] == 0
        // 127.0.0.0/8 (host loopback)
        || o[0] == 127
        // 169.254.0.0/16 (link-local / cloud IMDS)
        || (o[0] == 169 && o[1] == 254)
        // 10.0.2.0/24 (guest virtual subnet)
        || (o[0] == 10 && o[1] == 0 && o[2] == 2)
        // 224.0.0.0/4 (multicast) and 240.0.0.0/4 (reserved + 255.255.255.255 broadcast)
        || o[0] >= 224
}

/// Returns true for private, CGNAT, loopback, link-local/IMDS, unspecified,
/// multicast, or RFC 6890 non-global/reserved IPv4 addresses.
#[inline]
pub fn is_private_or_reserved_v4(ip: Ipv4Addr) -> bool {
    if is_always_forbidden_v4(ip) {
        return true;
    }
    let o = ip.octets();
    // RFC 1918: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
    o[0] == 10
        || (o[0] == 172 && (o[1] & 0xf0) == 16)
        || (o[0] == 192 && o[1] == 168)
        // RFC 6598 CGNAT: 100.64.0.0/10
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        // RFC 6890 IETF protocol assignments & documentation & 6to4 relay anycast
        || (o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2))
        || (o[0] == 192 && o[1] == 88 && o[2] == 99)
        // RFC 2544 benchmarking (often used by transparent proxies / CNI fake-IP): 198.18.0.0/15
        || (o[0] == 198 && (o[1] & 0xfe) == 18)
        // RFC 5737 TEST-NET-2 / TEST-NET-3
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EmbeddedV4Kind {
    Mapped,
    Nat64Or6to4,
}

#[inline]
fn unwrap_embedded_v4(ip: Ipv6Addr) -> Option<(EmbeddedV4Kind, Ipv4Addr)> {
    let s = ip.segments();
    // ::ffff:0:0/96 (IPv4-mapped IPv6)
    if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0xffff {
        let v4 = Ipv4Addr::from(((s[6] as u32) << 16) | (s[7] as u32));
        return Some((EmbeddedV4Kind::Mapped, v4));
    }
    // 64:ff9b::/96 (RFC 6052 well-known NAT64 prefix)
    if s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
        let v4 = Ipv4Addr::from(((s[6] as u32) << 16) | (s[7] as u32));
        return Some((EmbeddedV4Kind::Nat64Or6to4, v4));
    }
    // 2002::/16 (RFC 3056 6to4)
    if s[0] == 0x2002 {
        let v4 = Ipv4Addr::from(((s[1] as u32) << 16) | (s[2] as u32));
        return Some((EmbeddedV4Kind::Nat64Or6to4, v4));
    }
    // 2001:0000::/32 (RFC 4380 Teredo: client IPv4 is bitwise-inverted in segments 6..8)
    if s[0] == 0x2001 && s[1] == 0x0000 {
        let inv = ((s[6] as u32) << 16) | (s[7] as u32);
        let v4 = Ipv4Addr::from(!inv);
        return Some((EmbeddedV4Kind::Nat64Or6to4, v4));
    }
    None
}

#[inline]
pub fn is_always_forbidden_v6(ip: Ipv6Addr) -> bool {
    if let Some((_, v4)) = unwrap_embedded_v4(ip) {
        return is_always_forbidden_v4(v4);
    }
    let s = ip.segments();
    // ::/96 (unspecified ::, loopback ::1, deprecated IPv4-compatible ::a.b.c.d)
    (s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0)
        // ::ffff:0:0:0/96 (RFC 2765 IPv4-translated)
        || (s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0xffff && s[5] == 0)
        // fe80::/10 (link-local)
        || (s[0] & 0xffc0) == 0xfe80
        // ff00::/8 (multicast)
        || (s[0] & 0xff00) == 0xff00
}

#[inline]
pub fn is_private_or_reserved_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    // Teredo (2001::/32) is non-public tunneling and must never bypass public-only checks.
    if s[0] == 0x2001 && s[1] == 0x0000 {
        return true;
    }
    if let Some((_, v4)) = unwrap_embedded_v4(ip) {
        return is_private_or_reserved_v4(v4);
    }
    if is_always_forbidden_v6(ip) {
        return true;
    }
    // fc00::/7 (RFC 4193 ULA)
    (s[0] & 0xfe00) == 0xfc00
        // fec0::/10 (deprecated site-local)
        || (s[0] & 0xffc0) == 0xfec0
        // 100::/64 (RFC 6666 discard-only)
        || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0)
        // 64:ff9b:1::/48 (RFC 8215 local-use NAT64)
        || (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001)
        // 2001:2::/48 (RFC 5180 benchmarking) & 2001:db8::/32 (RFC 3849 documentation)
        || (s[0] == 0x2001 && ((s[1] == 0x0002 && s[2] == 0x0000) || s[1] == 0x0db8))
        // 5f00::/16 (RFC 9602 SRv6 SIDs)
        || s[0] == 0x5f00
}

#[inline]
#[allow(dead_code)]
pub fn is_private_or_reserved_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_or_reserved_v4(v4),
        IpAddr::V6(v6) => is_private_or_reserved_v6(v6),
    }
}

const ALWAYS_FORBIDDEN_CIDRS_V4: [CidrV4; 6] = [
    CidrV4::from_octets_unchecked(0, 0, 0, 0, 8),
    CidrV4::from_octets_unchecked(127, 0, 0, 0, 8),
    CidrV4::from_octets_unchecked(169, 254, 0, 0, 16),
    CidrV4::from_octets_unchecked(10, 0, 2, 0, 24),
    CidrV4::from_octets_unchecked(224, 0, 0, 0, 4),
    CidrV4::from_octets_unchecked(240, 0, 0, 0, 4),
];

const PRIVATE_OR_RESERVED_EXTRA_CIDRS_V4: [CidrV4; 10] = [
    CidrV4::from_octets_unchecked(10, 0, 0, 0, 8),
    CidrV4::from_octets_unchecked(172, 16, 0, 0, 12),
    CidrV4::from_octets_unchecked(192, 168, 0, 0, 16),
    CidrV4::from_octets_unchecked(100, 64, 0, 0, 10),
    CidrV4::from_octets_unchecked(192, 0, 0, 0, 24),
    CidrV4::from_octets_unchecked(192, 0, 2, 0, 24),
    CidrV4::from_octets_unchecked(192, 88, 99, 0, 24),
    CidrV4::from_octets_unchecked(198, 18, 0, 0, 15),
    CidrV4::from_octets_unchecked(198, 51, 100, 0, 24),
    CidrV4::from_octets_unchecked(203, 0, 113, 0, 24),
];

const ALWAYS_FORBIDDEN_CIDRS_V6: [CidrV6; 4] = [
    CidrV6::from_segments_unchecked([0, 0, 0, 0, 0, 0, 0, 0], 96),
    CidrV6::from_segments_unchecked([0, 0, 0, 0, 0xffff, 0, 0, 0], 96),
    CidrV6::from_segments_unchecked([0xfe80, 0, 0, 0, 0, 0, 0, 0], 10),
    CidrV6::from_segments_unchecked([0xff00, 0, 0, 0, 0, 0, 0, 0], 8),
];

const PRIVATE_OR_RESERVED_EXTRA_CIDRS_V6: [CidrV6; 8] = [
    CidrV6::from_segments_unchecked([0xfc00, 0, 0, 0, 0, 0, 0, 0], 7),
    CidrV6::from_segments_unchecked([0xfec0, 0, 0, 0, 0, 0, 0, 0], 10),
    CidrV6::from_segments_unchecked([0x0100, 0, 0, 0, 0, 0, 0, 0], 64),
    CidrV6::from_segments_unchecked([0x0064, 0xff9b, 0x0001, 0, 0, 0, 0, 0], 48),
    CidrV6::from_segments_unchecked([0x2001, 0x0000, 0, 0, 0, 0, 0, 0], 32),
    CidrV6::from_segments_unchecked([0x2001, 0x0002, 0, 0, 0, 0, 0, 0], 48),
    CidrV6::from_segments_unchecked([0x2001, 0x0db8, 0, 0, 0, 0, 0, 0], 32),
    CidrV6::from_segments_unchecked([0x5f00, 0, 0, 0, 0, 0, 0, 0], 16),
];

const V6_IPV4_MAPPED_PREFIX: CidrV6 =
    CidrV6::from_segments_unchecked([0, 0, 0, 0, 0, 0xffff, 0, 0], 96);
const V6_NAT64_WELL_KNOWN_PREFIX: CidrV6 =
    CidrV6::from_segments_unchecked([0x0064, 0xff9b, 0, 0, 0, 0, 0, 0], 96);
const V6_6TO4_PREFIX: CidrV6 =
    CidrV6::from_segments_unchecked([0x2002, 0, 0, 0, 0, 0, 0, 0], 16);
const V6_TEREDO_PREFIX: CidrV6 =
    CidrV6::from_segments_unchecked([0x2001, 0x0000, 0, 0, 0, 0, 0, 0], 32);

/// Returns true if `cidr` intersects any IPv4 range that is never safe to allow
/// (unspecified, host loopback, link-local/IMDS, guest subnet, multicast, or reserved).
pub fn cidr_overlaps_always_forbidden_v4(cidr: CidrV4) -> bool {
    ALWAYS_FORBIDDEN_CIDRS_V4.iter().any(|&f| cidr.overlaps(f))
}

/// Returns true if `cidr` intersects any private, CGNAT, loopback, link-local/IMDS,
/// unspecified, multicast, or RFC 6890 non-global IPv4 range.
pub fn cidr_overlaps_private_or_reserved_v4(cidr: CidrV4) -> bool {
    cidr_overlaps_always_forbidden_v4(cidr)
        || PRIVATE_OR_RESERVED_EXTRA_CIDRS_V4
            .iter()
            .any(|&p| cidr.overlaps(p))
}

fn embedded_v4_cidr_in_v6(cidr: CidrV6) -> Option<CidrV4> {
    if cidr.overlaps(V6_IPV4_MAPPED_PREFIX) || cidr.overlaps(V6_NAT64_WELL_KNOWN_PREFIX) {
        if cidr.prefix <= 96 {
            return Some(CidrV4::from_octets_unchecked(0, 0, 0, 0, 0));
        }
        return CidrV4::new(Ipv4Addr::from(cidr.net as u32), cidr.prefix - 96).ok();
    }
    if cidr.overlaps(V6_6TO4_PREFIX) {
        if cidr.prefix <= 16 {
            return Some(CidrV4::from_octets_unchecked(0, 0, 0, 0, 0));
        }
        let v4_prefix = (cidr.prefix - 16).min(32);
        let raw_v4 = ((cidr.net >> 80) & 0xffff_ffff) as u32;
        return CidrV4::new(Ipv4Addr::from(raw_v4), v4_prefix).ok();
    }
    if cidr.overlaps(V6_TEREDO_PREFIX) {
        if cidr.prefix <= 96 {
            return Some(CidrV4::from_octets_unchecked(0, 0, 0, 0, 0));
        }
        let inv_end = (!cidr.end()) as u32;
        return CidrV4::new(Ipv4Addr::from(inv_end), cidr.prefix - 96).ok();
    }
    None
}

/// Returns true if `cidr` intersects any always-forbidden IPv6 range or embeds an
/// always-forbidden IPv4 address via IPv4-mapped, NAT64, 6to4, or Teredo prefixes.
pub fn cidr_overlaps_always_forbidden_v6(cidr: CidrV6) -> bool {
    if ALWAYS_FORBIDDEN_CIDRS_V6.iter().any(|&f| cidr.overlaps(f)) {
        return true;
    }
    if let Some(v4) = embedded_v4_cidr_in_v6(cidr) {
        if cidr_overlaps_always_forbidden_v4(v4) {
            return true;
        }
    }
    false
}

/// Returns true if `cidr` intersects any private/non-global IPv6 range (including ULA,
/// site-local, Teredo, documentation/benchmarking, SRv6, or embedded private IPv4).
pub fn cidr_overlaps_private_or_reserved_v6(cidr: CidrV6) -> bool {
    if cidr_overlaps_always_forbidden_v6(cidr) {
        return true;
    }
    if PRIVATE_OR_RESERVED_EXTRA_CIDRS_V6
        .iter()
        .any(|&p| cidr.overlaps(p))
    {
        return true;
    }
    if let Some(v4) = embedded_v4_cidr_in_v6(cidr) {
        if cidr_overlaps_private_or_reserved_v4(v4) {
            return true;
        }
    }
    false
}

/// Fail-closed outbound egress policy for guest networking.
///
/// Connection and rate ceilings default to `0` (unrestricted) so self-hosted OSS
/// data-plane throughput is never artificially throttled unless configured by policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressPolicy {
    pub mode: EgressMode,
    pub allow_v4: Vec<CidrV4>,
    pub allow_v6: Vec<CidrV6>,
    /// Optional CIDRs classified as zero-ratable internal traffic for network metering
    /// (in addition to all private/RFC1918/reserved ranges) and used to explicitly authorize
    /// non-forbidden private `allow=` CIDRs under hardened (`tenant`/`strict`) isolation.
    /// Never grants outbound access by itself without a matching `allow=` rule.
    pub internal_v4: Vec<CidrV4>,
    pub internal_v6: Vec<CidrV6>,
    pub dns_overrides: Vec<Ipv4Addr>,
    /// Maximum concurrent outbound connections (TCP + UDP). `0` = unlimited.
    pub max_active_conns: usize,
    /// Maximum new outbound connections per second. `0` = unlimited.
    pub max_conn_rate_per_sec: u32,
    /// Token bucket burst for new outbound connections. `0` = auto (`max_conn_rate_per_sec`).
    pub max_conn_burst: u32,
}

impl Default for EgressPolicy {
    fn default() -> Self {
        Self::standard()
    }
}

impl EgressPolicy {
    pub fn standard() -> Self {
        Self {
            mode: EgressMode::Standard,
            allow_v4: Vec::new(),
            allow_v6: Vec::new(),
            internal_v4: Vec::new(),
            internal_v6: Vec::new(),
            dns_overrides: Vec::new(),
            max_active_conns: 0,
            max_conn_rate_per_sec: 0,
            max_conn_burst: 0,
        }
    }

    pub fn public_only() -> Self {
        Self {
            mode: EgressMode::PublicOnly,
            ..Self::standard()
        }
    }

    pub fn deny_all() -> Self {
        Self {
            mode: EgressMode::None,
            ..Self::standard()
        }
    }

    /// Parses a comma-separated egress policy specification (fail-closed on any syntax error).
    ///
    /// Supported modes:
    /// - `standard` | `default` | `unrestricted`
    /// - `public-only` | `strict`
    /// - `allowlist`
    /// - `none` | `deny-all`
    ///
    /// Supported options:
    /// - `allow=<ip>[/<prefix>]` (IPv4 or IPv6 CIDR allowlist override; repeatable)
    /// - `internal=<ip>[/<prefix>]` (IPv4 or IPv6 CIDR classified as internal for metering; repeatable)
    /// - `dns=<ipv4>` (explicit upstream DNS resolver override; repeatable)
    /// - `max-conns=<N>` (concurrent outbound TCP+UDP ceiling; 0 = unlimited)
    /// - `max-conn-rate=<N>` (new outbound connections/sec; 0 = unlimited)
    /// - `max-conn-burst=<N>` (burst size for rate limiter; 0 = default to rate)
    pub fn from_spec(spec: &str) -> Result<Self, String> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Err("empty egress policy spec".to_string());
        }
        let mut mode: Option<EgressMode> = None;
        let mut allow_v4: Vec<CidrV4> = Vec::new();
        let mut allow_v6: Vec<CidrV6> = Vec::new();
        let mut internal_v4: Vec<CidrV4> = Vec::new();
        let mut internal_v6: Vec<CidrV6> = Vec::new();
        let mut dns_overrides: Vec<Ipv4Addr> = Vec::new();
        let mut max_active_conns = 0usize;
        let mut max_conn_rate_per_sec = 0u32;
        let mut max_conn_burst = 0u32;

        for raw in trimmed.split(',') {
            let tok = raw.trim();
            if tok.is_empty() {
                return Err(format!("invalid empty token in egress policy '{spec}'"));
            }
            if let Some((k, v)) = tok.split_once('=') {
                let key = k.trim();
                let val = v.trim();
                if val.is_empty() {
                    return Err(format!("missing value for '{key}' in egress policy '{spec}'"));
                }
                match key {
                    "allow" => {
                        if allow_v4.len() + allow_v6.len() >= MAX_ALLOW_CIDRS {
                            return Err(format!(
                                "egress policy exceeds maximum of {MAX_ALLOW_CIDRS} allow CIDRs"
                            ));
                        }
                        parse_allow_cidr(val, &mut allow_v4, &mut allow_v6)?;
                    }
                    "internal" => {
                        if internal_v4.len() + internal_v6.len() >= MAX_ALLOW_CIDRS {
                            return Err(format!(
                                "egress policy exceeds maximum of {MAX_ALLOW_CIDRS} internal CIDRs"
                            ));
                        }
                        parse_allow_cidr(val, &mut internal_v4, &mut internal_v6)?;
                    }
                    "dns" => {
                        if dns_overrides.len() >= MAX_DNS_OVERRIDES {
                            return Err(format!(
                                "egress policy exceeds maximum of {MAX_DNS_OVERRIDES} dns overrides"
                            ));
                        }
                        let ip: Ipv4Addr = val
                            .parse()
                            .map_err(|_| format!("invalid dns IPv4 '{val}' in egress policy"))?;
                        if is_always_forbidden_v4(ip) {
                            return Err(format!(
                                "forbidden dns resolver '{ip}' in egress policy"
                            ));
                        }
                        if !dns_overrides.contains(&ip) {
                            dns_overrides.push(ip);
                        }
                    }
                    "max-conns" => {
                        max_active_conns = parse_strict_usize(val, "max-conns")?;
                    }
                    "max-conn-rate" => {
                        max_conn_rate_per_sec = parse_strict_u32(val, "max-conn-rate")?;
                    }
                    "max-conn-burst" => {
                        max_conn_burst = parse_strict_u32(val, "max-conn-burst")?;
                    }
                    _ => {
                        return Err(format!(
                            "unknown option '{key}' in egress policy '{spec}'"
                        ));
                    }
                }
            } else {
                let parsed_mode = match tok {
                    "standard" | "default" | "unrestricted" => EgressMode::Standard,
                    "public-only" | "strict" => EgressMode::PublicOnly,
                    "allowlist" => EgressMode::Allowlist,
                    "none" | "deny-all" => EgressMode::None,
                    _ => {
                        return Err(format!(
                            "unknown egress policy mode '{tok}' (expected standard, public-only, allowlist, or none)"
                        ));
                    }
                };
                if mode.is_some() {
                    return Err(format!(
                        "duplicate egress policy mode '{tok}' in '{spec}'"
                    ));
                }
                mode = Some(parsed_mode);
            }
        }

        let mode = mode.ok_or_else(|| {
            format!("egress policy '{spec}' must specify a mode (standard, public-only, allowlist, or none)")
        })?;

        if mode == EgressMode::None
            && (!allow_v4.is_empty() || !allow_v6.is_empty() || !dns_overrides.is_empty())
        {
            return Err(
                "egress policy mode 'none' cannot be combined with allow= CIDRs or dns= overrides"
                    .to_string(),
            );
        }

        // Validate dns overrides strictly against mode rules so Allowlist cannot exfiltrate
        // DNS queries to un-allowlisted resolvers and PublicOnly cannot leak to private DNS.
        match mode {
            EgressMode::PublicOnly => {
                for &dns_ip in &dns_overrides {
                    if is_private_or_reserved_v4(dns_ip)
                        && !allow_v4.iter().any(|c| c.contains(dns_ip))
                    {
                        return Err(format!(
                            "private dns resolver '{dns_ip}' requires an explicit allow= CIDR in PublicOnly mode"
                        ));
                    }
                }
            }
            EgressMode::Allowlist => {
                for &dns_ip in &dns_overrides {
                    if !allow_v4.iter().any(|c| c.contains(dns_ip)) {
                        return Err(format!(
                            "dns resolver '{dns_ip}' must be matched by an explicit allow= CIDR in Allowlist mode"
                        ));
                    }
                }
            }
            EgressMode::Standard | EgressMode::None => {}
        }

        Ok(Self {
            mode,
            allow_v4,
            allow_v6,
            internal_v4,
            internal_v6,
            dns_overrides,
            max_active_conns,
            max_conn_rate_per_sec,
            max_conn_burst,
        })
    }

    /// Validates fail-closed egress invariants required under hardened (`tenant` or `strict`)
    /// isolation:
    /// - Rejects `EgressMode::Standard`.
    /// - Rejects any `allow=` CIDR overlapping always-forbidden ranges (loopback, IMDS,
    ///   guest subnet, unspecified, multicast, reserved), even if `internal=` is set.
    /// - Rejects any `allow=` CIDR overlapping private/non-global ranges (RFC 1918, CGNAT,
    ///   RFC 6890/2544/5737, ULA, Teredo, private NAT64/6to4) unless explicitly covered by an
    ///   operator-configured `internal=` CIDR.
    pub fn validate_for_hardened_isolation(&self) -> Result<(), String> {
        if self.mode == EgressMode::Standard {
            return Err("hardened isolation cannot use standard egress policy".to_string());
        }
        for &cidr in &self.allow_v4 {
            if cidr_overlaps_always_forbidden_v4(cidr) {
                return Err(format!(
                    "allow CIDR '{cidr}' overlaps always-forbidden range under hardened isolation"
                ));
            }
            if cidr_overlaps_private_or_reserved_v4(cidr)
                && !self.internal_v4.iter().any(|i| i.contains_cidr(cidr))
            {
                return Err(format!(
                    "private or reserved allow CIDR '{cidr}' requires matching internal= CIDR under hardened isolation"
                ));
            }
        }
        for &cidr in &self.allow_v6 {
            if cidr_overlaps_always_forbidden_v6(cidr) {
                return Err(format!(
                    "allow CIDR '{cidr}' overlaps always-forbidden range under hardened isolation"
                ));
            }
            if cidr_overlaps_private_or_reserved_v6(cidr)
                && !self.internal_v6.iter().any(|i| i.contains_cidr(cidr))
            {
                return Err(format!(
                    "private or reserved allow CIDR '{cidr}' requires matching internal= CIDR under hardened isolation"
                ));
            }
        }
        Ok(())
    }

    /// Resolves effective policy from explicit CLI/env inputs, `--restrict` flag, and strict
    /// isolation mode. Always fails closed on malformed specs, never weakens `--restrict`,
    /// and enforces hardened isolation invariants whenever `strict_isolation || env_strict`.
    pub fn from_cli_and_env(
        cli_spec: Option<&str>,
        env_spec: Option<&str>,
        env_strict: bool,
        restrict: bool,
        strict_isolation: bool,
    ) -> Result<Self, String> {
        let hardened = strict_isolation || env_strict;
        if restrict {
            if let Some(spec) = cli_spec.filter(|s| !s.trim().is_empty()) {
                let parsed = Self::from_spec(spec)?;
                if parsed.mode != EgressMode::None {
                    return Err(format!(
                        "egress policy '{spec}' conflicts with --restrict (requires 'none')"
                    ));
                }
            }
            return Ok(Self::deny_all());
        }
        if let Some(spec) = cli_spec.filter(|s| !s.trim().is_empty()) {
            let parsed = Self::from_spec(spec)?;
            if hardened {
                parsed.validate_for_hardened_isolation()?;
            }
            return Ok(parsed);
        }
        if let Some(spec) = env_spec.map(str::trim).filter(|s| !s.is_empty()) {
            let parsed = Self::from_spec(spec)?;
            if hardened {
                parsed.validate_for_hardened_isolation()?;
            }
            return Ok(parsed);
        }
        if hardened {
            return Ok(Self::public_only());
        }
        Ok(Self::standard())
    }

    /// Resolves effective policy from optional CLI spec, `KIDO_NET_EGRESS` env var,
    /// `--restrict` flag, and strict isolation mode. Always fails closed on malformed specs
    /// and never weakens `--restrict`.
    pub fn from_cli_or_env(
        cli_spec: Option<&str>,
        restrict: bool,
        strict_isolation: bool,
    ) -> Result<Self, String> {
        let env_spec = std::env::var("KIDO_NET_EGRESS").ok();
        let env_strict = std::env::var("KIDO_ISOLATION").is_ok_and(|v| {
            let trimmed = v.trim();
            trimmed.eq_ignore_ascii_case("strict") || trimmed.eq_ignore_ascii_case("tenant")
        });
        Self::from_cli_and_env(
            cli_spec,
            env_spec.as_deref(),
            env_strict,
            restrict,
            strict_isolation,
        )
    }

    /// Convenience resolver used by `NetEngine::bind` / `bind_with_quotas`.
    #[allow(dead_code)]
    pub fn from_env_or_default(restrict: bool) -> Result<Self, String> {
        Self::from_cli_or_env(None, restrict, false)
    }

    #[inline]
    pub fn denies_all(&self) -> bool {
        self.mode == EgressMode::None
    }

    #[inline]
    pub fn filters_dns_replies(&self) -> bool {
        matches!(self.mode, EgressMode::PublicOnly | EgressMode::Allowlist)
    }

    #[inline]
    fn matches_allow_v4(&self, ip: Ipv4Addr) -> bool {
        self.allow_v4.iter().any(|c| c.contains(ip))
    }

    #[inline]
    fn matches_allow_v6(&self, ip: Ipv6Addr) -> bool {
        self.allow_v6.iter().any(|c| c.contains(ip))
    }

    #[allow(dead_code)]
    pub fn add_internal_cidr(&mut self, val: &str) -> Result<(), String> {
        if self.internal_v4.len() + self.internal_v6.len() >= MAX_ALLOW_CIDRS {
            return Err(format!(
                "egress policy exceeds maximum of {MAX_ALLOW_CIDRS} internal CIDRs"
            ));
        }
        parse_allow_cidr(val.trim(), &mut self.internal_v4, &mut self.internal_v6)
    }

    #[allow(dead_code)]
    pub fn with_internal_cidrs(mut self, cidrs: &[&str]) -> Result<Self, String> {
        for &c in cidrs {
            self.add_internal_cidr(c)?;
        }
        Ok(self)
    }

    /// Returns true if outbound IPv4 traffic to `ip` should be classified as internal
    /// (non-public/RFC1918/reserved or explicitly matched by configured `internal=` CIDRs).
    #[inline]
    pub fn is_internal_ipv4(&self, ip: Ipv4Addr) -> bool {
        is_private_or_reserved_v4(ip) || self.internal_v4.iter().any(|c| c.contains(ip))
    }

    /// Returns true if outbound IPv6 traffic to `ip` should be classified as internal.
    #[inline]
    #[allow(dead_code)]
    pub fn is_internal_ipv6(&self, ip: Ipv6Addr) -> bool {
        if let Some((EmbeddedV4Kind::Mapped, v4)) = unwrap_embedded_v4(ip) {
            return self.is_internal_ipv4(v4);
        }
        is_private_or_reserved_v6(ip) || self.internal_v6.iter().any(|c| c.contains(ip))
    }

    /// Returns true if an outbound IPv4 connection/datagram to `ip` is permitted.
    pub fn allows_ipv4(&self, ip: Ipv4Addr) -> bool {
        if self.mode == EgressMode::None {
            return false;
        }
        if is_always_forbidden_v4(ip) {
            return false;
        }
        match self.mode {
            EgressMode::Standard => true,
            EgressMode::PublicOnly => !is_private_or_reserved_v4(ip) || self.matches_allow_v4(ip),
            EgressMode::Allowlist => self.matches_allow_v4(ip),
            EgressMode::None => false,
        }
    }

    /// Returns true if an IPv6 destination (or DNS AAAA record) is permitted.
    /// IPv4-mapped (`::ffff:0:0/96`), NAT64 (`64:ff9b::/96`), 6to4 (`2002::/16`),
    /// and Teredo (`2001::/32`) addresses are unwrapped and checked against IPv4 rules.
    pub fn allows_ipv6(&self, ip: Ipv6Addr) -> bool {
        if self.mode == EgressMode::None {
            return false;
        }
        let segs = ip.segments();
        if let Some((kind, v4)) = unwrap_embedded_v4(ip) {
            if is_always_forbidden_v4(v4) {
                return false;
            }
            return match kind {
                EmbeddedV4Kind::Mapped => self.allows_ipv4(v4),
                EmbeddedV4Kind::Nat64Or6to4 => match self.mode {
                    EgressMode::Standard => true,
                    EgressMode::PublicOnly => {
                        let is_teredo = segs[0] == 0x2001 && segs[1] == 0x0000;
                        (!is_teredo && !is_private_or_reserved_v4(v4))
                            || self.matches_allow_v6(ip)
                            || (!is_teredo && self.matches_allow_v4(v4))
                    }
                    EgressMode::Allowlist => self.matches_allow_v6(ip),
                    EgressMode::None => false,
                },
            };
        }
        if is_always_forbidden_v6(ip) {
            return false;
        }
        match self.mode {
            EgressMode::Standard => true,
            EgressMode::PublicOnly => !is_private_or_reserved_v6(ip) || self.matches_allow_v6(ip),
            EgressMode::Allowlist => self.matches_allow_v6(ip),
            EgressMode::None => false,
        }
    }

    #[allow(dead_code)]
    pub fn allows_ip(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.allows_ipv4(v4),
            IpAddr::V6(v6) => self.allows_ipv6(v6),
        }
    }

    /// Selects safe upstream IPv4 DNS resolvers given host `/etc/resolv.conf` entries.
    /// - `PublicOnly`: never leaks private/loopback host resolvers; falls back to public DNS.
    /// - `Allowlist`: strictly fail-closed; only uses resolvers explicitly permitted by `allow=`.
    /// - `None`: returns empty list (no DNS forwarding).
    pub fn resolve_dns_upstreams(&self, host_resolvers: &[Ipv4Addr]) -> Vec<Ipv4Addr> {
        if self.mode == EgressMode::None {
            return Vec::new();
        }
        if !self.dns_overrides.is_empty() {
            return self.dns_overrides.clone();
        }
        match self.mode {
            EgressMode::Standard => {
                if host_resolvers.is_empty() {
                    DEFAULT_PUBLIC_DNS_V4.to_vec()
                } else {
                    host_resolvers.to_vec()
                }
            }
            EgressMode::PublicOnly => {
                let mut out: Vec<Ipv4Addr> = host_resolvers
                    .iter()
                    .copied()
                    .filter(|&ip| {
                        !is_always_forbidden_v4(ip)
                            && ip != GATEWAY_IP
                            && (!is_private_or_reserved_v4(ip) || self.matches_allow_v4(ip))
                    })
                    .collect();
                if out.is_empty() {
                    out.extend_from_slice(&DEFAULT_PUBLIC_DNS_V4);
                }
                out
            }
            EgressMode::Allowlist => host_resolvers
                .iter()
                .copied()
                .filter(|&ip| ip != GATEWAY_IP && self.allows_ipv4(ip))
                .collect(),
            EgressMode::None => Vec::new(),
        }
    }
}

fn parse_strict_u8(s: &str, label: &str) -> Result<u8, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid {label} '{s}'"));
    }
    s.parse::<u8>().map_err(|_| format!("invalid {label} '{s}'"))
}

fn parse_strict_u32(s: &str, label: &str) -> Result<u32, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid {label} '{s}'"));
    }
    s.parse::<u32>()
        .map_err(|_| format!("invalid {label} '{s}'"))
}

fn parse_strict_usize(s: &str, label: &str) -> Result<usize, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid {label} '{s}'"));
    }
    s.parse::<usize>()
        .map_err(|_| format!("invalid {label} '{s}'"))
}

fn parse_allow_cidr(
    val: &str,
    allow_v4: &mut Vec<CidrV4>,
    allow_v6: &mut Vec<CidrV6>,
) -> Result<(), String> {
    let (ip_str, prefix_opt) = match val.split_once('/') {
        Some((a, b)) => (a, Some(b)),
        None => (val, None),
    };
    let ip: IpAddr = ip_str
        .parse()
        .map_err(|_| format!("invalid allow CIDR IP '{val}'"))?;
    match ip {
        IpAddr::V4(v4) => {
            let prefix = match prefix_opt {
                Some(p) => parse_strict_u8(p, "IPv4 CIDR prefix")?,
                None => 32,
            };
            allow_v4.push(CidrV4::new(v4, prefix)?);
        }
        IpAddr::V6(v6) => {
            let prefix = match prefix_opt {
                Some(p) => parse_strict_u8(p, "IPv6 CIDR prefix")?,
                None => 128,
            };
            if prefix > 128 {
                return Err(format!("invalid IPv6 prefix length /{prefix}"));
            }
            // Normalize IPv4-mapped allow CIDRs (::ffff:a.b.c.d/96..128) into IPv4 rules.
            if let Some((EmbeddedV4Kind::Mapped, v4)) = unwrap_embedded_v4(v6) {
                if prefix >= 96 {
                    allow_v4.push(CidrV4::new(v4, prefix - 96)?);
                    return Ok(());
                }
            }
            allow_v6.push(CidrV6::new(v6, prefix)?);
        }
    }
    Ok(())
}

/// Optional token-bucket connection rate limiter (`rate_per_sec == 0` disables throttling).
#[derive(Debug, Clone)]
pub struct ConnRateLimiter {
    rate_per_sec: u32,
    burst: f64,
    tokens: f64,
    last: Option<Instant>,
}

impl ConnRateLimiter {
    pub fn new(rate_per_sec: u32, burst: u32) -> Self {
        if rate_per_sec == 0 {
            return Self {
                rate_per_sec: 0,
                burst: 0.0,
                tokens: 0.0,
                last: None,
            };
        }
        let cap = (if burst > 0 { burst } else { rate_per_sec }).max(1) as f64;
        Self {
            rate_per_sec,
            burst: cap,
            tokens: cap,
            last: None,
        }
    }

    #[inline]
    #[allow(dead_code)]
    pub fn is_enabled(&self) -> bool {
        self.rate_per_sec > 0
    }

    pub fn try_acquire(&mut self) -> bool {
        if self.rate_per_sec == 0 {
            return true;
        }
        self.try_acquire_at(Instant::now())
    }

    pub fn try_acquire_at(&mut self, now: Instant) -> bool {
        if self.rate_per_sec == 0 {
            return true;
        }
        if let Some(prev) = self.last {
            if now > prev {
                let dt = now.duration_since(prev).as_secs_f64();
                self.tokens = (self.tokens + dt * (self.rate_per_sec as f64)).min(self.burst);
            }
        }
        self.last = Some(now);
        if self.tokens < 1.0 {
            return false;
        }
        self.tokens -= 1.0;
        true
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsFilterDecision {
    Allow,
    /// Blocked (private/forbidden A/AAAA/SVCB/HTTPS record or malformed reply):
    /// deliver the synthesized RFC 1035 REFUSED response to the guest.
    Refuse(Vec<u8>),
    /// Packet too short (< 12 bytes) to even carry a DNS header.
    Drop,
}

fn read_u16_be(buf: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let slice = buf.get(off..end)?;
    Some(u16::from_be_bytes([slice[0], slice[1]]))
}

/// Validates a DNS wire name (RFC 1035 Section 4.1.4) with strict pointer-cycle,
/// label-count, and expanded-length bounds, returning the wire offset immediately
/// after the name in the packet.
fn skip_dns_name(pkt: &[u8], start: usize) -> Option<usize> {
    let mut pos = start;
    let mut wire_end: Option<usize> = None;
    let mut jumps = 0usize;
    let mut labels = 0usize;
    let mut expanded_len = 0usize;

    loop {
        let b = *pkt.get(pos)?;
        match b & 0xc0 {
            0x00 => {
                if b == 0 {
                    let next = pos.checked_add(1)?;
                    return Some(wire_end.unwrap_or(next));
                }
                let llen = b as usize;
                labels += 1;
                expanded_len = expanded_len.checked_add(llen + 1)?;
                if labels > MAX_DNS_NAME_LABELS || expanded_len > MAX_DNS_NAME_LEN {
                    return None;
                }
                let next = pos.checked_add(1)?.checked_add(llen)?;
                if next > pkt.len() {
                    return None;
                }
                pos = next;
            }
            0xc0 => {
                let b2 = *pkt.get(pos.checked_add(1)?)?;
                let ptr = (((b & 0x3f) as usize) << 8) | (b2 as usize);
                // RFC 1035 section 4.1.4: compression pointers must point strictly backward
                // to a prior occurrence inside the DNS message body (offset >= 12).
                if ptr < 12 || ptr >= pos {
                    return None;
                }
                if wire_end.is_none() {
                    wire_end = Some(pos.checked_add(2)?);
                }
                jumps += 1;
                if jumps > MAX_DNS_POINTER_JUMPS {
                    return None;
                }
                pos = ptr;
            }
            _ => return None,
        }
    }
}

/// Checks RFC 9460 SVCB/HTTPS `ipv4hint` (key 4) and `ipv6hint` (key 6) parameters.
fn check_svcb_rdata_allowed(rdata: &[u8], policy: &EgressPolicy) -> bool {
    if rdata.len() < 3 {
        return false;
    }
    let priority = u16::from_be_bytes([rdata[0], rdata[1]]);
    // TargetName is uncompressed wire-format domain name inside rdata[2..].
    let mut off = 2usize;
    let mut labels = 0usize;
    loop {
        let Some(&b) = rdata.get(off) else {
            return false;
        };
        if b == 0 {
            off += 1;
            break;
        }
        if (b & 0xc0) != 0 {
            return false;
        }
        labels += 1;
        if labels > MAX_DNS_NAME_LABELS {
            return false;
        }
        let next = off + 1 + (b as usize);
        if next > rdata.len() {
            return false;
        }
        off = next;
    }
    // AliasMode (priority == 0) carries no SvcParams.
    if priority == 0 {
        return off == rdata.len();
    }
    while off < rdata.len() {
        let Some(key) = read_u16_be(rdata, off) else {
            return false;
        };
        let Some(vlen) = read_u16_be(rdata, off + 2) else {
            return false;
        };
        let vstart = off + 4;
        let vend = match vstart.checked_add(vlen as usize) {
            Some(v) if v <= rdata.len() => v,
            _ => return false,
        };
        let val = &rdata[vstart..vend];
        if key == DNS_SVCPARAM_IPV4HINT {
            if val.is_empty() || !val.len().is_multiple_of(4) {
                return false;
            }
            for chunk in val.chunks_exact(4) {
                let ip = Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]);
                if !policy.allows_ipv4(ip) {
                    return false;
                }
            }
        } else if key == DNS_SVCPARAM_IPV6HINT {
            if val.is_empty() || !val.len().is_multiple_of(16) {
                return false;
            }
            for chunk in val.chunks_exact(16) {
                let octets: [u8; 16] = chunk.try_into().unwrap();
                if !policy.allows_ipv6(Ipv6Addr::from(octets)) {
                    return false;
                }
            }
        }
        off = vend;
    }
    true
}

fn build_dns_refused(packet: &[u8], question_end: usize, qdcount: u16) -> Vec<u8> {
    let copy_q = question_end >= 12 && question_end <= packet.len();
    let mut out = Vec::with_capacity(if copy_q { question_end } else { 12 });
    out.extend_from_slice(&packet[0..2]);
    let orig_flags = u16::from_be_bytes([packet[2], packet[3]]);
    // Set QR=1, preserve OPCODE and RD, set RA=1, set RCODE=REFUSED (5).
    let flags = 0x8000u16 | (orig_flags & 0x7900u16) | 0x0080u16 | DNS_RCODE_REFUSED;
    out.extend_from_slice(&flags.to_be_bytes());
    let eff_qd = if copy_q { qdcount } else { 0 };
    out.extend_from_slice(&eff_qd.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    if copy_q && question_end > 12 {
        out.extend_from_slice(&packet[12..question_end]);
    }
    out
}

/// Inspects a DNS reply message and refuses any response containing A, AAAA, or
/// SVCB/HTTPS hint records resolving to an address denied by `policy` (defeating
/// DNS rebinding against RFC 1918, CGNAT, loopback, IMDS, and IPv6 private space).
pub fn filter_dns_reply(packet: &[u8], policy: &EgressPolicy) -> DnsFilterDecision {
    if !policy.filters_dns_replies() {
        return DnsFilterDecision::Allow;
    }
    if packet.len() < 12 {
        return DnsFilterDecision::Drop;
    }
    let qdcount = read_u16_be(packet, 4).unwrap_or(0);
    let ancount = read_u16_be(packet, 6).unwrap_or(0) as usize;
    let nscount = read_u16_be(packet, 8).unwrap_or(0) as usize;
    let arcount = read_u16_be(packet, 10).unwrap_or(0) as usize;

    if qdcount > MAX_DNS_QUESTIONS {
        return DnsFilterDecision::Refuse(build_dns_refused(packet, 12, 0));
    }
    let mut off = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(packet, off) else {
            return DnsFilterDecision::Refuse(build_dns_refused(packet, 12, 0));
        };
        let Some(qend) = next.checked_add(4) else {
            return DnsFilterDecision::Refuse(build_dns_refused(packet, 12, 0));
        };
        if qend > packet.len() {
            return DnsFilterDecision::Refuse(build_dns_refused(packet, 12, 0));
        }
        off = qend;
    }
    let question_end = off;

    let total_rrs = ancount.saturating_add(nscount).saturating_add(arcount);
    if total_rrs > MAX_DNS_RECORDS {
        return DnsFilterDecision::Refuse(build_dns_refused(packet, question_end, qdcount));
    }

    for _ in 0..total_rrs {
        let Some(rr_start) = skip_dns_name(packet, off) else {
            return DnsFilterDecision::Refuse(build_dns_refused(packet, question_end, qdcount));
        };
        let (Some(rtype), Some(rclass), Some(rdlen)) = (
            read_u16_be(packet, rr_start),
            read_u16_be(packet, rr_start + 2),
            read_u16_be(packet, rr_start + 8),
        ) else {
            return DnsFilterDecision::Refuse(build_dns_refused(packet, question_end, qdcount));
        };
        let rdata_start = match rr_start.checked_add(10) {
            Some(v) => v,
            None => {
                return DnsFilterDecision::Refuse(build_dns_refused(
                    packet,
                    question_end,
                    qdcount,
                ));
            }
        };
        let rdata_end = match rdata_start.checked_add(rdlen as usize) {
            Some(v) if v <= packet.len() => v,
            _ => {
                return DnsFilterDecision::Refuse(build_dns_refused(
                    packet,
                    question_end,
                    qdcount,
                ));
            }
        };
        let rdata = &packet[rdata_start..rdata_end];

        if rclass == DNS_CLASS_IN {
            match rtype {
                DNS_TYPE_A => {
                    if rdata.len() != 4 {
                        return DnsFilterDecision::Refuse(build_dns_refused(
                            packet,
                            question_end,
                            qdcount,
                        ));
                    }
                    let ip = Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]);
                    if !policy.allows_ipv4(ip) {
                        return DnsFilterDecision::Refuse(build_dns_refused(
                            packet,
                            question_end,
                            qdcount,
                        ));
                    }
                }
                DNS_TYPE_AAAA => {
                    if rdata.len() != 16 {
                        return DnsFilterDecision::Refuse(build_dns_refused(
                            packet,
                            question_end,
                            qdcount,
                        ));
                    }
                    let octets: [u8; 16] = rdata.try_into().unwrap();
                    if !policy.allows_ipv6(Ipv6Addr::from(octets)) {
                        return DnsFilterDecision::Refuse(build_dns_refused(
                            packet,
                            question_end,
                            qdcount,
                        ));
                    }
                }
                DNS_TYPE_SVCB | DNS_TYPE_HTTPS => {
                    if !check_svcb_rdata_allowed(rdata, policy) {
                        return DnsFilterDecision::Refuse(build_dns_refused(
                            packet,
                            question_end,
                            qdcount,
                        ));
                    }
                }
                _ => {}
            }
        }
        off = rdata_end;
    }

    DnsFilterDecision::Allow
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn build_dns_a_reply(id: u16, qname: &[u8], answer_ip: Ipv4Addr) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&id.to_be_bytes());
        p.extend_from_slice(&0x8180u16.to_be_bytes()); // standard response, NOERROR
        p.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        p.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
        p.extend_from_slice(&0u16.to_be_bytes());
        p.extend_from_slice(&0u16.to_be_bytes());
        p.extend_from_slice(qname);
        p.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
        p.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        // Answer: pointer to offset 12 (0xc00c)
        p.extend_from_slice(&[0xc0, 0x0c]);
        p.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
        p.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        p.extend_from_slice(&60u32.to_be_bytes());
        p.extend_from_slice(&4u16.to_be_bytes());
        p.extend_from_slice(&answer_ip.octets());
        p
    }

    fn build_dns_aaaa_reply(id: u16, qname: &[u8], answer_ip: Ipv6Addr) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&id.to_be_bytes());
        p.extend_from_slice(&0x8180u16.to_be_bytes());
        p.extend_from_slice(&1u16.to_be_bytes());
        p.extend_from_slice(&1u16.to_be_bytes());
        p.extend_from_slice(&0u16.to_be_bytes());
        p.extend_from_slice(&0u16.to_be_bytes());
        p.extend_from_slice(qname);
        p.extend_from_slice(&DNS_TYPE_AAAA.to_be_bytes());
        p.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        p.extend_from_slice(&[0xc0, 0x0c]);
        p.extend_from_slice(&DNS_TYPE_AAAA.to_be_bytes());
        p.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        p.extend_from_slice(&60u32.to_be_bytes());
        p.extend_from_slice(&16u16.to_be_bytes());
        p.extend_from_slice(&answer_ip.octets());
        p
    }

    #[test]
    fn public_only_blocks_all_private_and_smuggled_ip_ranges() {
        let pol = EgressPolicy::public_only();

        // IPv4 blocked: RFC 1918, CGNAT, loopback, link-local/IMDS, unspecified, multicast, reserved
        let blocked_v4 = [
            Ipv4Addr::new(0, 0, 0, 0),
            Ipv4Addr::new(0, 1, 2, 3),
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 2, 2),
            Ipv4Addr::new(10, 255, 255, 254),
            Ipv4Addr::new(100, 64, 0, 1),
            Ipv4Addr::new(100, 127, 255, 254),
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(127, 255, 255, 254),
            Ipv4Addr::new(169, 254, 169, 254),
            Ipv4Addr::new(169, 254, 0, 1),
            Ipv4Addr::new(172, 16, 0, 1),
            Ipv4Addr::new(172, 31, 255, 254),
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::new(192, 168, 255, 254),
            Ipv4Addr::new(192, 0, 0, 1),
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::new(192, 88, 99, 1),
            Ipv4Addr::new(198, 18, 0, 1),
            Ipv4Addr::new(198, 19, 255, 254),
            Ipv4Addr::new(198, 51, 100, 1),
            Ipv4Addr::new(203, 0, 113, 1),
            Ipv4Addr::new(224, 0, 0, 1),
            Ipv4Addr::new(239, 255, 255, 250),
            Ipv4Addr::new(240, 0, 0, 1),
            Ipv4Addr::new(255, 255, 255, 255),
        ];
        for ip in blocked_v4 {
            assert!(!pol.allows_ipv4(ip), "expected public-only to block {ip}");
        }

        // IPv4 allowed public boundaries
        let allowed_v4 = [
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::new(93, 184, 216, 34),
            Ipv4Addr::new(100, 63, 255, 255),
            Ipv4Addr::new(100, 128, 0, 1),
            Ipv4Addr::new(172, 15, 255, 255),
            Ipv4Addr::new(172, 32, 0, 1),
            Ipv4Addr::new(192, 167, 255, 255),
            Ipv4Addr::new(192, 169, 0, 1),
        ];
        for ip in allowed_v4 {
            assert!(pol.allows_ipv4(ip), "expected public-only to allow {ip}");
        }

        // IPv6 blocked: loopback, unspecified, link-local, ULA, multicast, IPv4-mapped private/IMDS, NAT64, 6to4
        let blocked_v6: [&str; 19] = [
            "::",
            "::1",
            "::127.0.0.1",
            "fe80::1",
            "febf::ffff",
            "fc00::1",
            "fd12:3456:789a::1",
            "ff02::1",
            "::ffff:10.0.0.1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:172.16.0.1",
            "::ffff:192.168.1.1",
            "64:ff9b::169.254.169.254",
            "2002:0a00:0001::1",
            "2001::4136:e378:8000:63bf:3fff:fdd2",
            "2001:db8::1",
            "2001:2::1",
            "5f00::1",
        ];
        for s in blocked_v6 {
            let ip: Ipv6Addr = s.parse().unwrap();
            assert!(!pol.allows_ipv6(ip), "expected public-only to block {ip}");
        }

        // IPv6 allowed public & IPv4-mapped public
        let allowed_v6 = [
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "::ffff:1.1.1.1",
            "::ffff:93.184.216.34",
            "64:ff9b::93.184.216.34",
        ];
        for s in allowed_v6 {
            let ip: Ipv6Addr = s.parse().unwrap();
            assert!(pol.allows_ipv6(ip), "expected public-only to allow {ip}");
        }
    }

    #[test]
    fn policy_spec_allowlist_overrides_and_fail_closed_parsing() {
        let pol = EgressPolicy::from_spec(
            "public-only,allow=10.1.2.0/24,allow=fd00:abcd::/32,max-conns=64,max-conn-rate=20,max-conn-burst=5",
        )
        .unwrap();
        assert_eq!(pol.mode, EgressMode::PublicOnly);
        assert!(pol.allows_ipv4(Ipv4Addr::new(10, 1, 2, 42)));
        assert!(pol.allows_ipv6("::ffff:10.1.2.42".parse().unwrap()));
        assert!(!pol.allows_ipv4(Ipv4Addr::new(10, 1, 3, 1)));
        assert!(pol.allows_ipv6("fd00:abcd::1".parse().unwrap()));
        assert!(!pol.allows_ipv6("fd00:1234::1".parse().unwrap()));
        // Always-forbidden IMDS and loopback stay blocked even under broad allowlist.
        let wide = EgressPolicy::from_spec("allowlist,allow=0.0.0.0/0").unwrap();
        assert!(!wide.allows_ipv4(Ipv4Addr::new(127, 0, 0, 1)));
        assert!(!wide.allows_ipv4(Ipv4Addr::new(169, 254, 169, 254)));
        assert!(!wide.allows_ipv4(Ipv4Addr::new(10, 0, 2, 2)));
        assert!(!wide.allows_ipv4(Ipv4Addr::new(0, 0, 0, 0)));
        assert!(wide.allows_ipv4(Ipv4Addr::new(10, 1, 2, 3)));

        let empty_allowlist = EgressPolicy::from_spec("allowlist").unwrap();
        assert!(!empty_allowlist.allows_ipv4(Ipv4Addr::new(1, 1, 1, 1)));

        let none = EgressPolicy::from_spec("none").unwrap();
        assert!(none.denies_all());
        assert!(!none.allows_ipv4(Ipv4Addr::new(1, 1, 1, 1)));

        // Fail-closed malformed specs
        for bad in [
            "",
            "bogus-mode",
            "public-only,",
            "public-only,allow=10.0.0.1/33",
            "public-only,allow=not-an-ip",
            "public-only,unknown=1",
            "allow=10.1.2.0/24",
            "none,allow=1.1.1.1/32",
            "public-only,dns=127.0.0.1",
            "public-only,dns=192.168.1.1",
            "public-only,max-conns=-5",
            "public-only,standard",
        ] {
            assert!(
                EgressPolicy::from_spec(bad).is_err(),
                "expected malformed spec '{bad}' to fail closed"
            );
        }
    }

    #[test]
    fn dns_upstream_selection_prevents_private_resolver_leakage() {
        let pol = EgressPolicy::public_only();
        let host_priv = [
            Ipv4Addr::new(127, 0, 0, 53),
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::new(10, 0, 0, 2),
            Ipv4Addr::new(100, 100, 100, 100),
        ];
        assert_eq!(pol.resolve_dns_upstreams(&host_priv), DEFAULT_PUBLIC_DNS_V4.to_vec());

        let mixed = [Ipv4Addr::new(192, 168, 1, 1), Ipv4Addr::new(9, 9, 9, 9)];
        assert_eq!(
            pol.resolve_dns_upstreams(&mixed),
            vec![Ipv4Addr::new(9, 9, 9, 9)]
        );

        let allow_priv_dns =
            EgressPolicy::from_spec("public-only,allow=10.1.2.0/24,dns=10.1.2.53").unwrap();
        assert_eq!(
            allow_priv_dns.resolve_dns_upstreams(&host_priv),
            vec![Ipv4Addr::new(10, 1, 2, 53)]
        );

        assert!(EgressPolicy::deny_all().resolve_dns_upstreams(&mixed).is_empty());

        // Allowlist must fail closed: never fall back to un-allowlisted public DNS resolvers.
        let al_empty = EgressPolicy::from_spec("allowlist").unwrap();
        assert!(al_empty.resolve_dns_upstreams(&mixed).is_empty());
        let al_narrow = EgressPolicy::from_spec("allowlist,allow=93.184.216.34/32").unwrap();
        assert!(al_narrow.resolve_dns_upstreams(&mixed).is_empty());
        assert!(EgressPolicy::from_spec("allowlist,allow=93.184.216.34/32,dns=1.1.1.1").is_err());
        let al_with_dns =
            EgressPolicy::from_spec("allowlist,allow=93.184.216.34/32,allow=1.1.1.1/32,dns=1.1.1.1")
                .unwrap();
        assert_eq!(
            al_with_dns.resolve_dns_upstreams(&mixed),
            vec![Ipv4Addr::new(1, 1, 1, 1)]
        );
        let al_host_match = EgressPolicy::from_spec("allowlist,allow=9.9.9.9/32").unwrap();
        assert_eq!(
            al_host_match.resolve_dns_upstreams(&mixed),
            vec![Ipv4Addr::new(9, 9, 9, 9)]
        );
    }

    #[test]
    fn dns_reply_filter_blocks_private_a_aaaa_svcb_and_cyclic_pointers() {
        let pol = EgressPolicy::public_only();
        let qname = b"\x04test\x07example\x00";

        let ok_a = build_dns_a_reply(0x1234, qname, Ipv4Addr::new(93, 184, 216, 34));
        assert_eq!(filter_dns_reply(&ok_a, &pol), DnsFilterDecision::Allow);

        for bad_ip in [
            Ipv4Addr::new(169, 254, 169, 254),
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::new(172, 16, 0, 1),
            Ipv4Addr::new(100, 64, 0, 1),
            Ipv4Addr::new(127, 0, 0, 1),
        ] {
            let reply = build_dns_a_reply(0x4321, qname, bad_ip);
            match filter_dns_reply(&reply, &pol) {
                DnsFilterDecision::Refuse(refused) => {
                    assert_eq!(&refused[0..2], &0x4321u16.to_be_bytes());
                    let flags = u16::from_be_bytes([refused[2], refused[3]]);
                    assert_eq!(flags & 0x000f, DNS_RCODE_REFUSED);
                    assert_eq!(u16::from_be_bytes([refused[6], refused[7]]), 0);
                }
                other => panic!("expected REFUSED for {bad_ip}, got {other:?}"),
            }
        }

        let bad_aaaa = build_dns_aaaa_reply(0xbeef, qname, "::ffff:169.254.169.254".parse().unwrap());
        assert!(matches!(
            filter_dns_reply(&bad_aaaa, &pol),
            DnsFilterDecision::Refuse(_)
        ));
        let ok_aaaa = build_dns_aaaa_reply(0xbeef, qname, "2606:4700:4700::1111".parse().unwrap());
        assert_eq!(filter_dns_reply(&ok_aaaa, &pol), DnsFilterDecision::Allow);

        // HTTPS RR carrying private ipv4hint (key 4) must be refused.
        let mut https_pkt = Vec::new();
        https_pkt.extend_from_slice(&0x5555u16.to_be_bytes());
        https_pkt.extend_from_slice(&0x8180u16.to_be_bytes());
        https_pkt.extend_from_slice(&1u16.to_be_bytes());
        https_pkt.extend_from_slice(&1u16.to_be_bytes());
        https_pkt.extend_from_slice(&0u16.to_be_bytes());
        https_pkt.extend_from_slice(&0u16.to_be_bytes());
        https_pkt.extend_from_slice(qname);
        https_pkt.extend_from_slice(&DNS_TYPE_HTTPS.to_be_bytes());
        https_pkt.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        https_pkt.extend_from_slice(&[0xc0, 0x0c]);
        https_pkt.extend_from_slice(&DNS_TYPE_HTTPS.to_be_bytes());
        https_pkt.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        https_pkt.extend_from_slice(&60u32.to_be_bytes());
        // RDATA: prio=1 (2B) + root target (1B) + key=4 (2B) + len=4 (2B) + 10.0.0.1 (4B) = 11B
        let rdata: [u8; 11] = [0, 1, 0, 0, 4, 0, 4, 10, 0, 0, 1];
        https_pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        https_pkt.extend_from_slice(&rdata);
        assert!(matches!(
            filter_dns_reply(&https_pkt, &pol),
            DnsFilterDecision::Refuse(_)
        ));

        // Self-referential DNS compression pointer loop must fail closed without hanging.
        let mut cyclic = vec![0u8; 16];
        cyclic[4..6].copy_from_slice(&1u16.to_be_bytes());
        cyclic[12] = 0xc0;
        cyclic[13] = 0x0c;
        assert!(matches!(
            filter_dns_reply(&cyclic, &pol),
            DnsFilterDecision::Refuse(_)
        ));
    }

    #[test]
    fn conn_rate_limiter_unrestricted_by_default_and_enforces_burst_when_configured() {
        let mut unlimited = ConnRateLimiter::new(0, 0);
        assert!(!unlimited.is_enabled());
        for _ in 0..1000 {
            assert!(unlimited.try_acquire());
        }

        let mut rl = ConnRateLimiter::new(10, 3);
        let t0 = Instant::now();
        assert!(rl.try_acquire_at(t0));
        assert!(rl.try_acquire_at(t0));
        assert!(rl.try_acquire_at(t0));
        assert!(!rl.try_acquire_at(t0));
        assert!(rl.try_acquire_at(t0 + Duration::from_millis(100)));
        assert!(!rl.try_acquire_at(t0 + Duration::from_millis(100)));
    }

    #[test]
    fn internal_cidrs_classify_non_public_and_configured_prefixes() {
        let pol = EgressPolicy::from_spec(
            "public-only,internal=198.51.100.0/24,internal=203.0.113.10,internal=93.184.216.0/24,internal=2606:4700::/32",
        )
        .unwrap();
        assert_eq!(pol.mode, EgressMode::PublicOnly);
        // RFC1918, CGNAT, loopback, link-local are always internal.
        assert!(pol.is_internal_ipv4(Ipv4Addr::new(10, 1, 2, 3)));
        assert!(pol.is_internal_ipv4(Ipv4Addr::new(172, 16, 0, 1)));
        assert!(pol.is_internal_ipv4(Ipv4Addr::new(192, 168, 1, 1)));
        assert!(pol.is_internal_ipv4(Ipv4Addr::new(100, 64, 0, 1)));
        assert!(pol.is_internal_ipv4(Ipv4Addr::new(127, 0, 0, 1)));
        // Configured public prefix is classified as internal (zero-ratable) without bypassing egress mode.
        assert!(pol.is_internal_ipv4(Ipv4Addr::new(93, 184, 216, 34)));
        assert!(!pol.is_internal_ipv4(Ipv4Addr::new(1, 1, 1, 1)));
        assert!(!pol.is_internal_ipv4(Ipv4Addr::new(8, 8, 8, 8)));
        // IPv6 internal CIDR and ULA classification.
        assert!(pol.is_internal_ipv6("2606:4700::1".parse().unwrap()));
        assert!(pol.is_internal_ipv6("fd00::1".parse().unwrap()));
        assert!(!pol.is_internal_ipv6("2001:4860:4860::8888".parse().unwrap()));

        // internal= is also permitted alongside mode=none and rejected when malformed.
        let none_pol = EgressPolicy::from_spec("none,internal=93.184.216.0/24").unwrap();
        assert!(none_pol.denies_all());
        assert!(none_pol.is_internal_ipv4(Ipv4Addr::new(93, 184, 216, 34)));
        assert!(EgressPolicy::from_spec("public-only,internal=").is_err());
        assert!(EgressPolicy::from_spec("public-only,internal=10.0.0.1/33").is_err());
        assert!(EgressPolicy::from_spec("public-only,internal=not-an-ip").is_err());
    }

    #[test]
    fn hardened_isolation_rejects_standard_and_ssrf_private_allow_cidrs() {
        // Hardened isolation defaults to PublicOnly when no spec is provided.
        let def_hard = EgressPolicy::from_cli_and_env(None, None, false, false, true).unwrap();
        assert_eq!(def_hard.mode, EgressMode::PublicOnly);
        let def_env = EgressPolicy::from_cli_and_env(None, None, true, false, false).unwrap();
        assert_eq!(def_env.mode, EgressMode::PublicOnly);

        // Standard mode aliases fail closed under hardened isolation via CLI or env.
        for std_spec in ["standard", "default", "unrestricted"] {
            assert!(
                EgressPolicy::from_cli_and_env(Some(std_spec), None, false, false, true).is_err(),
                "expected hardened CLI spec '{std_spec}' to fail closed"
            );
            assert!(
                EgressPolicy::from_cli_and_env(None, Some(std_spec), false, false, true).is_err(),
                "expected hardened env spec '{std_spec}' to fail closed"
            );
            assert!(
                EgressPolicy::from_cli_and_env(Some(std_spec), None, true, false, false).is_err(),
                "expected env_strict with CLI '{std_spec}' to fail closed"
            );
            // Non-hardened isolation still allows standard mode.
            let ok = EgressPolicy::from_cli_and_env(Some(std_spec), None, false, false, false)
                .unwrap();
            assert_eq!(ok.mode, EgressMode::Standard);
        }

        // SSRF private/RFC1918/CGNAT/loopback/IMDS/ULA/Teredo/supernet allow= CIDRs fail closed
        // under hardened isolation unless explicitly authorized via internal= (and always-forbidden
        // ranges fail closed even when internal= is also supplied).
        for private_spec in [
            "public-only,allow=10.0.0.0/8",
            "public-only,allow=10.50.0.0/16",
            "public-only,allow=172.16.0.0/12",
            "public-only,allow=192.168.1.0/24",
            "public-only,allow=100.64.0.0/10",
            "public-only,allow=198.18.0.0/15",
            "public-only,allow=198.51.100.0/24",
            "public-only,allow=203.0.113.0/24",
            "allowlist,allow=8.0.0.0/5",
            "allowlist,allow=172.0.0.0/11",
            "allowlist,allow=100.0.0.0/8",
            "allowlist,allow=169.0.0.0/8",
            "allowlist,allow=192.0.0.0/8",
            "allowlist,allow=0.0.0.0/0",
            "public-only,allow=127.0.0.1/32",
            "public-only,allow=169.254.169.254/32",
            "public-only,allow=10.0.2.0/24",
            "public-only,allow=::ffff:10.50.0.0/112",
            "public-only,allow=::ffff:169.254.169.254/128",
            "public-only,allow=fc00::/7",
            "public-only,allow=fd00:abcd::/32",
            "public-only,allow=fe80::/10",
            "public-only,allow=::1/128",
            "allowlist,allow=::/0",
            "public-only,allow=64:ff9b::10.50.0.0/112",
            "public-only,allow=64:ff9b::169.254.169.254/128",
            "public-only,allow=64:ff9b::/96",
            "public-only,allow=2002:0a32::/32",
            "public-only,allow=2002:a9fe:a9fe::/48",
            "public-only,allow=2002::/16",
            "public-only,allow=2001:0000::/32",
            "public-only,allow=2001:db8::/32",
            "public-only,allow=5f00::/16",
            // Partial internal= coverage does not authorize a broader allow= CIDR.
            "public-only,allow=10.50.0.0/16,internal=10.50.1.0/24",
            "public-only,allow=172.0.0.0/11,internal=172.16.0.0/12",
            // Always-forbidden ranges remain rejected even if also listed in internal=.
            "public-only,allow=127.0.0.1/32,internal=127.0.0.0/8",
            "public-only,allow=169.254.169.254/32,internal=169.254.0.0/16",
            "public-only,allow=10.0.2.0/24,internal=10.0.2.0/24",
            "public-only,allow=10.0.0.0/8,internal=10.0.0.0/8",
            "allowlist,allow=0.0.0.0/0,internal=0.0.0.0/0",
            "public-only,allow=::1/128,internal=::/96",
            "public-only,allow=fe80::/10,internal=fe80::/10",
            "public-only,allow=64:ff9b::169.254.169.254/128,internal=64:ff9b::/96",
            "public-only,allow=2002:a9fe:a9fe::/48,internal=2002:a9fe:a9fe::/48",
            "public-only,allow=2001:0000::5601:5601/128,internal=2001:0000::5601:5601/128",
        ] {
            assert!(
                EgressPolicy::from_cli_and_env(Some(private_spec), None, false, false, true)
                    .is_err(),
                "expected hardened isolation to reject '{private_spec}'"
            );
            assert!(
                EgressPolicy::from_cli_and_env(None, Some(private_spec), false, false, true)
                    .is_err(),
                "expected hardened isolation env to reject '{private_spec}'"
            );
        }

        // Pure public allow= CIDRs and explicitly internal-authorized non-forbidden private CIDRs pass.
        for ok_spec in [
            "public-only",
            "none",
            "allowlist",
            "allowlist,allow=1.1.1.1/32,allow=93.184.216.0/24",
            "allowlist,allow=2606:4700:4700::/48,allow=2001:4860:4860::8888/128",
            "allowlist,allow=64:ff9b::93.184.216.0/120",
            "allowlist,allow=2002:5db8:d822::/48",
            "public-only,allow=10.50.0.0/16,internal=10.50.0.0/16",
            "allowlist,allow=10.50.1.0/24,internal=10.50.0.0/16",
            "public-only,allow=::ffff:10.50.0.0/112,internal=10.50.0.0/16",
            "public-only,allow=fd00:abcd::/32,internal=fd00:abcd::/32",
            "public-only,allow=100.64.1.0/24,internal=100.64.0.0/16",
            "public-only,allow=64:ff9b::10.50.0.0/112,internal=64:ff9b::10.50.0.0/112",
        ] {
            let pol = EgressPolicy::from_cli_and_env(Some(ok_spec), None, false, false, true)
                .unwrap_or_else(|e| panic!("expected hardened isolation to allow '{ok_spec}': {e}"));
            assert!(pol.validate_for_hardened_isolation().is_ok());
        }

        // Verify /32 and /128 CIDR overlap predicates agree with per-IP helpers on boundaries.
        for ip in [
            Ipv4Addr::new(0, 0, 0, 1),
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(10, 0, 2, 2),
            Ipv4Addr::new(10, 50, 0, 1),
            Ipv4Addr::new(100, 63, 255, 255),
            Ipv4Addr::new(100, 64, 0, 1),
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(169, 254, 169, 254),
            Ipv4Addr::new(172, 16, 0, 1),
            Ipv4Addr::new(172, 32, 0, 1),
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::new(198, 18, 0, 1),
            Ipv4Addr::new(224, 0, 0, 1),
            Ipv4Addr::new(240, 0, 0, 1),
        ] {
            let c = CidrV4::new(ip, 32).unwrap();
            assert_eq!(
                cidr_overlaps_always_forbidden_v4(c),
                is_always_forbidden_v4(ip),
                "always-forbidden mismatch for {ip}"
            );
            assert_eq!(
                cidr_overlaps_private_or_reserved_v4(c),
                is_private_or_reserved_v4(ip),
                "private-or-reserved mismatch for {ip}"
            );
        }

        for s in [
            "::",
            "::1",
            "fe80::1",
            "ff02::1",
            "fc00::1",
            "fd12::1",
            "::ffff:10.50.0.1",
            "::ffff:169.254.169.254",
            "::ffff:1.1.1.1",
            "64:ff9b::10.50.0.1",
            "64:ff9b::169.254.169.254",
            "64:ff9b::93.184.216.34",
            "2002:0a32:0001::1",
            "2002:a9fe:a9fe::1",
            "2002:5db8:d822::1",
            "2001:0000::5601:5601",
            "2001:0000::feff:ffff",
            "2001:db8::1",
            "2001:4860:4860::8888",
            "2606:4700:4700::1111",
        ] {
            let ip: Ipv6Addr = s.parse().unwrap();
            let c = CidrV6::new(ip, 128).unwrap();
            assert_eq!(
                cidr_overlaps_always_forbidden_v6(c),
                is_always_forbidden_v6(ip),
                "always-forbidden v6 mismatch for {ip}"
            );
            assert_eq!(
                cidr_overlaps_private_or_reserved_v6(c),
                is_private_or_reserved_v6(ip),
                "private-or-reserved v6 mismatch for {ip}"
            );
        }
    }
}
