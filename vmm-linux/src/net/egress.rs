use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use super::GATEWAY_IP;

pub const DEFAULT_PUBLIC_DNS_V4: [Ipv4Addr; 2] =
    [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)];

const MAX_ALLOW_CIDRS: usize = 4096;
const MAX_ALLOW_DOMAINS: usize = 4096;
const MAX_DENY_PORTS: usize = 1024;
const MAX_DNS_OVERRIDES: usize = 16;
const MAX_DNS_QUESTIONS: u16 = 64;
const MAX_DNS_RECORDS: usize = 1024;
const MAX_DNS_POINTER_JUMPS: usize = 64;
const MAX_DNS_NAME_LABELS: usize = 128;
const MAX_DNS_NAME_LEN: usize = 255;
const MAX_DOMAIN_TEXT_LEN: usize = 253;
const MAX_CNAME_HOPS: usize = 16;

pub const MAX_DOMAIN_IP_CACHE_ENTRIES: usize = 4096;
const MAX_DOMAINS_PER_IP: usize = 64;
pub const MIN_DNS_CACHE_TTL_SECS: u32 = 10;
pub const MAX_DNS_CACHE_TTL_SECS: u32 = 3600;
pub const MAX_L7_INSPECT_BYTES: usize = 16 * 1024;

const DNS_CLASS_IN: u16 = 1;
const DNS_TYPE_A: u16 = 1;
const DNS_TYPE_NS: u16 = 2;
const DNS_TYPE_MD: u16 = 3;
const DNS_TYPE_MF: u16 = 4;
const DNS_TYPE_CNAME: u16 = 5;
const DNS_TYPE_SOA: u16 = 6;
const DNS_TYPE_MB: u16 = 7;
const DNS_TYPE_MG: u16 = 8;
const DNS_TYPE_MR: u16 = 9;
const DNS_TYPE_PTR: u16 = 12;
const DNS_TYPE_MINFO: u16 = 14;
const DNS_TYPE_MX: u16 = 15;
const DNS_TYPE_TXT: u16 = 16;
const DNS_TYPE_RP: u16 = 17;
const DNS_TYPE_AFSDB: u16 = 18;
const DNS_TYPE_RT: u16 = 21;
const DNS_TYPE_AAAA: u16 = 28;
const DNS_TYPE_SRV: u16 = 33;
const DNS_TYPE_OPT: u16 = 41;
const DNS_TYPE_SVCB: u16 = 64;
const DNS_TYPE_HTTPS: u16 = 65;
const DNS_TYPE_CAA: u16 = 257;

/// Default outbound public destination ports denied under hardened (`tenant`/`strict`) isolation:
/// SMTP (25, 465, 587), NTP (123), NetBIOS/RPC (135..=139), BGP (179), SMB (445),
/// SSDP (1900), and memcached (11211).
pub const DEFAULT_HARDENED_DENY_PORTS: &[u16] = &[
    25, 123, 135, 136, 137, 138, 139, 179, 445, 465, 587, 1900, 11211,
];
const DNS_SVCPARAM_MANDATORY: u16 = 0;
const DNS_SVCPARAM_IPV4HINT: u16 = 4;
const DNS_SVCPARAM_ECH: u16 = 5;
const DNS_SVCPARAM_IPV6HINT: u16 = 6;
const DNS_RCODE_REFUSED: u16 = 5;

const TLS_CONTENT_TYPE_HANDSHAKE: u8 = 0x16;
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const TLS_EXT_SERVER_NAME: u16 = 0x0000;
const TLS_EXT_ECH: u16 = 0xfe0d;
const TLS_MAX_RECORD_PAYLOAD: usize = 16384;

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
        // 100.100.100.200/32 (cloud metadata service)
        || (o[0] == 100 && o[1] == 100 && o[2] == 100 && o[3] == 200)
        // 168.63.129.16/32 (Azure platform wireserver)
        || (o[0] == 168 && o[1] == 63 && o[2] == 129 && o[3] == 16)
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
        // fd00:ec2::254/128 (AWS EC2 IPv6 IMDS)
        || (s[0] == 0xfd00
            && s[1] == 0x0ec2
            && s[2] == 0
            && s[3] == 0
            && s[4] == 0
            && s[5] == 0
            && s[6] == 0
            && s[7] == 0x0254)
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

const ALWAYS_FORBIDDEN_CIDRS_V4: [CidrV4; 7] = [
    CidrV4::from_octets_unchecked(0, 0, 0, 0, 8),
    CidrV4::from_octets_unchecked(127, 0, 0, 0, 8),
    CidrV4::from_octets_unchecked(169, 254, 0, 0, 16),
    CidrV4::from_octets_unchecked(100, 100, 100, 200, 32),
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

const ALWAYS_FORBIDDEN_CIDRS_V6: [CidrV6; 5] = [
    CidrV6::from_segments_unchecked([0, 0, 0, 0, 0, 0, 0, 0], 96),
    CidrV6::from_segments_unchecked([0, 0, 0, 0, 0xffff, 0, 0, 0], 96),
    CidrV6::from_segments_unchecked([0xfe80, 0, 0, 0, 0, 0, 0, 0], 10),
    CidrV6::from_segments_unchecked([0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254], 128),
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

/// Reversed-label suffix trie for fast O(labels) exact and `*.` wildcard FQDN matching.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct DomainTrieNode {
    children: BTreeMap<String, DomainTrieNode>,
    exact: bool,
    wildcard: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DomainTrie {
    root: DomainTrieNode,
    pattern_count: usize,
}

/// Validates and normalizes an RFC 1035 hostname (no wildcards) into lowercase ASCII
/// without a trailing root dot. Rejects IP literals, empty labels, control characters,
/// invalid label characters, leading/trailing hyphens, and all-numeric TLDs.
pub fn normalize_fqdn(raw: &str) -> Option<String> {
    if raw.is_empty() || !raw.is_ascii() {
        return None;
    }
    if raw.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) {
        return None;
    }
    let stripped = raw.strip_suffix('.').unwrap_or(raw);
    if stripped.is_empty() || stripped.len() > MAX_DOMAIN_TEXT_LEN {
        return None;
    }
    if stripped.parse::<IpAddr>().is_ok() {
        return None;
    }

    let mut out = String::with_capacity(stripped.len());
    let mut label_count = 0usize;
    let mut last_all_digits = false;

    for (idx, label) in stripped.split('.').enumerate() {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return None;
        }
        let mut all_digits = true;
        if idx > 0 {
            out.push('.');
        }
        for &b in bytes {
            let lower = b.to_ascii_lowercase();
            if !(lower.is_ascii_lowercase() || lower.is_ascii_digit() || lower == b'-') {
                return None;
            }
            if !lower.is_ascii_digit() {
                all_digits = false;
            }
            out.push(lower as char);
        }
        label_count += 1;
        last_all_digits = all_digits;
    }

    if label_count < 2 || last_all_digits {
        return None;
    }
    Some(out)
}

/// Validates an `allow-domain=` pattern (`example.com` or `*.example.com`) and returns
/// `(base_domain_lowercase, is_wildcard)`.
fn parse_domain_pattern(raw: &str) -> Result<(String, bool), String> {
    if raw.is_empty() || !raw.is_ascii() {
        return Err(format!("invalid allow-domain pattern '{raw}'"));
    }
    if raw
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(format!("invalid control or whitespace char in allow-domain '{raw}'"));
    }
    let (base, wildcard) = if let Some(rest) = raw.strip_prefix("*.") {
        (rest, true)
    } else if raw.contains('*') {
        return Err(format!(
            "invalid wildcard placement in allow-domain '{raw}' (only leading '*.' is supported)"
        ));
    } else {
        (raw, false)
    };
    if base.contains('*') {
        return Err(format!(
            "invalid multiple wildcards in allow-domain '{raw}'"
        ));
    }
    let normalized = normalize_fqdn(base)
        .ok_or_else(|| format!("invalid allow-domain pattern '{raw}'"))?;
    if wildcard && normalized.len() + 2 > MAX_DOMAIN_TEXT_LEN {
        return Err(format!(
            "wildcard allow-domain '{raw}' exceeds maximum FQDN length"
        ));
    }
    Ok((normalized, wildcard))
}

impl DomainTrie {
    pub fn is_empty(&self) -> bool {
        self.pattern_count == 0
    }

    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.pattern_count
    }

    pub fn insert_pattern(&mut self, pattern: &str) -> Result<(), String> {
        if self.pattern_count >= MAX_ALLOW_DOMAINS {
            return Err(format!(
                "egress policy exceeds maximum of {MAX_ALLOW_DOMAINS} allow-domain patterns"
            ));
        }
        let (base, wildcard) = parse_domain_pattern(pattern)?;
        let mut node = &mut self.root;
        for label in base.rsplit('.') {
            node = node.children.entry(label.to_string()).or_default();
        }
        let added = if wildcard {
            let prev = node.wildcard;
            node.wildcard = true;
            !prev
        } else {
            let prev = node.exact;
            node.exact = true;
            !prev
        };
        if added {
            self.pattern_count += 1;
        }
        Ok(())
    }

    /// Returns true if `host` is a valid RFC 1035 FQDN matching an exact or `*.` wildcard entry.
    pub fn matches(&self, host: &str) -> bool {
        if self.pattern_count == 0 {
            return false;
        }
        if host.is_empty() || !host.is_ascii() {
            return false;
        }
        let stripped = host.strip_suffix('.').unwrap_or(host);
        if stripped.is_empty() || stripped.len() > MAX_DOMAIN_TEXT_LEN {
            return false;
        }
        let mut stack_buf = [0u8; MAX_DOMAIN_TEXT_LEN];
        let mut label_count = 0usize;
        let mut label_start = 0usize;
        let mut last_all_digits = true;
        let bytes = stripped.as_bytes();
        for (i, &b) in bytes.iter().enumerate() {
            if b == b'.' {
                let llen = i - label_start;
                if llen == 0 || llen > 63 {
                    return false;
                }
                if bytes[label_start] == b'-' || bytes[i - 1] == b'-' {
                    return false;
                }
                stack_buf[i] = b'.';
                label_count += 1;
                label_start = i + 1;
                last_all_digits = true;
            } else {
                let lower = b.to_ascii_lowercase();
                if !(lower.is_ascii_lowercase() || lower.is_ascii_digit() || lower == b'-') {
                    return false;
                }
                if !lower.is_ascii_digit() {
                    last_all_digits = false;
                }
                stack_buf[i] = lower;
            }
        }
        let last_len = bytes.len() - label_start;
        if last_len == 0 || last_len > 63 {
            return false;
        }
        if bytes[label_start] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return false;
        }
        label_count += 1;
        if label_count < 2 || last_all_digits {
            return false;
        }
        // SAFETY: every byte copied into stack_buf[..bytes.len()] is validated ASCII.
        let norm = unsafe { std::str::from_utf8_unchecked(&stack_buf[..bytes.len()]) };
        let mut node = &self.root;
        let mut rev = norm.rsplit('.').peekable();
        while let Some(label) = rev.next() {
            let Some(child) = node.children.get(label) else {
                return false;
            };
            node = child;
            if node.wildcard && rev.peek().is_some() {
                return true;
            }
        }
        node.exact
    }
}

/// Enumerates all non-unspecified IPv4 addresses assigned to local host network interfaces
/// via `getifaddrs(3)` on Linux, returning `Err(errno)` when enumeration fails (for example
/// `EAFNOSUPPORT` when `AF_NETLINK` is blocked by sandbox policy).
#[cfg(target_os = "linux")]
pub fn try_enumerate_host_local_ipv4s() -> Result<Vec<Ipv4Addr>, i32> {
    let mut out = Vec::new();
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut ifap) } != 0 {
        let errno = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO);
        return Err(errno);
    }
    let mut cur = ifap;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        if !ifa.ifa_addr.is_null() {
            let family = unsafe { (*ifa.ifa_addr).sa_family as libc::c_int };
            if family == libc::AF_INET {
                let sin =
                    unsafe { std::ptr::read_unaligned(ifa.ifa_addr.cast::<libc::sockaddr_in>()) };
                let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
                if !ip.is_unspecified() && !out.contains(&ip) {
                    out.push(ip);
                }
            }
        }
        cur = ifa.ifa_next;
    }
    if !ifap.is_null() {
        unsafe { libc::freeifaddrs(ifap) };
    }
    Ok(out)
}

/// Best-effort helper returning enumerated local host IPv4 addresses on Linux.
#[cfg(target_os = "linux")]
#[allow(dead_code)]
pub fn enumerate_host_local_ipv4s() -> Vec<Ipv4Addr> {
    try_enumerate_host_local_ipv4s().unwrap_or_default()
}

/// Fail-closed outbound egress policy for guest networking.
///
/// Connection, bandwidth, and byte ceilings default to `0` (unrestricted) so self-hosted OSS
/// data-plane throughput is never artificially throttled unless configured by policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressPolicy {
    pub mode: EgressMode,
    pub allow_v4: Vec<CidrV4>,
    pub allow_v6: Vec<CidrV6>,
    /// Host local interface IPv4 addresses denied as `/32` entries in non-standard modes so
    /// guests cannot reach host services bound to the host's public IP via the local routing table.
    pub blocked_host_v4: Vec<CidrV4>,
    /// Compiled exact and `*.` wildcard domain allowlist patterns.
    pub allow_domains: DomainTrie,
    /// Optional CIDRs classified as zero-ratable internal traffic for network metering
    /// (in addition to all private/RFC1918/reserved ranges) and used to explicitly authorize
    /// non-forbidden private `allow=` CIDRs under hardened (`tenant`/`strict`) isolation.
    /// Never grants outbound access by itself without a matching `allow=` rule.
    pub internal_v4: Vec<CidrV4>,
    pub internal_v6: Vec<CidrV6>,
    pub dns_overrides: Vec<Ipv4Addr>,
    /// Outbound destination ports denied on public egress (exempts internal and agent loopback).
    pub deny_ports: BTreeSet<u16>,
    /// Maximum concurrent outbound connections (TCP + UDP). `0` = unlimited.
    pub max_active_conns: usize,
    /// Maximum new outbound connections per second. `0` = unlimited.
    pub max_conn_rate_per_sec: u32,
    /// Burst capacity for new outbound connections. `0` = auto (`max_conn_rate_per_sec`).
    pub max_conn_burst: u32,
    /// Maximum public outbound throughput in bits/sec (250 ms burst). `0` = unlimited.
    pub max_egress_bps: u64,
    /// Maximum public inbound throughput in bits/sec (250 ms burst). `0` = unlimited.
    pub max_ingress_bps: u64,
    /// Hard cumulative outbound public byte ceiling. `0` = unlimited.
    pub max_egress_bytes: u64,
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
            blocked_host_v4: Vec::new(),
            allow_domains: DomainTrie::default(),
            internal_v4: Vec::new(),
            internal_v6: Vec::new(),
            dns_overrides: Vec::new(),
            deny_ports: BTreeSet::new(),
            max_active_conns: 0,
            max_conn_rate_per_sec: 0,
            max_conn_burst: 0,
            max_egress_bps: 0,
            max_ingress_bps: 0,
            max_egress_bytes: 0,
        }
    }

    pub fn public_only() -> Self {
        let mut pol = Self {
            mode: EgressMode::PublicOnly,
            ..Self::standard()
        };
        pol.populate_host_local_ipv4s();
        pol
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
    /// - `allow-domain=<fqdn|*.fqdn>` (DNS + TLS SNI + HTTP Host allowlist pattern; repeatable)
    /// - `internal=<ip>[/<prefix>]` (IPv4 or IPv6 CIDR classified as internal for metering; repeatable)
    /// - `dns=<ipv4>` (explicit upstream DNS resolver override; repeatable)
    /// - `deny-port=<port>` (deny outbound public destination port; repeatable)
    /// - `deny-ports=<port1;port2;...>` (deny list delimited by `;`, `+`, or `:`)
    /// - `max-conns=<N>` (concurrent outbound TCP+UDP ceiling; 0 = unlimited)
    /// - `max-conn-rate=<N>` (new outbound connections/sec; 0 = unlimited)
    /// - `max-conn-burst=<N>` (burst size for rate limiter; 0 = default to rate)
    /// - `max-egress-bps=<bits_per_sec>` (public egress bandwidth ceiling in bits/sec; 0 = unlimited)
    /// - `max-ingress-bps=<bits_per_sec>` (public ingress bandwidth ceiling in bits/sec; 0 = unlimited)
    /// - `max-egress-bytes=<bytes>` (hard cumulative public egress byte ceiling; 0 = unlimited)
    pub fn from_spec(spec: &str) -> Result<Self, String> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Err("empty egress policy spec".to_string());
        }
        let mut mode: Option<EgressMode> = None;
        let mut allow_v4: Vec<CidrV4> = Vec::new();
        let mut allow_v6: Vec<CidrV6> = Vec::new();
        let mut allow_domains = DomainTrie::default();
        let mut internal_v4: Vec<CidrV4> = Vec::new();
        let mut internal_v6: Vec<CidrV6> = Vec::new();
        let mut dns_overrides: Vec<Ipv4Addr> = Vec::new();
        let mut deny_ports: BTreeSet<u16> = BTreeSet::new();
        let mut max_active_conns = 0usize;
        let mut max_conn_rate_per_sec = 0u32;
        let mut max_conn_burst = 0u32;
        let mut max_egress_bps = 0u64;
        let mut max_ingress_bps = 0u64;
        let mut max_egress_bytes = 0u64;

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
                    "allow-domain" => {
                        allow_domains.insert_pattern(val)?;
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
                    "deny-port" => {
                        let port = parse_strict_port(val, "deny-port")?;
                        if deny_ports.len() >= MAX_DENY_PORTS && !deny_ports.contains(&port) {
                            return Err(format!(
                                "egress policy exceeds maximum of {MAX_DENY_PORTS} denied ports"
                            ));
                        }
                        deny_ports.insert(port);
                    }
                    "deny-ports" => {
                        for part in val.split([';', '+', ':']) {
                            let port = parse_strict_port(part.trim(), "deny-ports")?;
                            if deny_ports.len() >= MAX_DENY_PORTS && !deny_ports.contains(&port) {
                                return Err(format!(
                                    "egress policy exceeds maximum of {MAX_DENY_PORTS} denied ports"
                                ));
                            }
                            deny_ports.insert(port);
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
                    "max-egress-bps" => {
                        max_egress_bps = parse_strict_u64(val, "max-egress-bps")?;
                    }
                    "max-ingress-bps" => {
                        max_ingress_bps = parse_strict_u64(val, "max-ingress-bps")?;
                    }
                    "max-egress-bytes" => {
                        max_egress_bytes = parse_strict_u64(val, "max-egress-bytes")?;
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
            && (!allow_v4.is_empty()
                || !allow_v6.is_empty()
                || !allow_domains.is_empty()
                || !dns_overrides.is_empty())
        {
            return Err(
                "egress policy mode 'none' cannot be combined with allow=, allow-domain=, or dns= overrides"
                    .to_string(),
            );
        }

        // Validate dns overrides strictly against mode rules so Allowlist cannot exfiltrate
        // DNS queries to un-allowlisted resolvers and PublicOnly cannot leak to private DNS.
        // When allow-domain= is configured, outgoing DNS queries are QNAME-filtered so public
        // DNS overrides are permitted without opening raw IP access to the resolver.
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
                    let permitted = allow_v4.iter().any(|c| c.contains(dns_ip))
                        || (!allow_domains.is_empty() && !is_private_or_reserved_v4(dns_ip));
                    if !permitted {
                        return Err(format!(
                            "dns resolver '{dns_ip}' must be matched by an explicit allow= CIDR in Allowlist mode"
                        ));
                    }
                }
            }
            EgressMode::Standard | EgressMode::None => {}
        }

        let mut pol = Self {
            mode,
            allow_v4,
            allow_v6,
            blocked_host_v4: Vec::new(),
            allow_domains,
            internal_v4,
            internal_v6,
            dns_overrides,
            deny_ports,
            max_active_conns,
            max_conn_rate_per_sec,
            max_conn_burst,
            max_egress_bps,
            max_ingress_bps,
            max_egress_bytes,
        };
        if pol.mode != EgressMode::Standard {
            pol.populate_host_local_ipv4s();
        }
        pol.validate_dns_overrides()?;
        Ok(pol)
    }

    /// Re-validates `dns_overrides` against mode rules, always-forbidden ranges, and the
    /// populated `blocked_host_v4` set.
    pub fn validate_dns_overrides(&self) -> Result<(), String> {
        match self.mode {
            EgressMode::PublicOnly => {
                for &dns_ip in &self.dns_overrides {
                    if is_always_forbidden_v4(dns_ip)
                        || dns_ip == GATEWAY_IP
                        || self.is_blocked_host_v4(dns_ip)
                    {
                        return Err(format!(
                            "dns resolver '{dns_ip}' targets a forbidden or host-local address in PublicOnly mode"
                        ));
                    }
                    if is_private_or_reserved_v4(dns_ip)
                        && !self.allow_v4.iter().any(|c| c.contains(dns_ip))
                    {
                        return Err(format!(
                            "private dns resolver '{dns_ip}' requires an explicit allow= CIDR in PublicOnly mode"
                        ));
                    }
                }
            }
            EgressMode::Allowlist => {
                for &dns_ip in &self.dns_overrides {
                    if is_always_forbidden_v4(dns_ip)
                        || dns_ip == GATEWAY_IP
                        || self.is_blocked_host_v4(dns_ip)
                    {
                        return Err(format!(
                            "dns resolver '{dns_ip}' targets a forbidden or host-local address in Allowlist mode"
                        ));
                    }
                    let permitted = self.allow_v4.iter().any(|c| c.contains(dns_ip))
                        || (!self.allow_domains.is_empty() && !is_private_or_reserved_v4(dns_ip));
                    if !permitted {
                        return Err(format!(
                            "dns resolver '{dns_ip}' must be matched by an explicit allow= CIDR in Allowlist mode"
                        ));
                    }
                }
            }
            EgressMode::Standard | EgressMode::None => {}
        }
        Ok(())
    }

    /// Adds the default abuse ports denied under hardened (`tenant`/`strict`) isolation.
    pub fn apply_default_hardened_deny_ports(&mut self) {
        if self.mode != EgressMode::None {
            self.deny_ports
                .extend(DEFAULT_HARDENED_DENY_PORTS.iter().copied());
        }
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

    /// Resolves effective policy from explicit CLI/env inputs, `--restrict` flag, strict
    /// isolation mode, and operator-supplied `--block-host-ipv4` addresses. Always fails closed
    /// on malformed specs, host-IP enumeration failure without explicit addresses under hardened
    /// isolation, or `dns=` overrides pointing to blocked host IPv4s.
    pub fn from_cli_and_env_with_blocked_hosts(
        cli_spec: Option<&str>,
        env_spec: Option<&str>,
        env_strict: bool,
        restrict: bool,
        strict_isolation: bool,
        explicit_blocked_host_v4: &[Ipv4Addr],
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
            let mut pol = Self::deny_all();
            for &ip in explicit_blocked_host_v4 {
                pol.add_blocked_host_ipv4(ip);
            }
            return Ok(pol);
        }
        let mut pol = if let Some(spec) = cli_spec.filter(|s| !s.trim().is_empty()) {
            Self::from_spec(spec)?
        } else if let Some(spec) = env_spec.map(str::trim).filter(|s| !s.is_empty()) {
            Self::from_spec(spec)?
        } else if hardened {
            Self::public_only()
        } else {
            Self::standard()
        };
        if pol.mode != EgressMode::Standard {
            pol.populate_host_local_ipv4s_checked(explicit_blocked_host_v4, hardened)?;
            pol.validate_dns_overrides()?;
        } else {
            for &ip in explicit_blocked_host_v4 {
                pol.add_blocked_host_ipv4(ip);
            }
        }
        if hardened {
            pol.validate_for_hardened_isolation()?;
            pol.apply_default_hardened_deny_ports();
        }
        Ok(pol)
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
        Self::from_cli_and_env_with_blocked_hosts(
            cli_spec,
            env_spec,
            env_strict,
            restrict,
            strict_isolation,
            &[],
        )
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
    pub fn has_domain_allowlist(&self) -> bool {
        !self.allow_domains.is_empty()
    }

    #[inline]
    pub fn matches_allow_domain(&self, host: &str) -> bool {
        self.allow_domains.matches(host)
    }

    #[inline]
    pub fn is_port_denied(&self, port: u16) -> bool {
        self.deny_ports.contains(&port)
    }

    #[inline]
    pub fn filters_dns_replies(&self) -> bool {
        matches!(self.mode, EgressMode::PublicOnly | EgressMode::Allowlist)
            || !self.allow_domains.is_empty()
    }

    #[inline]
    pub fn is_blocked_host_v4(&self, ip: Ipv4Addr) -> bool {
        self.blocked_host_v4.iter().any(|c| c.contains(ip))
    }

    /// Adds a single host-local IPv4 address as a blocked `/32` CIDR.
    pub fn add_blocked_host_ipv4(&mut self, ip: Ipv4Addr) {
        if ip.is_unspecified() {
            return;
        }
        if let Ok(cidr) = CidrV4::new(ip, 32) {
            if !self.blocked_host_v4.contains(&cidr) {
                self.blocked_host_v4.push(cidr);
            }
        }
    }

    /// Returns this policy with additional host-local IPv4 addresses blocked as `/32` CIDRs.
    #[allow(dead_code)]
    pub fn with_blocked_host_ipv4s<I: IntoIterator<Item = Ipv4Addr>>(mut self, ips: I) -> Self {
        for ip in ips {
            self.add_blocked_host_ipv4(ip);
        }
        self
    }

    /// Populates `blocked_host_v4` with operator-supplied addresses and local interface probe
    /// results. Under hardened isolation in active egress modes (`PublicOnly`/`Allowlist`),
    /// fails closed if enumeration fails AND no explicit non-unspecified host IPv4 was supplied.
    pub fn populate_host_local_ipv4s_with_probe<F>(
        &mut self,
        explicit_blocked: &[Ipv4Addr],
        hardened: bool,
        probe: F,
    ) -> Result<(), String>
    where
        F: FnOnce() -> Result<Vec<Ipv4Addr>, i32>,
    {
        for &ip in explicit_blocked {
            self.add_blocked_host_ipv4(ip);
        }
        if matches!(self.mode, EgressMode::PublicOnly | EgressMode::Allowlist) {
            match probe() {
                Ok(ips) => {
                    for ip in ips {
                        self.add_blocked_host_ipv4(ip);
                    }
                }
                Err(errno) => {
                    if hardened && self.blocked_host_v4.is_empty() {
                        return Err(format!(
                            "failed to enumerate host local IPv4 addresses via getifaddrs (errno={errno}) and no --block-host-ipv4 entries were provided"
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    /// Populates `blocked_host_v4` from `explicit_blocked` and Linux `getifaddrs(3)`.
    /// Fails closed under hardened isolation when `getifaddrs(3)` fails and `blocked_host_v4`
    /// remains empty.
    pub fn populate_host_local_ipv4s_checked(
        &mut self,
        explicit_blocked: &[Ipv4Addr],
        hardened: bool,
    ) -> Result<(), String> {
        #[cfg(target_os = "linux")]
        {
            self.populate_host_local_ipv4s_with_probe(
                explicit_blocked,
                hardened,
                try_enumerate_host_local_ipv4s,
            )
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = hardened;
            for &ip in explicit_blocked {
                self.add_blocked_host_ipv4(ip);
            }
            Ok(())
        }
    }

    /// Populates `blocked_host_v4` with all local host interface IPv4 addresses on Linux when
    /// running in non-standard (`public-only`, `allowlist`, or `none`) egress modes.
    pub fn populate_host_local_ipv4s(&mut self) {
        #[cfg(target_os = "linux")]
        if self.mode != EgressMode::Standard {
            if let Ok(ips) = try_enumerate_host_local_ipv4s() {
                for ip in ips {
                    self.add_blocked_host_ipv4(ip);
                }
            }
        }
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

    /// Returns true if an outbound IPv4 connection/datagram to `ip` is permitted directly
    /// (without requiring `allow-domain=` DNS + L7 SNI/Host verification).
    pub fn allows_direct_ipv4(&self, ip: Ipv4Addr) -> bool {
        if self.mode == EgressMode::None || is_always_forbidden_v4(ip) || self.is_blocked_host_v4(ip) {
            return false;
        }
        if !self.allow_domains.is_empty() {
            return self.matches_allow_v4(ip);
        }
        match self.mode {
            EgressMode::Standard => true,
            EgressMode::PublicOnly => !is_private_or_reserved_v4(ip) || self.matches_allow_v4(ip),
            EgressMode::Allowlist => self.matches_allow_v4(ip),
            EgressMode::None => false,
        }
    }

    /// Returns true if an outbound IPv4 connection/datagram to `ip` is permitted directly.
    pub fn allows_ipv4(&self, ip: Ipv4Addr) -> bool {
        self.allows_direct_ipv4(ip)
    }

    /// Returns true if `ip` is always-forbidden, private/reserved (RFC 1918, loopback,
    /// link-local/IMDS, multicast), or in `blocked_host_v4`.
    #[inline]
    pub fn is_blocked_ipv4(&self, ip: Ipv4Addr) -> bool {
        is_always_forbidden_v4(ip) || is_private_or_reserved_v4(ip) || self.is_blocked_host_v4(ip)
    }

    /// Returns true if an IPv4 address resolved for an allowed domain passes SSRF and
    /// DNS anti-rebinding checks (public IPs or explicitly allowlisted non-forbidden CIDRs).
    pub fn allows_domain_resolved_ipv4(&self, ip: Ipv4Addr) -> bool {
        if self.mode == EgressMode::None || is_always_forbidden_v4(ip) || self.is_blocked_host_v4(ip) {
            return false;
        }
        !is_private_or_reserved_v4(ip) || self.matches_allow_v4(ip)
    }

    /// Returns true if an IPv6 address resolved for an allowed domain passes SSRF and
    /// DNS anti-rebinding checks (blocking RFC 1918/IMDS/loopback/ULA/Teredo/mapped private).
    pub fn allows_domain_resolved_ipv6(&self, ip: Ipv6Addr) -> bool {
        if self.mode == EgressMode::None {
            return false;
        }
        let segs = ip.segments();
        if let Some((kind, v4)) = unwrap_embedded_v4(ip) {
            if is_always_forbidden_v4(v4) || self.is_blocked_host_v4(v4) {
                return false;
            }
            return match kind {
                EmbeddedV4Kind::Mapped => self.allows_domain_resolved_ipv4(v4),
                EmbeddedV4Kind::Nat64Or6to4 => {
                    let is_teredo = segs[0] == 0x2001 && segs[1] == 0x0000;
                    (!is_teredo && !is_private_or_reserved_v4(v4))
                        || self.matches_allow_v6(ip)
                        || (!is_teredo && self.matches_allow_v4(v4))
                }
            };
        }
        if is_always_forbidden_v6(ip) {
            return false;
        }
        !is_private_or_reserved_v6(ip) || self.matches_allow_v6(ip)
    }

    /// Returns true if an IPv6 destination (or DNS AAAA record) is permitted.
    /// IPv4-mapped (`::ffff:0:0/96`), NAT64 (`64:ff9b::/96`), 6to4 (`2002::/16`),
    /// and Teredo (`2001::/32`) addresses are unwrapped and checked against IPv4 rules.
    pub fn allows_ipv6(&self, ip: Ipv6Addr) -> bool {
        if self.mode == EgressMode::None {
            return false;
        }
        if !self.allow_domains.is_empty() {
            if is_always_forbidden_v6(ip) {
                return false;
            }
            if let Some((EmbeddedV4Kind::Mapped, v4)) = unwrap_embedded_v4(ip) {
                return self.allows_direct_ipv4(v4);
            }
            return self.matches_allow_v6(ip);
        }
        let segs = ip.segments();
        if let Some((kind, v4)) = unwrap_embedded_v4(ip) {
            if is_always_forbidden_v4(v4) || self.is_blocked_host_v4(v4) {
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
    /// - `Allowlist` (no `allow-domain=`): strictly fail-closed; only uses `allow=` resolvers.
    /// - `Allowlist` (with `allow-domain=`): uses safe public or `allow=` resolvers because
    ///   all outgoing queries are strictly QNAME-filtered before forwarding.
    /// - `None`: returns empty list (no DNS forwarding).
    pub fn resolve_dns_upstreams(&self, host_resolvers: &[Ipv4Addr]) -> Vec<Ipv4Addr> {
        if self.mode == EgressMode::None {
            return Vec::new();
        }
        if !self.dns_overrides.is_empty() {
            if self.mode == EgressMode::Standard {
                return self.dns_overrides.clone();
            }
            return self
                .dns_overrides
                .iter()
                .copied()
                .filter(|&ip| {
                    !is_always_forbidden_v4(ip)
                        && !self.is_blocked_host_v4(ip)
                        && ip != GATEWAY_IP
                })
                .collect();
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
                            && !self.is_blocked_host_v4(ip)
                            && ip != GATEWAY_IP
                            && (!is_private_or_reserved_v4(ip) || self.matches_allow_v4(ip))
                    })
                    .collect();
                if out.is_empty() {
                    out.extend_from_slice(&DEFAULT_PUBLIC_DNS_V4);
                }
                out
            }
            EgressMode::Allowlist => {
                if !self.allow_domains.is_empty() {
                    let mut out: Vec<Ipv4Addr> = host_resolvers
                        .iter()
                        .copied()
                        .filter(|&ip| {
                            !is_always_forbidden_v4(ip)
                                && !self.is_blocked_host_v4(ip)
                                && ip != GATEWAY_IP
                                && (!is_private_or_reserved_v4(ip) || self.matches_allow_v4(ip))
                        })
                        .collect();
                    if out.is_empty() {
                        out.extend_from_slice(&DEFAULT_PUBLIC_DNS_V4);
                    }
                    out
                } else {
                    host_resolvers
                        .iter()
                        .copied()
                        .filter(|&ip| ip != GATEWAY_IP && self.allows_ipv4(ip))
                        .collect()
                }
            }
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

fn parse_strict_port(s: &str, label: &str) -> Result<u16, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid {label} '{s}'"));
    }
    let port = s
        .parse::<u16>()
        .map_err(|_| format!("invalid {label} '{s}'"))?;
    if port == 0 {
        return Err(format!("invalid {label} '0' (port must be 1..=65535)"));
    }
    Ok(port)
}

fn parse_strict_u32(s: &str, label: &str) -> Result<u32, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid {label} '{s}'"));
    }
    s.parse::<u32>()
        .map_err(|_| format!("invalid {label} '{s}'"))
}

fn parse_strict_u64(s: &str, label: &str) -> Result<u64, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid {label} '{s}'"));
    }
    s.parse::<u64>()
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

/// Optional connection rate limiter (`rate_per_sec == 0` disables throttling).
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

/// Monotonic byte-level bandwidth pacer (`bits_per_sec == 0` disables shaping).
/// Refills continuously at `bits_per_sec / 8` bytes/sec with a 250 ms burst capacity.
#[derive(Debug, Clone)]
pub struct BandwidthPacer {
    bits_per_sec: u64,
    bytes_per_sec: f64,
    capacity_bytes: f64,
    available_bytes: f64,
    last: Option<Instant>,
}

impl BandwidthPacer {
    pub fn new(bits_per_sec: u64) -> Self {
        if bits_per_sec == 0 {
            return Self {
                bits_per_sec: 0,
                bytes_per_sec: 0.0,
                capacity_bytes: 0.0,
                available_bytes: 0.0,
                last: None,
            };
        }
        let bytes_per_sec = (bits_per_sec as f64) / 8.0;
        let capacity_bytes = (bytes_per_sec * 0.25).max(1.0);
        Self {
            bits_per_sec,
            bytes_per_sec,
            capacity_bytes,
            available_bytes: capacity_bytes,
            last: None,
        }
    }

    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.bits_per_sec > 0
    }

    #[inline]
    #[allow(dead_code)]
    pub fn bytes_per_sec(&self) -> f64 {
        self.bytes_per_sec
    }

    #[inline]
    #[allow(dead_code)]
    pub fn burst_bytes(&self) -> f64 {
        self.capacity_bytes
    }

    fn refill_at(&mut self, now: Instant) {
        if self.bits_per_sec == 0 {
            return;
        }
        if let Some(prev) = self.last {
            if now > prev {
                let dt = now.duration_since(prev).as_secs_f64();
                self.available_bytes =
                    (self.available_bytes + dt * self.bytes_per_sec).min(self.capacity_bytes);
            }
        }
        self.last = Some(now);
    }

    /// Returns whole bytes immediately available for transfer at `now`.
    pub fn available_at(&mut self, now: Instant) -> usize {
        if self.bits_per_sec == 0 {
            return usize::MAX;
        }
        self.refill_at(now);
        if self.available_bytes < 1.0 {
            0
        } else if self.available_bytes >= (usize::MAX as f64) {
            usize::MAX
        } else {
            self.available_bytes.floor() as usize
        }
    }

    /// Deducts `bytes` transferred at `now`.
    pub fn consume_at(&mut self, bytes: usize, now: Instant) {
        if self.bits_per_sec == 0 || bytes == 0 {
            return;
        }
        self.refill_at(now);
        self.available_bytes = (self.available_bytes - (bytes as f64)).max(0.0);
    }

    /// Atomically consumes `bytes` for a whole datagram (UDP) or returns `false` if insufficient.
    pub fn try_consume_all_at(&mut self, bytes: usize, now: Instant) -> bool {
        if self.bits_per_sec == 0 || bytes == 0 {
            return true;
        }
        self.refill_at(now);
        let need = bytes as f64;
        if self.available_bytes < need {
            return false;
        }
        self.available_bytes -= need;
        true
    }

    /// Returns the delay until at least `target_bytes` (capped to burst capacity) become available.
    pub fn delay_until_available_at(&mut self, target_bytes: usize, now: Instant) -> Option<Duration> {
        if self.bits_per_sec == 0 {
            return None;
        }
        self.refill_at(now);
        let want = (target_bytes.max(1) as f64).min(self.capacity_bytes);
        if self.available_bytes >= want {
            return Some(Duration::ZERO);
        }
        let deficit = want - self.available_bytes;
        let secs = (deficit / self.bytes_per_sec).clamp(0.001, 0.050);
        Some(Duration::from_secs_f64(secs))
    }
}

/// Maximum serialized `domain_ip_cache` entry count in a `KIDOSNP1` snapshot extension.
pub const MAX_SNAPSHOT_DOMAIN_IP_ENTRIES: usize = MAX_DOMAIN_IP_CACHE_ENTRIES;
/// Maximum normalized FQDN byte length in a serialized `domain_ip_cache` entry.
pub const MAX_SNAPSHOT_DOMAIN_LEN: usize = 253;
/// Minimum clamped remaining TTL (seconds) for a restored `domain_ip_cache` entry.
pub const MIN_SNAPSHOT_DNS_TTL_SECS: u32 = 1;
/// Maximum clamped remaining TTL (seconds) for a restored `domain_ip_cache` entry (24 hours).
pub const MAX_SNAPSHOT_DNS_TTL_SECS: u32 = 86_400;

/// Portable snapshot entry representing one cached `(domain, ipv4, remaining_ttl_secs)` tuple.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainIpSnapshotEntry {
    pub domain: String,
    pub ipv4: [u8; 4],
    pub remaining_ttl_secs: u32,
}

/// Bounded per-VM TTL LRU cache mapping resolved public IPv4 addresses to allowed domain names.
#[derive(Debug, Default)]
pub struct DomainIpCache {
    entries: HashMap<Ipv4Addr, DomainIpEntry>,
    access_seq: u64,
}

#[derive(Debug)]
struct DomainIpEntry {
    domains: Vec<(String, Instant)>,
    last_used: u64,
}

impl DomainIpCache {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn record(&mut self, ip: Ipv4Addr, domain: &str, ttl_secs: u32, now: Instant) {
        let Some(norm_domain) = normalize_fqdn(domain) else {
            return;
        };
        let clamped_ttl = ttl_secs.clamp(MIN_DNS_CACHE_TTL_SECS, MAX_DNS_CACHE_TTL_SECS);
        let expires_at = now + Duration::from_secs(u64::from(clamped_ttl));
        self.access_seq = self.access_seq.wrapping_add(1);
        let seq = self.access_seq;

        if !self.entries.contains_key(&ip) && self.entries.len() >= MAX_DOMAIN_IP_CACHE_ENTRIES {
            self.evict_expired_or_lru(now);
        }

        let entry = self.entries.entry(ip).or_insert_with(|| DomainIpEntry {
            domains: Vec::with_capacity(2),
            last_used: seq,
        });
        entry.last_used = seq;
        entry.domains.retain(|(_, exp)| *exp > now);
        if let Some((_, exp)) = entry.domains.iter_mut().find(|(d, _)| *d == norm_domain) {
            *exp = (*exp).max(expires_at);
            return;
        }
        if entry.domains.len() >= MAX_DOMAINS_PER_IP {
            if let Some((oldest_idx, _)) = entry
                .domains
                .iter()
                .enumerate()
                .min_by_key(|(_, (_, exp))| *exp)
            {
                entry.domains.swap_remove(oldest_idx);
            }
        }
        entry.domains.push((norm_domain, expires_at));
    }

    /// Returns true if `ip` currently has at least one non-expired allowed domain mapping.
    pub fn contains_active_ip(&mut self, ip: Ipv4Addr, now: Instant) -> bool {
        let mut remove = false;
        let found = if let Some(entry) = self.entries.get_mut(&ip) {
            entry.domains.retain(|(_, exp)| *exp > now);
            if entry.domains.is_empty() {
                remove = true;
                false
            } else {
                self.access_seq = self.access_seq.wrapping_add(1);
                entry.last_used = self.access_seq;
                true
            }
        } else {
            false
        };
        if remove {
            self.entries.remove(&ip);
        }
        found
    }

    /// Returns true if `host` (normalized FQDN) is currently mapped to `ip` and not expired.
    pub fn allows_ip_for_host(&mut self, ip: Ipv4Addr, host: &str, now: Instant) -> bool {
        let Some(norm_host) = normalize_fqdn(host) else {
            return false;
        };
        let mut remove = false;
        let matched = if let Some(entry) = self.entries.get_mut(&ip) {
            entry.domains.retain(|(_, exp)| *exp > now);
            if entry.domains.is_empty() {
                remove = true;
                false
            } else {
                self.access_seq = self.access_seq.wrapping_add(1);
                entry.last_used = self.access_seq;
                entry.domains.iter().any(|(d, _)| *d == norm_host)
            }
        } else {
            false
        };
        if remove {
            self.entries.remove(&ip);
        }
        matched
    }

    pub fn gc_expired(&mut self, now: Instant) {
        self.entries.retain(|_, entry| {
            entry.domains.retain(|(_, exp)| *exp > now);
            !entry.domains.is_empty()
        });
    }

    /// Exports active (non-expired) `(domain, ipv4, remaining_ttl_secs)` tuples in deterministic
    /// order, capped at `MAX_SNAPSHOT_DOMAIN_IP_ENTRIES` with TTL clamped to `1..=86_400`.
    pub fn export_snapshot(&self, now: Instant) -> Vec<DomainIpSnapshotEntry> {
        let mut out = Vec::new();
        let mut ips: Vec<Ipv4Addr> = self.entries.keys().copied().collect();
        ips.sort();
        for ip in ips {
            let Some(entry) = self.entries.get(&ip) else {
                continue;
            };
            let mut doms: Vec<(&str, u32)> = entry
                .domains
                .iter()
                .filter_map(|(d, exp)| {
                    if *exp <= now {
                        return None;
                    }
                    let rem = exp.saturating_duration_since(now).as_secs();
                    let ttl = (rem.min(u64::from(MAX_SNAPSHOT_DNS_TTL_SECS)) as u32)
                        .clamp(MIN_SNAPSHOT_DNS_TTL_SECS, MAX_SNAPSHOT_DNS_TTL_SECS);
                    Some((d.as_str(), ttl))
                })
                .collect();
            doms.sort_by(|a, b| a.0.cmp(b.0));
            for (domain, ttl) in doms {
                if domain.len() > MAX_SNAPSHOT_DOMAIN_LEN {
                    continue;
                }
                if out.len() >= MAX_SNAPSHOT_DOMAIN_IP_ENTRIES {
                    return out;
                }
                out.push(DomainIpSnapshotEntry {
                    domain: domain.to_string(),
                    ipv4: ip.octets(),
                    remaining_ttl_secs: ttl,
                });
            }
        }
        out
    }

    /// Restores cached domain-IP mappings from a snapshot, ignoring expired (`ttl == 0`),
    /// malformed (`> 253` bytes or invalid DNS labels), policy-disallowed domains, and any
    /// private/reserved/blocked IPv4 address (`policy.is_blocked_ipv4`). Returns the number
    /// of accepted entries.
    pub fn restore_snapshot(
        &mut self,
        entries: &[DomainIpSnapshotEntry],
        policy: &EgressPolicy,
        now: Instant,
    ) -> usize {
        if policy.mode == EgressMode::None || !policy.has_domain_allowlist() {
            return 0;
        }
        let mut accepted = 0usize;
        for item in entries.iter().take(MAX_SNAPSHOT_DOMAIN_IP_ENTRIES) {
            if item.remaining_ttl_secs == 0 || item.domain.len() > MAX_SNAPSHOT_DOMAIN_LEN {
                continue;
            }
            let Some(norm_domain) = normalize_fqdn(&item.domain) else {
                continue;
            };
            if norm_domain.len() > MAX_SNAPSHOT_DOMAIN_LEN {
                continue;
            }
            let ip = Ipv4Addr::from(item.ipv4);
            if policy.is_blocked_ipv4(ip) {
                continue;
            }
            if policy.has_domain_allowlist() && !policy.matches_allow_domain(&norm_domain) {
                continue;
            }
            let ttl = item
                .remaining_ttl_secs
                .clamp(MIN_SNAPSHOT_DNS_TTL_SECS, MAX_SNAPSHOT_DNS_TTL_SECS);
            let expires_at = now + Duration::from_secs(u64::from(ttl));
            self.access_seq = self.access_seq.wrapping_add(1);
            let seq = self.access_seq;
            if !self.entries.contains_key(&ip) && self.entries.len() >= MAX_DOMAIN_IP_CACHE_ENTRIES
            {
                self.evict_expired_or_lru(now);
            }
            let entry = self.entries.entry(ip).or_insert_with(|| DomainIpEntry {
                domains: Vec::with_capacity(2),
                last_used: seq,
            });
            entry.last_used = seq;
            entry.domains.retain(|(_, exp)| *exp > now);
            if let Some((_, exp)) = entry.domains.iter_mut().find(|(d, _)| *d == norm_domain) {
                *exp = (*exp).max(expires_at);
            } else {
                if entry.domains.len() >= MAX_DOMAINS_PER_IP {
                    if let Some((oldest_idx, _)) = entry
                        .domains
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, (_, exp))| *exp)
                    {
                        entry.domains.swap_remove(oldest_idx);
                    }
                }
                entry.domains.push((norm_domain, expires_at));
            }
            accepted += 1;
        }
        accepted
    }

    fn evict_expired_or_lru(&mut self, now: Instant) {
        self.gc_expired(now);
        while self.entries.len() >= MAX_DOMAIN_IP_CACHE_ENTRIES {
            let Some(&lru_ip) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(ip, _)| ip)
            else {
                break;
            };
            self.entries.remove(&lru_ip);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsFilterDecision {
    Allow,
    /// Blocked (disallowed QNAME, private/forbidden A/AAAA/SVCB/HTTPS record, or malformed):
    /// deliver the synthesized RFC 1035 REFUSED response to the guest.
    Refuse(Vec<u8>),
    /// Packet too short (< 12 bytes) to even carry a DNS header.
    Drop,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedDomainIp {
    pub domain: String,
    pub ip: Ipv4Addr,
    pub ttl_secs: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsReplyOutcome {
    /// Original packet allowed unchanged with optional domain->IP bindings to cache.
    Allow(Vec<ResolvedDomainIp>),
    /// Packet rewritten (for example HTTPS/SVCB ECH parameter stripped) and allowed.
    Rewrite {
        packet: Vec<u8>,
        resolved: Vec<ResolvedDomainIp>,
    },
    /// Blocked: deliver synthesized RFC 1035 REFUSED response to guest.
    Refuse(Vec<u8>),
    /// Packet too short (< 12 bytes) to carry a DNS header.
    Drop,
}

fn read_u16_be(buf: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let slice = buf.get(off..end)?;
    Some(u16::from_be_bytes([slice[0], slice[1]]))
}

fn read_u32_be(buf: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let slice = buf.get(off..end)?;
    Some(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Validates and decodes a DNS wire name (RFC 1035 Section 4.1.4) into lowercase dot-separated
/// ASCII text, returning `(name, wire_end_offset)` with strict pointer-cycle, backward-pointer,
/// label-count, and expanded-length bounds.
fn decode_dns_name(pkt: &[u8], start: usize) -> Option<(String, usize)> {
    let mut pos = start;
    let mut wire_end: Option<usize> = None;
    let mut jumps = 0usize;
    let mut labels = 0usize;
    let mut expanded_len = 0usize;
    let mut out = String::new();

    loop {
        let b = *pkt.get(pos)?;
        match b & 0xc0 {
            0x00 => {
                if b == 0 {
                    let next = pos.checked_add(1)?;
                    return Some((out, wire_end.unwrap_or(next)));
                }
                let llen = b as usize;
                labels += 1;
                expanded_len = expanded_len.checked_add(llen + 1)?;
                if labels > MAX_DNS_NAME_LABELS || expanded_len > MAX_DNS_NAME_LEN {
                    return None;
                }
                let data_start = pos.checked_add(1)?;
                let next = data_start.checked_add(llen)?;
                let raw_label = pkt.get(data_start..next)?;
                if !out.is_empty() {
                    out.push('.');
                }
                for &ch in raw_label {
                    if !ch.is_ascii() || ch.is_ascii_control() {
                        return None;
                    }
                    out.push(ch.to_ascii_lowercase() as char);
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

/// Writes an uncompressed wire-format DNS name (preserving original ASCII label case) into `out`,
/// returning the original packet offset immediately after the name.
fn write_uncompressed_dns_name(pkt: &[u8], start: usize, out: &mut Vec<u8>) -> Option<usize> {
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
                    out.push(0);
                    let next = pos.checked_add(1)?;
                    return Some(wire_end.unwrap_or(next));
                }
                let llen = b as usize;
                labels += 1;
                expanded_len = expanded_len.checked_add(llen + 1)?;
                if labels > MAX_DNS_NAME_LABELS || expanded_len > MAX_DNS_NAME_LEN {
                    return None;
                }
                let data_start = pos.checked_add(1)?;
                let next = data_start.checked_add(llen)?;
                let raw_label = pkt.get(data_start..next)?;
                out.push(b);
                out.extend_from_slice(raw_label);
                pos = next;
            }
            0xc0 => {
                let b2 = *pkt.get(pos.checked_add(1)?)?;
                let ptr = (((b & 0x3f) as usize) << 8) | (b2 as usize);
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

/// Inspects RFC 9460 SVCB/HTTPS `ipv4hint` (key 4), `ipv6hint` (key 6), and `ech` (key 5).
/// When `strip_ech` is true and ECH (key 5) is present, returns `Ok(Some(rewritten_rdata))`
/// with key 5 (and any key 5 reference inside `mandatory` key 0) removed.
fn inspect_svcb_rdata(
    rdata: &[u8],
    policy: &EgressPolicy,
    domain_resolved_mode: bool,
    strip_ech: bool,
    out_v4_hints: &mut Vec<Ipv4Addr>,
) -> Result<Option<Vec<u8>>, ()> {
    if rdata.len() < 3 {
        return Err(());
    }
    let priority = u16::from_be_bytes([rdata[0], rdata[1]]);
    // TargetName is uncompressed wire-format domain name inside rdata[2..].
    let mut off = 2usize;
    let mut labels = 0usize;
    loop {
        let Some(&b) = rdata.get(off) else {
            return Err(());
        };
        if b == 0 {
            off += 1;
            break;
        }
        if (b & 0xc0) != 0 {
            return Err(());
        }
        labels += 1;
        if labels > MAX_DNS_NAME_LABELS {
            return Err(());
        }
        let next = off + 1 + (b as usize);
        if next > rdata.len() {
            return Err(());
        }
        off = next;
    }
    // AliasMode (priority == 0) carries no SvcParams.
    if priority == 0 {
        return if off == rdata.len() {
            Ok(None)
        } else {
            Err(())
        };
    }
    let params_start = off;
    let mut has_ech = false;
    while off < rdata.len() {
        let Some(key) = read_u16_be(rdata, off) else {
            return Err(());
        };
        let Some(vlen) = read_u16_be(rdata, off + 2) else {
            return Err(());
        };
        let vstart = off + 4;
        let vend = match vstart.checked_add(vlen as usize) {
            Some(v) if v <= rdata.len() => v,
            _ => return Err(()),
        };
        let val = &rdata[vstart..vend];
        if key == DNS_SVCPARAM_IPV4HINT {
            if val.is_empty() || !val.len().is_multiple_of(4) {
                return Err(());
            }
            for chunk in val.chunks_exact(4) {
                let ip = Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]);
                let ok = if domain_resolved_mode {
                    policy.allows_domain_resolved_ipv4(ip)
                } else {
                    policy.allows_ipv4(ip)
                };
                if !ok {
                    return Err(());
                }
                out_v4_hints.push(ip);
            }
        } else if key == DNS_SVCPARAM_IPV6HINT {
            if val.is_empty() || !val.len().is_multiple_of(16) {
                return Err(());
            }
            for chunk in val.chunks_exact(16) {
                let octets: [u8; 16] = chunk.try_into().unwrap();
                let ip6 = Ipv6Addr::from(octets);
                let ok = if domain_resolved_mode {
                    policy.allows_domain_resolved_ipv6(ip6)
                } else {
                    policy.allows_ipv6(ip6)
                };
                if !ok {
                    return Err(());
                }
            }
        } else if key == DNS_SVCPARAM_ECH {
            has_ech = true;
        }
        off = vend;
    }

    if !strip_ech || !has_ech {
        return Ok(None);
    }

    let mut rewritten = Vec::with_capacity(rdata.len());
    rewritten.extend_from_slice(&rdata[..params_start]);
    let mut pos = params_start;
    while pos < rdata.len() {
        let key = read_u16_be(rdata, pos).ok_or(())?;
        let vlen = read_u16_be(rdata, pos + 2).ok_or(())? as usize;
        let vstart = pos + 4;
        let vend = vstart + vlen;
        let val = &rdata[vstart..vend];
        if key == DNS_SVCPARAM_ECH {
            pos = vend;
            continue;
        }
        if key == DNS_SVCPARAM_MANDATORY && val.len().is_multiple_of(2) {
            let mut filtered = Vec::with_capacity(val.len());
            for chunk in val.chunks_exact(2) {
                let mkey = u16::from_be_bytes([chunk[0], chunk[1]]);
                if mkey != DNS_SVCPARAM_ECH {
                    filtered.extend_from_slice(chunk);
                }
            }
            if !filtered.is_empty() {
                rewritten.extend_from_slice(&key.to_be_bytes());
                rewritten.extend_from_slice(&(filtered.len() as u16).to_be_bytes());
                rewritten.extend_from_slice(&filtered);
            }
            pos = vend;
            continue;
        }
        rewritten.extend_from_slice(&rdata[pos..vend]);
        pos = vend;
    }
    Ok(Some(rewritten))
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

#[inline]
fn is_allowed_dns_query_qtype(qtype: u16) -> bool {
    matches!(
        qtype,
        DNS_TYPE_A
            | DNS_TYPE_NS
            | DNS_TYPE_CNAME
            | DNS_TYPE_SOA
            | DNS_TYPE_PTR
            | DNS_TYPE_MX
            | DNS_TYPE_TXT
            | DNS_TYPE_AAAA
            | DNS_TYPE_SRV
            | DNS_TYPE_SVCB
            | DNS_TYPE_HTTPS
            | DNS_TYPE_CAA
    )
}

/// Extracts `(txid, normalized_qnames)` from a DNS query packet (`QR == 0`, `OPCODE == 0`).
pub fn extract_dns_query_id_and_qnames(packet: &[u8]) -> Option<(u16, Vec<String>)> {
    if packet.len() < 12 {
        return None;
    }
    let txid = read_u16_be(packet, 0)?;
    let flags = read_u16_be(packet, 2)?;
    if (flags & 0x8000) != 0 || ((flags >> 11) & 0x0f) != 0 {
        return None;
    }
    let qdcount = read_u16_be(packet, 4)?;
    if qdcount == 0 || qdcount > MAX_DNS_QUESTIONS {
        return None;
    }
    let mut off = 12usize;
    let mut names = Vec::with_capacity(qdcount as usize);
    for _ in 0..qdcount {
        let (qname, next) = decode_dns_name(packet, off)?;
        let qend = next.checked_add(4)?;
        if qend > packet.len() {
            return None;
        }
        names.push(qname);
        off = qend;
    }
    Some((txid, names))
}

/// Extracts `(txid, normalized_qnames)` from a DNS reply packet (`QR == 1`).
pub fn extract_dns_reply_id_and_qnames(packet: &[u8]) -> Option<(u16, Vec<String>)> {
    if packet.len() < 12 {
        return None;
    }
    let txid = read_u16_be(packet, 0)?;
    let flags = read_u16_be(packet, 2)?;
    if (flags & 0x8000) == 0 {
        return None;
    }
    let qdcount = read_u16_be(packet, 4)?;
    if qdcount == 0 || qdcount > MAX_DNS_QUESTIONS {
        return None;
    }
    let mut off = 12usize;
    let mut names = Vec::with_capacity(qdcount as usize);
    for _ in 0..qdcount {
        let (qname, next) = decode_dns_name(packet, off)?;
        let qend = next.checked_add(4)?;
        if qend > packet.len() {
            return None;
        }
        names.push(qname);
        off = qend;
    }
    Some((txid, names))
}

const MAX_EDNS_OPT_RDATA_BYTES: usize = 64;
const EDNS_OPT_DAU: u16 = 5; // RFC 6975 DNSSEC Algorithm Understood
const EDNS_OPT_DHU: u16 = 6; // RFC 6975 DS Hash Understood
const EDNS_OPT_N3U: u16 = 7; // RFC 6975 NSEC3 Hash Understood
const EDNS_OPT_COOKIE: u16 = 10; // RFC 7873 DNS Cookie

/// Validates that `packet[off..]` contains strictly one EDNS0 OPT pseudo-RR (RFC 6891)
/// with root owner name (`0x00`), type `41`, version `0`, exact packet length, bounded
/// `rdlen <= 64`, and strictly parsed RFC 6891 option TLVs drawn from a minimal safe
/// allowlist (no arbitrary covert-channel RDATA under `allow-domain=`).
fn validate_single_edns_opt(packet: &[u8], off: usize) -> bool {
    // Minimal OPT RR: 1B root label (0x00) + 2B type + 2B udp_size + 4B ext_rcode/ver/flags + 2B rdlen = 11B.
    let Some(hdr_end) = off.checked_add(11) else {
        return false;
    };
    if hdr_end > packet.len() {
        return false;
    }
    if packet[off] != 0 {
        return false;
    }
    let rtype = read_u16_be(packet, off + 1).unwrap_or(0);
    if rtype != DNS_TYPE_OPT {
        return false;
    }
    // RFC 6891: query extended-RCODE must be 0, EDNS version must be 0, only DO bit (0x8000) defined.
    let ext_rcode = packet[off + 5];
    let version = packet[off + 6];
    let flags = read_u16_be(packet, off + 7).unwrap_or(0);
    if ext_rcode != 0 || version != 0 || (flags & !0x8000) != 0 {
        return false;
    }
    let rdlen = read_u16_be(packet, off + 9).unwrap_or(0) as usize;
    if rdlen > MAX_EDNS_OPT_RDATA_BYTES {
        return false;
    }
    if hdr_end.checked_add(rdlen) != Some(packet.len()) {
        return false;
    }
    let rdata = &packet[hdr_end..];
    let mut pos = 0usize;
    let mut seen_mask: u8 = 0;
    while pos < rdata.len() {
        let Some(opt_hdr_end) = pos.checked_add(4) else {
            return false;
        };
        if opt_hdr_end > rdata.len() {
            return false;
        }
        let code = read_u16_be(rdata, pos).unwrap_or(0);
        let opt_len = read_u16_be(rdata, pos + 2).unwrap_or(0) as usize;
        let Some(opt_end) = opt_hdr_end.checked_add(opt_len) else {
            return false;
        };
        if opt_end > rdata.len() {
            return false;
        }
        let bit: u8 = match code {
            EDNS_OPT_DAU if (1..=16).contains(&opt_len) => 1 << 0,
            EDNS_OPT_DHU if (1..=8).contains(&opt_len) => 1 << 1,
            EDNS_OPT_N3U if (1..=8).contains(&opt_len) => 1 << 2,
            EDNS_OPT_COOKIE if opt_len == 8 || (16..=40).contains(&opt_len) => 1 << 3,
            _ => return false,
        };
        // Reject duplicate option codes inside the same OPT record.
        if (seen_mask & bit) != 0 {
            return false;
        }
        seen_mask |= bit;
        pos = opt_end;
    }
    true
}

/// Filters an outgoing DNS query when `allow-domain=` rules are active.
/// Refuses queries with non-empty answer/authority sections, extra additional records (beyond
/// a single EDNS0 OPT pseudo-RR), trailing bytes, disallowed QTYPE/QCLASS, or a QNAME outside
/// `policy.allow_domains` before touching upstream DNS.
pub fn filter_dns_query(packet: &[u8], policy: &EgressPolicy) -> DnsFilterDecision {
    if !policy.has_domain_allowlist() {
        return DnsFilterDecision::Allow;
    }
    if packet.len() < 12 {
        return DnsFilterDecision::Drop;
    }
    let flags = read_u16_be(packet, 2).unwrap_or(0);
    let is_response = (flags & 0x8000) != 0;
    let opcode = (flags >> 11) & 0x0f;
    let qdcount = read_u16_be(packet, 4).unwrap_or(0);
    let ancount = read_u16_be(packet, 6).unwrap_or(0);
    let nscount = read_u16_be(packet, 8).unwrap_or(0);
    let arcount = read_u16_be(packet, 10).unwrap_or(0);
    if is_response
        || opcode != 0
        || qdcount == 0
        || qdcount > MAX_DNS_QUESTIONS
        || ancount != 0
        || nscount != 0
        || arcount > 1
    {
        return DnsFilterDecision::Refuse(build_dns_refused(packet, 12, 0));
    }

    let mut off = 12usize;
    let mut all_allowed = true;
    for _ in 0..qdcount {
        let Some((qname, next)) = decode_dns_name(packet, off) else {
            return DnsFilterDecision::Refuse(build_dns_refused(packet, 12, 0));
        };
        let Some(qend) = next.checked_add(4) else {
            return DnsFilterDecision::Refuse(build_dns_refused(packet, 12, 0));
        };
        if qend > packet.len() {
            return DnsFilterDecision::Refuse(build_dns_refused(packet, 12, 0));
        }
        let qtype = read_u16_be(packet, next).unwrap_or(0);
        let qclass = read_u16_be(packet, next + 2).unwrap_or(0);
        if qclass != DNS_CLASS_IN || !is_allowed_dns_query_qtype(qtype) {
            return DnsFilterDecision::Refuse(build_dns_refused(packet, 12, 0));
        }
        if !policy.matches_allow_domain(&qname) {
            all_allowed = false;
        }
        off = qend;
    }

    let framing_ok = match arcount {
        0 => off == packet.len(),
        1 => validate_single_edns_opt(packet, off),
        _ => false,
    };
    if !framing_ok {
        return DnsFilterDecision::Refuse(build_dns_refused(packet, 12, 0));
    }

    if all_allowed {
        DnsFilterDecision::Allow
    } else {
        DnsFilterDecision::Refuse(build_dns_refused(packet, off, qdcount))
    }
}

/// Rewrites an RFC 1035 RR's RDATA with all embedded RFC 1035 domain names uncompressed so
/// shrinking an earlier SVCB/HTTPS record can never shift or corrupt later compression pointers.
fn write_uncompressed_rr_rdata(
    pkt: &[u8],
    rtype: u16,
    rclass: u16,
    rdata_start: usize,
    rdata_end: usize,
    out: &mut Vec<u8>,
) -> Option<()> {
    if rclass != DNS_CLASS_IN {
        out.extend_from_slice(pkt.get(rdata_start..rdata_end)?);
        return Some(());
    }
    match rtype {
        DNS_TYPE_NS
        | DNS_TYPE_MD
        | DNS_TYPE_MF
        | DNS_TYPE_CNAME
        | DNS_TYPE_MB
        | DNS_TYPE_MG
        | DNS_TYPE_MR
        | DNS_TYPE_PTR => {
            let next = write_uncompressed_dns_name(pkt, rdata_start, out)?;
            if next != rdata_end {
                return None;
            }
        }
        DNS_TYPE_SOA => {
            let after_mname = write_uncompressed_dns_name(pkt, rdata_start, out)?;
            let after_rname = write_uncompressed_dns_name(pkt, after_mname, out)?;
            if after_rname.checked_add(20)? != rdata_end {
                return None;
            }
            out.extend_from_slice(pkt.get(after_rname..rdata_end)?);
        }
        DNS_TYPE_MINFO | DNS_TYPE_RP => {
            let after_first = write_uncompressed_dns_name(pkt, rdata_start, out)?;
            let after_second = write_uncompressed_dns_name(pkt, after_first, out)?;
            if after_second != rdata_end {
                return None;
            }
        }
        DNS_TYPE_MX | DNS_TYPE_AFSDB | DNS_TYPE_RT => {
            let name_start = rdata_start.checked_add(2)?;
            if name_start > rdata_end {
                return None;
            }
            out.extend_from_slice(pkt.get(rdata_start..name_start)?);
            let next = write_uncompressed_dns_name(pkt, name_start, out)?;
            if next != rdata_end {
                return None;
            }
        }
        _ => {
            out.extend_from_slice(pkt.get(rdata_start..rdata_end)?);
        }
    }
    Some(())
}

/// Rebuilds a DNS reply message with all names uncompressed and SVCB/HTTPS ECH parameters stripped.
fn rebuild_dns_reply_without_ech(
    packet: &[u8],
    qdcount: u16,
    total_rrs: usize,
    rewritten_svcb: &HashMap<usize, Vec<u8>>,
) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(packet.len());
    out.extend_from_slice(packet.get(0..12)?);

    let mut off = 12usize;
    for _ in 0..qdcount {
        let next = write_uncompressed_dns_name(packet, off, &mut out)?;
        let qend = next.checked_add(4)?;
        out.extend_from_slice(packet.get(next..qend)?);
        off = qend;
    }

    for rr_idx in 0..total_rrs {
        let rr_start = write_uncompressed_dns_name(packet, off, &mut out)?;
        let rtype = read_u16_be(packet, rr_start)?;
        let rclass = read_u16_be(packet, rr_start + 2)?;
        let rdlen = read_u16_be(packet, rr_start + 8)? as usize;
        let rdata_start = rr_start.checked_add(10)?;
        let rdata_end = rdata_start.checked_add(rdlen)?;
        if rdata_end > packet.len() {
            return None;
        }
        // Copy TYPE (2) + CLASS (2) + TTL (4).
        out.extend_from_slice(packet.get(rr_start..rr_start + 8)?);
        if let Some(new_rdata) = rewritten_svcb.get(&rr_idx) {
            let new_len = u16::try_from(new_rdata.len()).ok()?;
            out.extend_from_slice(&new_len.to_be_bytes());
            out.extend_from_slice(new_rdata);
        } else {
            let len_pos = out.len();
            out.extend_from_slice(&0u16.to_be_bytes());
            let body_start = out.len();
            write_uncompressed_rr_rdata(packet, rtype, rclass, rdata_start, rdata_end, &mut out)?;
            let new_len = u16::try_from(out.len() - body_start).ok()?;
            out[len_pos..len_pos + 2].copy_from_slice(&new_len.to_be_bytes());
        }
        off = rdata_end;
    }

    Some(out)
}

/// Inspects a DNS reply message:
/// - Enforces anti-rebinding on all A, AAAA, SVCB, and HTTPS records across all sections.
/// - When `allow-domain=` rules are active:
///   - Verifies all question QNAMEs match `allow_domains`.
///   - Strips RFC 9460/9849 SVCB/HTTPS ECH (`key 5`) parameters so TLS SNI cannot be hidden.
///   - Extracts resolved public IPv4 bindings (following answer CNAME chains) for caching.
pub fn process_dns_reply(packet: &[u8], policy: &EgressPolicy) -> DnsReplyOutcome {
    if !policy.filters_dns_replies() {
        return DnsReplyOutcome::Allow(Vec::new());
    }
    if packet.len() < 12 {
        return DnsReplyOutcome::Drop;
    }
    let qdcount = read_u16_be(packet, 4).unwrap_or(0);
    let ancount = read_u16_be(packet, 6).unwrap_or(0) as usize;
    let nscount = read_u16_be(packet, 8).unwrap_or(0) as usize;
    let arcount = read_u16_be(packet, 10).unwrap_or(0) as usize;

    if qdcount > MAX_DNS_QUESTIONS {
        return DnsReplyOutcome::Refuse(build_dns_refused(packet, 12, 0));
    }

    let domain_mode = policy.has_domain_allowlist();
    let mut question_names: Vec<String> = Vec::with_capacity(qdcount as usize);
    let mut all_qnames_allowed = true;
    let mut off = 12usize;
    for _ in 0..qdcount {
        let Some((qname, next)) = decode_dns_name(packet, off) else {
            return DnsReplyOutcome::Refuse(build_dns_refused(packet, 12, 0));
        };
        let Some(qend) = next.checked_add(4) else {
            return DnsReplyOutcome::Refuse(build_dns_refused(packet, 12, 0));
        };
        if qend > packet.len() {
            return DnsReplyOutcome::Refuse(build_dns_refused(packet, 12, 0));
        }
        if domain_mode {
            match normalize_fqdn(&qname) {
                Some(norm_q) if policy.matches_allow_domain(&norm_q) => {
                    question_names.push(norm_q);
                }
                _ => {
                    all_qnames_allowed = false;
                }
            }
        }
        off = qend;
    }
    let question_end = off;
    if domain_mode && (!all_qnames_allowed || question_names.is_empty()) {
        return DnsReplyOutcome::Refuse(build_dns_refused(packet, question_end, qdcount));
    }

    let total_rrs = ancount.saturating_add(nscount).saturating_add(arcount);
    if total_rrs > MAX_DNS_RECORDS {
        return DnsReplyOutcome::Refuse(build_dns_refused(packet, question_end, qdcount));
    }

    let mut cname_edges: Vec<(String, String)> = Vec::new();
    let mut answer_ips: Vec<(String, Ipv4Addr, u32)> = Vec::new();
    let mut rewritten_svcb: HashMap<usize, Vec<u8>> = HashMap::new();
    let mut svcb_v4_hints: Vec<Ipv4Addr> = Vec::new();

    for rr_idx in 0..total_rrs {
        let Some((rr_owner, rr_start)) = decode_dns_name(packet, off) else {
            return DnsReplyOutcome::Refuse(build_dns_refused(packet, question_end, qdcount));
        };
        let (Some(rtype), Some(rclass), Some(ttl), Some(rdlen)) = (
            read_u16_be(packet, rr_start),
            read_u16_be(packet, rr_start + 2),
            read_u32_be(packet, rr_start + 4),
            read_u16_be(packet, rr_start + 8),
        ) else {
            return DnsReplyOutcome::Refuse(build_dns_refused(packet, question_end, qdcount));
        };
        let rdata_start = match rr_start.checked_add(10) {
            Some(v) => v,
            None => {
                return DnsReplyOutcome::Refuse(build_dns_refused(
                    packet,
                    question_end,
                    qdcount,
                ));
            }
        };
        let rdata_end = match rdata_start.checked_add(rdlen as usize) {
            Some(v) if v <= packet.len() => v,
            _ => {
                return DnsReplyOutcome::Refuse(build_dns_refused(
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
                        return DnsReplyOutcome::Refuse(build_dns_refused(
                            packet,
                            question_end,
                            qdcount,
                        ));
                    }
                    let ip = Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]);
                    let allowed = if domain_mode {
                        policy.allows_domain_resolved_ipv4(ip)
                    } else {
                        policy.allows_ipv4(ip)
                    };
                    if !allowed {
                        return DnsReplyOutcome::Refuse(build_dns_refused(
                            packet,
                            question_end,
                            qdcount,
                        ));
                    }
                    if domain_mode && rr_idx < ancount {
                        let owner = rr_owner.strip_suffix('.').unwrap_or(&rr_owner).to_string();
                        answer_ips.push((owner, ip, ttl));
                    }
                }
                DNS_TYPE_AAAA => {
                    if rdata.len() != 16 {
                        return DnsReplyOutcome::Refuse(build_dns_refused(
                            packet,
                            question_end,
                            qdcount,
                        ));
                    }
                    let octets: [u8; 16] = rdata.try_into().unwrap();
                    let ip6 = Ipv6Addr::from(octets);
                    let allowed = if domain_mode {
                        policy.allows_domain_resolved_ipv6(ip6)
                    } else {
                        policy.allows_ipv6(ip6)
                    };
                    if !allowed {
                        return DnsReplyOutcome::Refuse(build_dns_refused(
                            packet,
                            question_end,
                            qdcount,
                        ));
                    }
                }
                DNS_TYPE_CNAME if domain_mode && rr_idx < ancount => {
                    let Some((target, target_end)) = decode_dns_name(packet, rdata_start) else {
                        return DnsReplyOutcome::Refuse(build_dns_refused(
                            packet,
                            question_end,
                            qdcount,
                        ));
                    };
                    if target_end != rdata_end {
                        return DnsReplyOutcome::Refuse(build_dns_refused(
                            packet,
                            question_end,
                            qdcount,
                        ));
                    }
                    let owner = rr_owner.strip_suffix('.').unwrap_or(&rr_owner).to_string();
                    let tgt = target.strip_suffix('.').unwrap_or(&target).to_string();
                    cname_edges.push((owner, tgt));
                }
                DNS_TYPE_SVCB | DNS_TYPE_HTTPS => {
                    svcb_v4_hints.clear();
                    match inspect_svcb_rdata(
                        rdata,
                        policy,
                        domain_mode,
                        domain_mode,
                        &mut svcb_v4_hints,
                    ) {
                        Ok(Some(new_rdata)) => {
                            rewritten_svcb.insert(rr_idx, new_rdata);
                            if domain_mode && rr_idx < ancount {
                                let owner =
                                    rr_owner.strip_suffix('.').unwrap_or(&rr_owner).to_string();
                                for &ip in &svcb_v4_hints {
                                    answer_ips.push((owner.clone(), ip, ttl));
                                }
                            }
                        }
                        Ok(None) => {
                            if domain_mode && rr_idx < ancount {
                                let owner =
                                    rr_owner.strip_suffix('.').unwrap_or(&rr_owner).to_string();
                                for &ip in &svcb_v4_hints {
                                    answer_ips.push((owner.clone(), ip, ttl));
                                }
                            }
                        }
                        Err(()) => {
                            return DnsReplyOutcome::Refuse(build_dns_refused(
                                packet,
                                question_end,
                                qdcount,
                            ));
                        }
                    }
                }
                _ => {}
            }
        }
        off = rdata_end;
    }

    let mut resolved = Vec::new();
    if domain_mode && !answer_ips.is_empty() {
        for qname in &question_names {
            let mut reachable: HashSet<&str> = HashSet::new();
            reachable.insert(qname.as_str());
            for _ in 0..MAX_CNAME_HOPS {
                let mut grew = false;
                for (src, dst) in &cname_edges {
                    if reachable.contains(src.as_str()) && reachable.insert(dst.as_str()) {
                        grew = true;
                    }
                }
                if !grew {
                    break;
                }
            }
            for (owner, ip, ttl) in &answer_ips {
                if reachable.contains(owner.as_str()) {
                    resolved.push(ResolvedDomainIp {
                        domain: qname.clone(),
                        ip: *ip,
                        ttl_secs: *ttl,
                    });
                }
            }
        }
    }

    if !rewritten_svcb.is_empty() {
        match rebuild_dns_reply_without_ech(packet, qdcount, total_rrs, &rewritten_svcb) {
            Some(rebuilt) => DnsReplyOutcome::Rewrite {
                packet: rebuilt,
                resolved,
            },
            None => DnsReplyOutcome::Refuse(build_dns_refused(packet, question_end, qdcount)),
        }
    } else {
        DnsReplyOutcome::Allow(resolved)
    }
}

/// Inspects a DNS reply message and refuses any response containing A, AAAA, or
/// SVCB/HTTPS hint records resolving to an address denied by `policy` (defeating
/// DNS rebinding against RFC 1918, CGNAT, loopback, IMDS, and IPv6 private space).
#[allow(dead_code)]
pub fn filter_dns_reply(packet: &[u8], policy: &EgressPolicy) -> DnsFilterDecision {
    match process_dns_reply(packet, policy) {
        DnsReplyOutcome::Allow(_) | DnsReplyOutcome::Rewrite { .. } => DnsFilterDecision::Allow,
        DnsReplyOutcome::Refuse(r) => DnsFilterDecision::Refuse(r),
        DnsReplyOutcome::Drop => DnsFilterDecision::Drop,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum L7InspectDecision {
    NeedMore,
    Allow(String),
    Deny,
}

/// Parses a reassembled TLS ClientHello (including multi-record fragmentation and
/// post-quantum `X25519MLKEM768` ClientHello sizes > 1,500 B).
/// Always scans every extension, failing closed on TLS ECH (`0xfe0d`), missing/duplicate SNI,
/// invalid hostnames, or malformed TLS framing.
pub fn inspect_tls_client_hello(buf: &[u8]) -> L7InspectDecision {
    if buf.is_empty() {
        return L7InspectDecision::NeedMore;
    }
    if buf[0] != TLS_CONTENT_TYPE_HANDSHAKE {
        return L7InspectDecision::Deny;
    }
    if buf.len() < 2 {
        return L7InspectDecision::NeedMore;
    }
    if buf[1] != 0x03 {
        return L7InspectDecision::Deny;
    }
    if buf.len() < 5 {
        return L7InspectDecision::NeedMore;
    }
    if buf[2] > 0x04 {
        return L7InspectDecision::Deny;
    }
    let first_rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if first_rec_len == 0 || first_rec_len > TLS_MAX_RECORD_PAYLOAD {
        return L7InspectDecision::Deny;
    }

    // Fast path: check first handshake header bytes even if first record is still arriving.
    if buf.len() >= 6 && buf[5] != TLS_HANDSHAKE_CLIENT_HELLO {
        return L7InspectDecision::Deny;
    }
    if first_rec_len >= 4 && buf.len() >= 9 {
        let hs_len = ((buf[6] as usize) << 16) | ((buf[7] as usize) << 8) | (buf[8] as usize);
        if hs_len > MAX_L7_INSPECT_BYTES {
            return L7InspectDecision::Deny;
        }
    }

    // Reassemble one or more contiguous TLS handshake records until the full ClientHello arrives.
    let mut rec_off = 0usize;
    let mut hs_total_needed: Option<usize> = None;
    let mut owned_hs: Option<Vec<u8>> = None;
    let mut borrowed_hs: Option<&[u8]> = None;

    while rec_off < buf.len() {
        if buf.len() - rec_off < 5 {
            return L7InspectDecision::NeedMore;
        }
        let ctype = buf[rec_off];
        let maj = buf[rec_off + 1];
        let min = buf[rec_off + 2];
        let rlen = u16::from_be_bytes([buf[rec_off + 3], buf[rec_off + 4]]) as usize;
        if ctype != TLS_CONTENT_TYPE_HANDSHAKE
            || maj != 0x03
            || min > 0x04
            || rlen == 0
            || rlen > TLS_MAX_RECORD_PAYLOAD
        {
            return L7InspectDecision::Deny;
        }
        let rec_body_start = rec_off + 5;
        let Some(rec_end) = rec_body_start.checked_add(rlen) else {
            return L7InspectDecision::Deny;
        };
        if rec_end > buf.len() {
            return L7InspectDecision::NeedMore;
        }
        let payload = &buf[rec_body_start..rec_end];
        if rec_off == 0 && payload.len() >= 4 {
            if payload[0] != TLS_HANDSHAKE_CLIENT_HELLO {
                return L7InspectDecision::Deny;
            }
            let hs_len = ((payload[1] as usize) << 16)
                | ((payload[2] as usize) << 8)
                | (payload[3] as usize);
            let total = match hs_len.checked_add(4) {
                Some(t) if t <= MAX_L7_INSPECT_BYTES => t,
                _ => return L7InspectDecision::Deny,
            };
            hs_total_needed = Some(total);
            if payload.len() >= total {
                borrowed_hs = Some(&payload[..total]);
                break;
            }
        }
        let hs_buf = owned_hs.get_or_insert_with(|| Vec::with_capacity(rlen.min(MAX_L7_INSPECT_BYTES)));
        if hs_buf.len().saturating_add(payload.len()) > MAX_L7_INSPECT_BYTES {
            return L7InspectDecision::Deny;
        }
        hs_buf.extend_from_slice(payload);
        if hs_total_needed.is_none() && hs_buf.len() >= 4 {
            if hs_buf[0] != TLS_HANDSHAKE_CLIENT_HELLO {
                return L7InspectDecision::Deny;
            }
            let hs_len =
                ((hs_buf[1] as usize) << 16) | ((hs_buf[2] as usize) << 8) | (hs_buf[3] as usize);
            let total = match hs_len.checked_add(4) {
                Some(t) if t <= MAX_L7_INSPECT_BYTES => t,
                _ => return L7InspectDecision::Deny,
            };
            hs_total_needed = Some(total);
        }
        if let Some(total) = hs_total_needed {
            if hs_buf.len() >= total {
                break;
            }
        }
        rec_off = rec_end;
    }

    let hs = if let Some(b) = borrowed_hs {
        b
    } else if let (Some(total), Some(v)) = (hs_total_needed, owned_hs.as_deref()) {
        if v.len() < total {
            return L7InspectDecision::NeedMore;
        }
        &v[..total]
    } else {
        return L7InspectDecision::NeedMore;
    };

    if hs.len() < 4 || hs[0] != TLS_HANDSHAKE_CLIENT_HELLO {
        return L7InspectDecision::Deny;
    }
    let body = &hs[4..];
    // client_version (2) + random (32) + session_id_len (1)
    if body.len() < 35 {
        return L7InspectDecision::Deny;
    }
    let sid_len = body[34] as usize;
    if sid_len > 32 {
        return L7InspectDecision::Deny;
    }
    let mut pos = 35usize + sid_len;
    let Some(cs_len_u16) = read_u16_be(body, pos) else {
        return L7InspectDecision::Deny;
    };
    let cs_len = cs_len_u16 as usize;
    if cs_len < 2 || !cs_len.is_multiple_of(2) {
        return L7InspectDecision::Deny;
    }
    pos = match pos.checked_add(2).and_then(|p| p.checked_add(cs_len)) {
        Some(p) if p < body.len() => p,
        _ => return L7InspectDecision::Deny,
    };
    let comp_len = body[pos] as usize;
    if comp_len == 0 {
        return L7InspectDecision::Deny;
    }
    pos = match pos.checked_add(1).and_then(|p| p.checked_add(comp_len)) {
        Some(p) if p <= body.len() => p,
        _ => return L7InspectDecision::Deny,
    };
    if pos == body.len() {
        // No extensions -> no SNI.
        return L7InspectDecision::Deny;
    }
    let Some(exts_len_u16) = read_u16_be(body, pos) else {
        return L7InspectDecision::Deny;
    };
    let exts_start = pos + 2;
    let exts_end = match exts_start.checked_add(exts_len_u16 as usize) {
        Some(end) if end == body.len() => end,
        _ => return L7InspectDecision::Deny,
    };

    let mut ext_pos = exts_start;
    let mut sni: Option<String> = None;
    while ext_pos < exts_end {
        let (Some(ext_type), Some(ext_len_u16)) =
            (read_u16_be(body, ext_pos), read_u16_be(body, ext_pos + 2))
        else {
            return L7InspectDecision::Deny;
        };
        let edata_start = ext_pos + 4;
        let edata_end = match edata_start.checked_add(ext_len_u16 as usize) {
            Some(e) if e <= exts_end => e,
            _ => return L7InspectDecision::Deny,
        };
        let edata = &body[edata_start..edata_end];

        // Fail closed on TLS ECH (0xfe0d) anywhere in the extension list.
        if ext_type == TLS_EXT_ECH {
            return L7InspectDecision::Deny;
        }

        if ext_type == TLS_EXT_SERVER_NAME {
            if sni.is_some() || edata.len() < 2 {
                return L7InspectDecision::Deny;
            }
            let list_len = read_u16_be(edata, 0).unwrap_or(0) as usize;
            if list_len + 2 != edata.len() {
                return L7InspectDecision::Deny;
            }
            let mut spos = 2usize;
            while spos < edata.len() {
                let name_type = *edata.get(spos).unwrap_or(&0xff);
                let Some(nlen_u16) = read_u16_be(edata, spos + 1) else {
                    return L7InspectDecision::Deny;
                };
                let nstart = spos + 3;
                let nend = match nstart.checked_add(nlen_u16 as usize) {
                    Some(e) if e <= edata.len() => e,
                    _ => return L7InspectDecision::Deny,
                };
                if name_type != 0 || sni.is_some() {
                    return L7InspectDecision::Deny;
                }
                let Ok(raw_host) = std::str::from_utf8(&edata[nstart..nend]) else {
                    return L7InspectDecision::Deny;
                };
                let Some(norm) = normalize_fqdn(raw_host) else {
                    return L7InspectDecision::Deny;
                };
                sni = Some(norm);
                spos = nend;
            }
        }
        ext_pos = edata_end;
    }

    match sni {
        Some(host) => L7InspectDecision::Allow(host),
        None => L7InspectDecision::Deny,
    }
}

fn parse_http_host_value_for_port(raw: &str, expected_port: Option<u16>) -> Option<String> {
    let trimmed = raw.trim_matches(|c| c == ' ' || c == '\t');
    if trimmed.is_empty() || trimmed.contains('@') || trimmed.starts_with('[') {
        return None;
    }
    let host_part = if let Some((h, port_s)) = trimmed.split_once(':') {
        if port_s.is_empty()
            || port_s.len() > 5
            || port_s.starts_with('0')
            || port_s.contains(':')
            || !port_s.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let port: u16 = port_s.parse().ok()?;
        if port == 0 {
            return None;
        }
        if let Some(exp) = expected_port {
            if port != exp {
                return None;
            }
        }
        h
    } else {
        trimmed
    };
    normalize_fqdn(host_part)
}

const MAX_HTTP_BODY_LEN: u64 = i64::MAX as u64;

fn is_valid_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_'
                | b'`' | b'|' | b'~'
        )
}

fn is_valid_http_field_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && s.bytes().all(is_valid_http_tchar)
}

fn validate_http_request_target(
    method: &str,
    target: &str,
    expected_port: Option<u16>,
) -> Result<Option<String>, ()> {
    if target.is_empty() || !target.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(());
    }
    if target.starts_with('/') {
        return Ok(None);
    }
    if target == "*" && method.eq_ignore_ascii_case("OPTIONS") {
        return Ok(None);
    }
    match extract_absolute_uri_host(target, expected_port) {
        Some(Ok(h)) => Ok(Some(h)),
        _ => Err(()),
    }
}

fn extract_absolute_uri_host(target: &str, expected_port: Option<u16>) -> Option<Result<String, ()>> {
    let rest = if target.len() >= 7 && target[..7].eq_ignore_ascii_case("http://") {
        &target[7..]
    } else if target.len() >= 8 && target[..8].eq_ignore_ascii_case("https://") {
        &target[8..]
    } else {
        return None;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    match parse_http_host_value_for_port(authority, expected_port) {
        Some(h) => Some(Ok(h)),
        None => Some(Err(())),
    }
}

/// Streaming validator for a single RFC 9112 chunked HTTP/1.1 request body.
/// Rejects malformed framing and any trailing pipelined/keep-alive bytes after the
/// terminating `0\r\n...\r\n` sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChunkedBodyTracker {
    SizeLine {
        size: u64,
        has_digit: bool,
        in_ext: bool,
        line_len: usize,
        saw_cr: bool,
    },
    ChunkData(u64),
    DataCr,
    DataLf,
    Trailer {
        line_len: usize,
        saw_cr: bool,
        count: usize,
    },
    Done,
}

impl ChunkedBodyTracker {
    pub const fn new() -> Self {
        Self::SizeLine {
            size: 0,
            has_digit: false,
            in_ext: false,
            line_len: 0,
            saw_cr: false,
        }
    }

    pub fn feed(&mut self, data: &[u8]) -> Result<(), ()> {
        let mut i = 0usize;
        while i < data.len() {
            match self {
                Self::SizeLine {
                    size,
                    has_digit,
                    in_ext,
                    line_len,
                    saw_cr,
                } => {
                    let b = data[i];
                    i += 1;
                    if *saw_cr {
                        if b != b'\n' || !*has_digit {
                            return Err(());
                        }
                        let sz = *size;
                        if sz == 0 {
                            *self = Self::Trailer {
                                line_len: 0,
                                saw_cr: false,
                                count: 0,
                            };
                        } else {
                            *self = Self::ChunkData(sz);
                        }
                        continue;
                    }
                    if b == b'\r' {
                        *saw_cr = true;
                        continue;
                    }
                    if b == b'\n' {
                        return Err(());
                    }
                    *line_len += 1;
                    if *line_len > 1024 {
                        return Err(());
                    }
                    if !*in_ext {
                        if b == b';' {
                            if !*has_digit {
                                return Err(());
                            }
                            *in_ext = true;
                        } else if let Some(d) = (b as char).to_digit(16) {
                            let next_size = size
                                .checked_mul(16)
                                .and_then(|v| v.checked_add(d as u64))
                                .ok_or(())?;
                            if next_size > MAX_HTTP_BODY_LEN {
                                return Err(());
                            }
                            *size = next_size;
                            *has_digit = true;
                        } else {
                            return Err(());
                        }
                    } else if b == 0 || (b < 0x20 && b != b'\t') || b == 0x7f {
                        return Err(());
                    }
                }
                Self::ChunkData(rem) => {
                    let avail = (data.len() - i) as u64;
                    let take = avail.min(*rem);
                    *rem -= take;
                    i += take as usize;
                    if *rem == 0 {
                        *self = Self::DataCr;
                    }
                }
                Self::DataCr => {
                    if data[i] != b'\r' {
                        return Err(());
                    }
                    i += 1;
                    *self = Self::DataLf;
                }
                Self::DataLf => {
                    if data[i] != b'\n' {
                        return Err(());
                    }
                    i += 1;
                    *self = Self::new();
                }
                Self::Trailer {
                    line_len,
                    saw_cr,
                    count,
                } => {
                    let b = data[i];
                    i += 1;
                    if *saw_cr {
                        if b != b'\n' {
                            return Err(());
                        }
                        if *line_len == 0 {
                            *self = Self::Done;
                        } else {
                            *count += 1;
                            if *count > 64 {
                                return Err(());
                            }
                            *line_len = 0;
                            *saw_cr = false;
                        }
                        continue;
                    }
                    if b == b'\r' {
                        *saw_cr = true;
                        continue;
                    }
                    if b == 0 || (b < 0x20 && b != b'\t') || b == 0x7f {
                        return Err(());
                    }
                    *line_len += 1;
                    if *line_len > 4096 {
                        return Err(());
                    }
                }
                Self::Done => return Err(()),
            }
        }
        Ok(())
    }
}

/// Enforces single-request framing on an HTTP/1.x `allow-domain=` TCP stream so neither
/// pipelined bytes nor keep-alive follow-up requests can bypass `Host:` inspection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpBodyFraming {
    FixedRemaining(u64),
    Chunked(ChunkedBodyTracker),
}

impl HttpBodyFraming {
    pub fn consume(&mut self, data: &[u8]) -> Result<(), ()> {
        if data.is_empty() {
            return Ok(());
        }
        match self {
            Self::FixedRemaining(rem) => {
                let n = data.len() as u64;
                if n > *rem {
                    return Err(());
                }
                *rem -= n;
                Ok(())
            }
            Self::Chunked(tracker) => tracker.feed(data),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpInspectOutcome {
    NeedMore,
    Deny,
    Allow {
        host: String,
        rewritten: Vec<u8>,
        framing: HttpBodyFraming,
    },
}

fn is_valid_http_method_token(s: &str) -> bool {
    !s.is_empty() && s.len() <= 16 && s.bytes().all(is_valid_http_tchar)
}

fn parse_strict_content_length(raw: &str) -> Option<u64> {
    let trimmed = raw.trim_matches(|c| c == ' ' || c == '\t');
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let val = trimmed.parse::<u64>().ok()?;
    (val <= MAX_HTTP_BODY_LEN).then_some(val)
}

/// Parses an HTTP/1.x request up to `\r\n\r\n`, validating `Host:` (and optional `:port`
/// strictly matching `expected_port`), rejecting `CONNECT`, `Upgrade`, `CL`+`TE` smuggling,
/// duplicate `Host`/`Content-Length`/`Transfer-Encoding`, pipelined bytes beyond request 1,
/// and rewriting headers to enforce `Connection: close`.
pub fn inspect_http_request_with_framing(buf: &[u8], expected_port: u16) -> HttpInspectOutcome {
    if buf.is_empty() {
        return HttpInspectOutcome::NeedMore;
    }
    let hdr_end_opt = buf.windows(4).position(|w| w == b"\r\n\r\n");
    let scan_slice = match hdr_end_opt {
        Some(end) => &buf[..end],
        None => buf,
    };
    // Reject NUL or unexpected control characters in header bytes (outside CR, LF, HTAB).
    for &b in scan_slice {
        if b == 0 || (b < 0x20 && b != b'\r' && b != b'\n' && b != b'\t') || b == 0x7f {
            return HttpInspectOutcome::Deny;
        }
    }

    // Reject invalid request lines as soon as the first CRLF arrives (or if the method
    // prefix already exceeds the valid token bound), so non-HTTP protocols fail closed early.
    if let Some(first_crlf) = scan_slice.windows(2).position(|w| w == b"\r\n") {
        let Ok(req_line) = std::str::from_utf8(&scan_slice[..first_crlf]) else {
            return HttpInspectOutcome::Deny;
        };
        if req_line.contains('\r') || req_line.contains('\n') {
            return HttpInspectOutcome::Deny;
        }
        let mut parts = req_line.split(' ');
        let (Some(method), Some(target), Some(version), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return HttpInspectOutcome::Deny;
        };
        if !is_valid_http_method_token(method)
            || method.eq_ignore_ascii_case("CONNECT")
            || target.is_empty()
            || !matches!(version, "HTTP/1.0" | "HTTP/1.1")
        {
            return HttpInspectOutcome::Deny;
        }
    } else if scan_slice.len() >= 17 && !scan_slice[..17].contains(&b' ') {
        return HttpInspectOutcome::Deny;
    }

    let Some(hdr_end_rel) = hdr_end_opt else {
        return if buf.len() >= MAX_L7_INSPECT_BYTES {
            HttpInspectOutcome::Deny
        } else {
            HttpInspectOutcome::NeedMore
        };
    };
    let Ok(header_text) = std::str::from_utf8(&buf[..hdr_end_rel]) else {
        return HttpInspectOutcome::Deny;
    };
    let mut lines = header_text.split("\r\n");
    let Some(req_line) = lines.next() else {
        return HttpInspectOutcome::Deny;
    };
    if req_line.contains('\r') || req_line.contains('\n') {
        return HttpInspectOutcome::Deny;
    }
    let mut req_parts = req_line.split(' ');
    let (Some(method), Some(target), Some(version), None) = (
        req_parts.next(),
        req_parts.next(),
        req_parts.next(),
        req_parts.next(),
    ) else {
        return HttpInspectOutcome::Deny;
    };
    if !is_valid_http_method_token(method) || method.eq_ignore_ascii_case("CONNECT") {
        return HttpInspectOutcome::Deny;
    }
    if target.is_empty() || !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        return HttpInspectOutcome::Deny;
    }
    let Ok(abs_uri_host) = validate_http_request_target(method, target, Some(expected_port)) else {
        return HttpInspectOutcome::Deny;
    };

    let mut host_header: Option<String> = None;
    let mut content_length: Option<u64> = None;
    let mut is_chunked = false;
    let mut kept_headers: Vec<&str> = Vec::new();
    for line in lines {
        if line.is_empty() || line.contains('\r') || line.contains('\n') {
            return HttpInspectOutcome::Deny;
        }
        // Reject obs-fold continuation lines.
        if line.starts_with(' ') || line.starts_with('\t') {
            return HttpInspectOutcome::Deny;
        }
        let Some((name, val)) = line.split_once(':') else {
            return HttpInspectOutcome::Deny;
        };
        // RFC 9110/9112: field-name must be a valid non-empty tchar token with no whitespace.
        if !is_valid_http_field_name(name) {
            return HttpInspectOutcome::Deny;
        }
        if name.eq_ignore_ascii_case("host") {
            if host_header.is_some() {
                return HttpInspectOutcome::Deny;
            }
            let Some(parsed) = parse_http_host_value_for_port(val, Some(expected_port)) else {
                return HttpInspectOutcome::Deny;
            };
            host_header = Some(parsed);
            kept_headers.push(line);
        } else if name.eq_ignore_ascii_case("upgrade") {
            return HttpInspectOutcome::Deny;
        } else if name.eq_ignore_ascii_case("connection") {
            for tok in val.split(',') {
                if tok.trim().eq_ignore_ascii_case("upgrade") {
                    return HttpInspectOutcome::Deny;
                }
            }
            // Strip client Connection header; we force Connection: close below.
        } else if name.eq_ignore_ascii_case("proxy-connection")
            || name.eq_ignore_ascii_case("keep-alive")
        {
            // Strip hop-by-hop keep-alive negotiation headers.
        } else if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() || is_chunked {
                return HttpInspectOutcome::Deny;
            }
            let Some(cl) = parse_strict_content_length(val) else {
                return HttpInspectOutcome::Deny;
            };
            content_length = Some(cl);
            kept_headers.push(line);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            // RFC 9112 Section 6.1: Transfer-Encoding is not valid in HTTP/1.0 requests.
            if version == "HTTP/1.0" || is_chunked || content_length.is_some() {
                return HttpInspectOutcome::Deny;
            }
            let te = val.trim_matches(|c| c == ' ' || c == '\t');
            if !te.eq_ignore_ascii_case("chunked") {
                return HttpInspectOutcome::Deny;
            }
            is_chunked = true;
            kept_headers.push(line);
        } else {
            kept_headers.push(line);
        }
    }

    let Some(host) = host_header else {
        return HttpInspectOutcome::Deny;
    };
    if let Some(ref uri_host) = abs_uri_host {
        if *uri_host != host {
            return HttpInspectOutcome::Deny;
        }
    }
    if (method.eq_ignore_ascii_case("HEAD") || method.eq_ignore_ascii_case("TRACE"))
        && (is_chunked || content_length.unwrap_or(0) > 0)
    {
        return HttpInspectOutcome::Deny;
    }

    let tail = &buf[hdr_end_rel + 4..];
    let framing = if is_chunked {
        let mut tracker = ChunkedBodyTracker::new();
        if tracker.feed(tail).is_err() {
            return HttpInspectOutcome::Deny;
        }
        HttpBodyFraming::Chunked(tracker)
    } else {
        let expected_body = content_length.unwrap_or(0);
        if (tail.len() as u64) > expected_body {
            // Reject pipelined bytes trailing the first request.
            return HttpInspectOutcome::Deny;
        }
        HttpBodyFraming::FixedRemaining(expected_body - tail.len() as u64)
    };

    let mut rewritten = Vec::with_capacity(buf.len() + 20);
    rewritten.extend_from_slice(req_line.as_bytes());
    rewritten.extend_from_slice(b"\r\n");
    for h in kept_headers {
        rewritten.extend_from_slice(h.as_bytes());
        rewritten.extend_from_slice(b"\r\n");
    }
    rewritten.extend_from_slice(b"Connection: close\r\n\r\n");
    rewritten.extend_from_slice(tail);

    HttpInspectOutcome::Allow {
        host,
        rewritten,
        framing,
    }
}

/// Parses an HTTP/1.x request up to `\r\n\r\n`, extracting and validating the `Host:` header
/// (rejecting `CONNECT`, duplicate `Host:` headers, control characters, mismatched `:port`,
/// pipelined follow-up bytes, and mismatched absolute-form request targets).
pub fn inspect_http_request_host(buf: &[u8]) -> L7InspectDecision {
    match inspect_http_request_with_framing(buf, 80) {
        HttpInspectOutcome::NeedMore => L7InspectDecision::NeedMore,
        HttpInspectOutcome::Deny => L7InspectDecision::Deny,
        HttpInspectOutcome::Allow { host, .. } => L7InspectDecision::Allow(host),
    }
}

/// Returns `true` when port-80 initial bytes should be inspected as plaintext HTTP/1.x
/// rather than a TLS `ClientHello`.
#[inline]
pub fn is_plaintext_http_l7(dst_port: u16, buf: &[u8]) -> bool {
    dst_port == 80 && !buf.is_empty() && buf[0] != TLS_CONTENT_TYPE_HANDSHAKE
}

/// Inspects initial guest TCP bytes on a domain-allowlisted connection:
/// - Port 80 accepts HTTP/1.x (`Host:`) or TLS (`0x16 0x03` ClientHello SNI).
/// - Port 443 and all other non-80 ports require a TLS `ClientHello` (`0x16 0x03`) with
///   valid SNI and no ECH (`0xfe0d`), failing closed on raw TCP/SSH/non-TLS protocols.
pub fn inspect_l7_initial_stream(dst_port: u16, buf: &[u8]) -> L7InspectDecision {
    if buf.is_empty() {
        return L7InspectDecision::NeedMore;
    }
    if is_plaintext_http_l7(dst_port, buf) {
        inspect_http_request_host(buf)
    } else {
        inspect_tls_client_hello(buf)
    }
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

    fn build_dns_query(id: u16, qname: &[u8], qtype: u16) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&id.to_be_bytes());
        p.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query, RD=1
        p.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        p.extend_from_slice(&0u16.to_be_bytes());
        p.extend_from_slice(&0u16.to_be_bytes());
        p.extend_from_slice(&0u16.to_be_bytes());
        p.extend_from_slice(qname);
        p.extend_from_slice(&qtype.to_be_bytes());
        p.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        p
    }

    fn build_tls_client_hello(
        sni: Option<&str>,
        pq_key_share_len: usize,
        key_share_before_sni: bool,
        include_ech: bool,
        multi_record_split_at: Option<usize>,
    ) -> Vec<u8> {
        let mut exts = Vec::new();
        let append_key_share = |out: &mut Vec<u8>| {
            if pq_key_share_len > 0 {
                out.extend_from_slice(&0x0033u16.to_be_bytes());
                out.extend_from_slice(&(pq_key_share_len as u16).to_be_bytes());
                out.resize(out.len() + pq_key_share_len, 0xab);
            }
        };
        let append_sni = |out: &mut Vec<u8>| {
            if let Some(host) = sni {
                let hbytes = host.as_bytes();
                let list_len = 3 + hbytes.len();
                let ext_len = 2 + list_len;
                out.extend_from_slice(&TLS_EXT_SERVER_NAME.to_be_bytes());
                out.extend_from_slice(&(ext_len as u16).to_be_bytes());
                out.extend_from_slice(&(list_len as u16).to_be_bytes());
                out.push(0); // host_name
                out.extend_from_slice(&(hbytes.len() as u16).to_be_bytes());
                out.extend_from_slice(hbytes);
            }
        };
        if key_share_before_sni {
            append_key_share(&mut exts);
            append_sni(&mut exts);
        } else {
            append_sni(&mut exts);
            append_key_share(&mut exts);
        }
        if include_ech {
            exts.extend_from_slice(&TLS_EXT_ECH.to_be_bytes());
            exts.extend_from_slice(&8u16.to_be_bytes());
            exts.extend_from_slice(&[0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0xaa, 0xbb]);
        }

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy client_version
        body.extend_from_slice(&[0x42; 32]); // random
        body.push(32); // session_id len
        body.extend_from_slice(&[0x11; 32]); // session_id
        body.extend_from_slice(&4u16.to_be_bytes()); // cipher_suites len
        body.extend_from_slice(&[0x13, 0x01, 0x13, 0x02]);
        body.push(1); // compression_methods len
        body.push(0); // null compression
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = Vec::with_capacity(4 + body.len());
        hs.push(TLS_HANDSHAKE_CLIENT_HELLO);
        let blen = body.len();
        hs.push(((blen >> 16) & 0xff) as u8);
        hs.push(((blen >> 8) & 0xff) as u8);
        hs.push((blen & 0xff) as u8);
        hs.extend_from_slice(&body);

        let mut out = Vec::new();
        if let Some(split) = multi_record_split_at {
            let s = split.min(hs.len());
            for chunk in [&hs[..s], &hs[s..]] {
                if chunk.is_empty() {
                    continue;
                }
                out.extend_from_slice(&[TLS_CONTENT_TYPE_HANDSHAKE, 0x03, 0x01]);
                out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
                out.extend_from_slice(chunk);
            }
        } else {
            out.extend_from_slice(&[TLS_CONTENT_TYPE_HANDSHAKE, 0x03, 0x01]);
            out.extend_from_slice(&(hs.len() as u16).to_be_bytes());
            out.extend_from_slice(&hs);
        }
        out
    }

    #[test]
    fn allow_domain_trie_exact_wildcard_validation_and_hardened_isolation() {
        let pol = EgressPolicy::from_spec(
            "allowlist,allow-domain=pypi.org,allow-domain=*.github.com,allow-domain=Example.NET.",
        )
        .unwrap();
        assert!(pol.has_domain_allowlist());
        assert_eq!(pol.allow_domains.len(), 3);

        // Exact matching (case-insensitive + optional trailing dot).
        assert!(pol.matches_allow_domain("pypi.org"));
        assert!(pol.matches_allow_domain("PyPI.ORG."));
        assert!(pol.matches_allow_domain("example.net"));
        assert!(!pol.matches_allow_domain("files.pypi.org"));
        assert!(!pol.matches_allow_domain("evilpypi.org"));

        // Wildcard matching: 1+ subdomains of any depth, never bare apex or suffix-spoof.
        assert!(pol.matches_allow_domain("api.github.com"));
        assert!(pol.matches_allow_domain("API.GitHub.com."));
        assert!(pol.matches_allow_domain("a.b.c.d.e.f.g.h.github.com"));
        assert!(!pol.matches_allow_domain("github.com"));
        assert!(!pol.matches_allow_domain("evilgithub.com"));
        assert!(!pol.matches_allow_domain("github.com.evil.org"));

        // Raw IP access stays denied when not matched by allow= CIDR.
        assert!(!pol.allows_direct_ipv4(Ipv4Addr::new(151, 101, 0, 223)));
        assert!(pol.allows_domain_resolved_ipv4(Ipv4Addr::new(151, 101, 0, 223)));
        assert!(!pol.allows_domain_resolved_ipv4(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(!pol.allows_domain_resolved_ipv4(Ipv4Addr::new(169, 254, 169, 254)));
        assert!(!pol.allows_domain_resolved_ipv4(Ipv4Addr::new(127, 0, 0, 1)));

        // Hardened isolation accepts allowlist + allow-domain= and selects safe public DNS.
        assert!(pol.validate_for_hardened_isolation().is_ok());
        let host_priv = [Ipv4Addr::new(127, 0, 0, 53), Ipv4Addr::new(192, 168, 1, 1)];
        assert_eq!(
            pol.resolve_dns_upstreams(&host_priv),
            DEFAULT_PUBLIC_DNS_V4.to_vec()
        );
        let pol_pub_dns =
            EgressPolicy::from_spec("allowlist,allow-domain=pypi.org,dns=1.1.1.1").unwrap();
        assert_eq!(
            pol_pub_dns.resolve_dns_upstreams(&host_priv),
            vec![Ipv4Addr::new(1, 1, 1, 1)]
        );
        assert!(EgressPolicy::from_spec("allowlist,allow-domain=pypi.org,dns=10.0.0.53").is_err());

        // Strict fail-closed validation of malformed domain patterns.
        let too_long_label = format!("{}.example.com", "a".repeat(64));
        let too_long_fqdn = format!(
            "{}.{}.{}.{}.com",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(63)
        );
        for bad in [
            "allowlist,allow-domain=*",
            "allowlist,allow-domain=*.",
            "allowlist,allow-domain=*.com",
            "allowlist,allow-domain=*.*",
            "allowlist,allow-domain=*.*.github.com",
            "allowlist,allow-domain=api.*.github.com",
            "allowlist,allow-domain=foo*.github.com",
            "allowlist,allow-domain=.github.com",
            "allowlist,allow-domain=pypi..org",
            "allowlist,allow-domain=pypi.org..",
            "allowlist,allow-domain=-bad.example.com",
            "allowlist,allow-domain=bad-.example.com",
            "allowlist,allow-domain=1.2.3.4",
            "allowlist,allow-domain=*.1.2.3",
            "allowlist,allow-domain=::1",
            "allowlist,allow-domain=localhost",
            "allowlist,allow-domain=bad_underscore.example.com",
            "allowlist,allow-domain=bad\nline.example.com",
            "allowlist,allow-domain=bad space.example.com",
            "none,allow-domain=pypi.org",
            &format!("allowlist,allow-domain={too_long_label}"),
            &format!("allowlist,allow-domain={too_long_fqdn}"),
        ] {
            assert!(
                EgressPolicy::from_spec(bad).is_err(),
                "expected malformed allow-domain spec '{bad}' to fail closed"
            );
        }
    }

    #[test]
    fn dns_query_filter_ech_svcb_stripping_cname_and_anti_rebinding() {
        let pol =
            EgressPolicy::from_spec("allowlist,allow-domain=pypi.org,allow-domain=*.github.com")
                .unwrap();

        // Outgoing DNS query filter allows matching QNAMEs and refuses disallowed ones.
        let q_ok = build_dns_query(0x1111, b"\x04PyPI\x03org\x00", DNS_TYPE_A);
        assert_eq!(filter_dns_query(&q_ok, &pol), DnsFilterDecision::Allow);

        let q_wild = build_dns_query(0x1112, b"\x03api\x06github\x03com\x00", DNS_TYPE_A);
        assert_eq!(filter_dns_query(&q_wild, &pol), DnsFilterDecision::Allow);

        let q_apex = build_dns_query(0x1113, b"\x06github\x03com\x00", DNS_TYPE_A);
        match filter_dns_query(&q_apex, &pol) {
            DnsFilterDecision::Refuse(refused) => {
                assert_eq!(&refused[0..2], &0x1113u16.to_be_bytes());
                assert_eq!(
                    u16::from_be_bytes([refused[2], refused[3]]) & 0x000f,
                    DNS_RCODE_REFUSED
                );
            }
            other => panic!("expected REFUSED for bare apex github.com, got {other:?}"),
        }

        let q_evil = build_dns_query(0x1114, b"\x04evil\x03com\x00", DNS_TYPE_A);
        assert!(matches!(
            filter_dns_query(&q_evil, &pol),
            DnsFilterDecision::Refuse(_)
        ));
        assert_eq!(filter_dns_query(&[0u8; 4], &pol), DnsFilterDecision::Drop);

        // CNAME chain in Answer section maps resolved public IP back to question QNAME.
        let mut cname_reply = Vec::new();
        cname_reply.extend_from_slice(&0x2222u16.to_be_bytes());
        cname_reply.extend_from_slice(&0x8180u16.to_be_bytes());
        cname_reply.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        cname_reply.extend_from_slice(&2u16.to_be_bytes()); // ANCOUNT (CNAME + A)
        cname_reply.extend_from_slice(&0u16.to_be_bytes());
        cname_reply.extend_from_slice(&0u16.to_be_bytes());
        cname_reply.extend_from_slice(b"\x04pypi\x03org\x00");
        cname_reply.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
        cname_reply.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        // Answer 1: pypi.org CNAME edge.fastly.net
        let cname_target = b"\x04edge\x06fastly\x03net\x00";
        cname_reply.extend_from_slice(&[0xc0, 0x0c]);
        cname_reply.extend_from_slice(&DNS_TYPE_CNAME.to_be_bytes());
        cname_reply.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        cname_reply.extend_from_slice(&300u32.to_be_bytes());
        cname_reply.extend_from_slice(&(cname_target.len() as u16).to_be_bytes());
        let target_off = cname_reply.len();
        cname_reply.extend_from_slice(cname_target);
        // Answer 2: pointer to edge.fastly.net -> A 151.101.0.223 (TTL 180)
        cname_reply.extend_from_slice(&[(0xc0 | ((target_off >> 8) as u8)), target_off as u8]);
        cname_reply.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
        cname_reply.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        cname_reply.extend_from_slice(&180u32.to_be_bytes());
        cname_reply.extend_from_slice(&4u16.to_be_bytes());
        cname_reply.extend_from_slice(&[151, 101, 0, 223]);

        match process_dns_reply(&cname_reply, &pol) {
            DnsReplyOutcome::Allow(resolved) => {
                assert_eq!(
                    resolved,
                    vec![ResolvedDomainIp {
                        domain: "pypi.org".to_string(),
                        ip: Ipv4Addr::new(151, 101, 0, 223),
                        ttl_secs: 180,
                    }]
                );
            }
            other => panic!("expected Allow with CNAME-resolved IP, got {other:?}"),
        }

        // HTTPS RR carrying mandatory=[1,5], alpn(1), ipv4hint(4), and ech(5) + subsequent
        // compressed A RR: ECH key 5 must be stripped without breaking the subsequent RR.
        let mut https_reply = Vec::new();
        https_reply.extend_from_slice(&0x3333u16.to_be_bytes());
        https_reply.extend_from_slice(&0x8180u16.to_be_bytes());
        https_reply.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        https_reply.extend_from_slice(&2u16.to_be_bytes()); // ANCOUNT (HTTPS + A)
        https_reply.extend_from_slice(&0u16.to_be_bytes());
        https_reply.extend_from_slice(&0u16.to_be_bytes());
        https_reply.extend_from_slice(b"\x03api\x06github\x03com\x00");
        https_reply.extend_from_slice(&DNS_TYPE_HTTPS.to_be_bytes());
        https_reply.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        // Answer 1: HTTPS RR with ECH key 5 + ipv4hint 140.82.121.6
        https_reply.extend_from_slice(&[0xc0, 0x0c]);
        https_reply.extend_from_slice(&DNS_TYPE_HTTPS.to_be_bytes());
        https_reply.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        https_reply.extend_from_slice(&120u32.to_be_bytes());
        let mut rdata = Vec::new();
        rdata.extend_from_slice(&1u16.to_be_bytes()); // priority=1
        rdata.push(0); // target=.
        // key 0 (mandatory): keys 1 (alpn) and 5 (ech)
        rdata.extend_from_slice(&DNS_SVCPARAM_MANDATORY.to_be_bytes());
        rdata.extend_from_slice(&4u16.to_be_bytes());
        rdata.extend_from_slice(&1u16.to_be_bytes());
        rdata.extend_from_slice(&DNS_SVCPARAM_ECH.to_be_bytes());
        // key 1 (alpn): "h2"
        rdata.extend_from_slice(&1u16.to_be_bytes());
        rdata.extend_from_slice(&3u16.to_be_bytes());
        rdata.extend_from_slice(&[2, b'h', b'2']);
        // key 4 (ipv4hint): 140.82.121.6
        rdata.extend_from_slice(&DNS_SVCPARAM_IPV4HINT.to_be_bytes());
        rdata.extend_from_slice(&4u16.to_be_bytes());
        rdata.extend_from_slice(&[140, 82, 121, 6]);
        // key 5 (ech): 16-byte dummy ECHConfigList
        rdata.extend_from_slice(&DNS_SVCPARAM_ECH.to_be_bytes());
        rdata.extend_from_slice(&16u16.to_be_bytes());
        rdata.extend_from_slice(&[0xee; 16]);
        https_reply.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        https_reply.extend_from_slice(&rdata);
        // Answer 2: compressed pointer to offset 12 -> A 140.82.121.5
        https_reply.extend_from_slice(&[0xc0, 0x0c]);
        https_reply.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
        https_reply.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        https_reply.extend_from_slice(&60u32.to_be_bytes());
        https_reply.extend_from_slice(&4u16.to_be_bytes());
        https_reply.extend_from_slice(&[140, 82, 121, 5]);

        match process_dns_reply(&https_reply, &pol) {
            DnsReplyOutcome::Rewrite { packet, resolved } => {
                assert!(resolved.iter().any(|r| r.ip == Ipv4Addr::new(140, 82, 121, 6)));
                assert!(resolved.iter().any(|r| r.ip == Ipv4Addr::new(140, 82, 121, 5)));
                // Re-processing the rewritten packet must report Allow (no ECH left) and valid RRs.
                match process_dns_reply(&packet, &pol) {
                    DnsReplyOutcome::Allow(resolved2) => {
                        assert_eq!(resolved2, resolved);
                    }
                    other => panic!("expected rewritten packet to parse cleanly with no ECH, got {other:?}"),
                }
            }
            other => panic!("expected Rewrite stripping ECH key 5, got {other:?}"),
        }

        // Anti-rebinding still blocks an allowed domain resolving to RFC 1918 / IMDS / loopback.
        for bad_ip in [
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(169, 254, 169, 254),
            Ipv4Addr::new(127, 0, 0, 1),
        ] {
            let rebind = build_dns_a_reply(0x4444, b"\x04pypi\x03org\x00", bad_ip);
            assert!(
                matches!(process_dns_reply(&rebind, &pol), DnsReplyOutcome::Refuse(_)),
                "expected allowed domain resolving to {bad_ip} to be refused"
            );
        }
        let rebind_v6 = build_dns_aaaa_reply(
            0x4445,
            b"\x04pypi\x03org\x00",
            "::ffff:10.0.0.1".parse().unwrap(),
        );
        assert!(matches!(
            process_dns_reply(&rebind_v6, &pol),
            DnsReplyOutcome::Refuse(_)
        ));
    }

    #[test]
    fn domain_ip_cache_clamps_ttl_supports_shared_cdn_and_evicts_lru() {
        let mut cache = DomainIpCache::new();
        let t0 = Instant::now();
        let cdn_ip = Ipv4Addr::new(151, 101, 0, 223);

        // TTL=0 clamps up to 10s; TTL=86400 clamps down to 3600s.
        cache.record(cdn_ip, "pypi.org", 0, t0);
        cache.record(cdn_ip, "files.pythonhosted.org", 86400, t0);
        assert!(cache.allows_ip_for_host(cdn_ip, "pypi.org", t0 + Duration::from_secs(9)));
        assert!(!cache.allows_ip_for_host(cdn_ip, "pypi.org", t0 + Duration::from_secs(10)));
        assert!(cache.allows_ip_for_host(
            cdn_ip,
            "files.pythonhosted.org",
            t0 + Duration::from_secs(3599)
        ));
        assert!(!cache.allows_ip_for_host(
            cdn_ip,
            "files.pythonhosted.org",
            t0 + Duration::from_secs(3600)
        ));

        // Fill cache to 4,096 entries, touch ip #0, insert #4,096 -> evicts #1 (LRU) and keeps #0.
        let mut lru = DomainIpCache::new();
        for i in 0..MAX_DOMAIN_IP_CACHE_ENTRIES {
            let ip = Ipv4Addr::new(1, 1, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8);
            lru.record(ip, "api.github.com", 60, t0);
        }
        assert_eq!(lru.len(), MAX_DOMAIN_IP_CACHE_ENTRIES);
        let ip0 = Ipv4Addr::new(1, 1, 0, 0);
        let ip1 = Ipv4Addr::new(1, 1, 0, 1);
        assert!(lru.contains_active_ip(ip0, t0));
        let ip_new = Ipv4Addr::new(9, 9, 9, 9);
        lru.record(ip_new, "pypi.org", 60, t0);
        assert_eq!(lru.len(), MAX_DOMAIN_IP_CACHE_ENTRIES);
        assert!(lru.contains_active_ip(ip0, t0));
        assert!(lru.contains_active_ip(ip_new, t0));
        assert!(!lru.contains_active_ip(ip1, t0));
    }

    #[test]
    fn tls_pq_split_client_hello_ech_rejection_and_http_host_inspection() {
        // Post-quantum X25519MLKEM768 ClientHello (> 1,556 B, exceeding 1,500 B MTU) with
        // key_share BEFORE SNI, fed 1 byte at a time to verify full TCP reassembly.
        let pq_ch = build_tls_client_hello(Some("API.GitHub.com"), 1480, true, false, None);
        assert!(pq_ch.len() >= 1556, "expected PQ ClientHello >= 1556 B, got {}", pq_ch.len());
        for end in 0..pq_ch.len() {
            assert_eq!(
                inspect_l7_initial_stream(443, &pq_ch[..end]),
                L7InspectDecision::NeedMore,
                "expected NeedMore at split offset {end}"
            );
        }
        assert_eq!(
            inspect_l7_initial_stream(443, &pq_ch),
            L7InspectDecision::Allow("api.github.com".to_string())
        );

        // Multi-record TLS split (even splitting inside the 4-byte handshake header).
        let multi_rec = build_tls_client_hello(Some("pypi.org"), 1258, true, false, Some(2));
        assert_eq!(
            inspect_l7_initial_stream(443, &multi_rec),
            L7InspectDecision::Allow("pypi.org".to_string())
        );

        // TLS ECH (0xfe0d) AFTER SNI must fail closed.
        let with_ech = build_tls_client_hello(Some("api.github.com"), 64, false, true, None);
        assert_eq!(
            inspect_l7_initial_stream(443, &with_ech),
            L7InspectDecision::Deny
        );

        // Missing SNI, IP-literal SNI, and raw SSH/non-TLS bytes fail closed.
        let no_sni = build_tls_client_hello(None, 64, false, false, None);
        assert_eq!(inspect_l7_initial_stream(443, &no_sni), L7InspectDecision::Deny);
        let ip_sni = build_tls_client_hello(Some("93.184.216.34"), 64, false, false, None);
        assert_eq!(inspect_l7_initial_stream(443, &ip_sni), L7InspectDecision::Deny);
        assert_eq!(
            inspect_l7_initial_stream(443, b"GET / HTTP/1.1\r\nHost: pypi.org\r\n\r\n"),
            L7InspectDecision::Deny
        );
        assert_eq!(
            inspect_l7_initial_stream(22, b"SSH-2.0-OpenSSH_9.6\r\n"),
            L7InspectDecision::Deny
        );

        // HTTP/1.1 Host: header inspection on port 80 (1-byte split + :port stripping).
        let req = b"GET /simple/ HTTP/1.1\r\nHost: PyPI.Org:80\r\nUser-Agent: pip\r\n\r\n";
        for end in 0..req.len() {
            assert_eq!(
                inspect_l7_initial_stream(80, &req[..end]),
                L7InspectDecision::NeedMore
            );
        }
        assert_eq!(
            inspect_l7_initial_stream(80, req),
            L7InspectDecision::Allow("pypi.org".to_string())
        );

        // HTTP smuggling & bypass attempts fail closed.
        for bad_http in [
            b"GET / HTTP/1.1\r\nHost: pypi.org\r\nHost: evil.com\r\n\r\n".as_slice(),
            b"CONNECT pypi.org:443 HTTP/1.1\r\nHost: pypi.org:443\r\n\r\n".as_slice(),
            b"GET http://evil.com/ HTTP/1.1\r\nHost: pypi.org\r\n\r\n".as_slice(),
            b"GET / HTTP/1.1\r\nHost: 151.101.0.223\r\n\r\n".as_slice(),
            b"GET / HTTP/1.1\r\nUser-Agent: nohost\r\n\r\n".as_slice(),
            b"SSH-2.0-OpenSSH_9.6\r\n".as_slice(),
        ] {
            assert_eq!(
                inspect_l7_initial_stream(80, bad_http),
                L7InspectDecision::Deny,
                "expected HTTP inspection to deny {:?}",
                String::from_utf8_lossy(bad_http)
            );
        }
    }

    #[test]
    fn bandwidth_pacer_and_policy_governance_options() {
        let pol = EgressPolicy::from_spec(
            "public-only,max-egress-bps=250000000,max-ingress-bps=100000000,max-egress-bytes=536870912000,deny-port=25,deny-port=465,deny-port=587",
        )
        .unwrap();
        assert_eq!(pol.max_egress_bps, 250_000_000);
        assert_eq!(pol.max_ingress_bps, 100_000_000);
        assert_eq!(pol.max_egress_bytes, 536_870_912_000);
        assert!(pol.is_port_denied(25));
        assert!(pol.is_port_denied(465));
        assert!(pol.is_port_denied(587));
        assert!(!pol.is_port_denied(443));
        assert!(pol.validate_for_hardened_isolation().is_ok());

        let pol_list = EgressPolicy::from_spec("public-only,deny-ports=25;465+587:2525").unwrap();
        for p in [25, 465, 587, 2525] {
            assert!(pol_list.is_port_denied(p));
        }

        // 250 Mbps = 31,250,000 B/s with 250 ms burst = 7,812,500 B.
        let mut pacer = BandwidthPacer::new(250_000_000);
        assert!(pacer.is_enabled());
        assert_eq!(pacer.bytes_per_sec() as u64, 31_250_000);
        assert_eq!(pacer.burst_bytes() as u64, 7_812_500);
        let t0 = Instant::now();
        assert_eq!(pacer.available_at(t0), 7_812_500);
        pacer.consume_at(7_812_500, t0);
        assert_eq!(pacer.available_at(t0), 0);
        assert!(!pacer.try_consume_all_at(100, t0));
        // After 100 ms, 3,125,000 bytes refill.
        assert_eq!(pacer.available_at(t0 + Duration::from_millis(100)), 3_125_000);
        assert!(pacer.try_consume_all_at(1_000_000, t0 + Duration::from_millis(100)));
        assert_eq!(pacer.available_at(t0 + Duration::from_millis(100)), 2_125_000);
        // Refill caps at 250 ms burst capacity.
        assert_eq!(pacer.available_at(t0 + Duration::from_secs(10)), 7_812_500);

        let mut unlimited = BandwidthPacer::new(0);
        assert!(!unlimited.is_enabled());
        assert_eq!(unlimited.available_at(t0), usize::MAX);
        assert!(unlimited.try_consume_all_at(1_000_000, t0));

        for bad in [
            "public-only,deny-port=0",
            "public-only,deny-port=70000",
            "public-only,deny-ports=25;;465",
            "public-only,max-egress-bps=-1",
            "public-only,max-ingress-bps=abc",
            "public-only,max-egress-bytes=10M",
        ] {
            assert!(
                EgressPolicy::from_spec(bad).is_err(),
                "expected malformed governance option '{bad}' to fail closed"
            );
        }
    }

    #[test]
    fn host_local_ipv4_addresses_are_blocked_while_unrelated_public_ips_remain_allowed() {
        let host_pub_ip = Ipv4Addr::new(93, 184, 216, 42);
        let test_net_ip = Ipv4Addr::new(198, 51, 100, 42);
        let unrelated_public = Ipv4Addr::new(1, 1, 1, 1);

        // Before host IP injection, a public IPv4 address is allowed under public-only.
        let base = EgressPolicy::public_only();
        assert!(base.allows_ipv4(host_pub_ip));
        assert!(base.allows_ipv4(unrelated_public));

        // Injecting host local interface IPv4 addresses blocks direct, domain-resolved,
        // IPv4-mapped IPv6, and DNS resolver usage for those addresses while unrelated public IPs stay open.
        let pol = base.with_blocked_host_ipv4s([host_pub_ip, test_net_ip]);
        assert!(!pol.allows_ipv4(host_pub_ip));
        assert!(!pol.allows_direct_ipv4(host_pub_ip));
        assert!(!pol.allows_domain_resolved_ipv4(host_pub_ip));
        assert!(!pol.allows_ipv6(host_pub_ip.to_ipv6_mapped()));
        assert!(!pol.allows_domain_resolved_ipv6(host_pub_ip.to_ipv6_mapped()));
        assert!(!pol.allows_ipv4(test_net_ip));
        assert!(pol.allows_ipv4(unrelated_public));
        assert!(pol.allows_domain_resolved_ipv4(unrelated_public));

        // Host local IPv4 addresses are rejected even when matched by an explicit allow= CIDR.
        let al = EgressPolicy::from_spec("allowlist,allow=93.184.216.42/32,allow=1.1.1.1/32")
            .unwrap()
            .with_blocked_host_ipv4s([host_pub_ip]);
        assert!(!al.allows_ipv4(host_pub_ip));
        assert!(al.allows_ipv4(unrelated_public));

        // Upstream DNS selection skips host-local public IPv4s and falls back safely.
        assert_eq!(
            pol.resolve_dns_upstreams(&[host_pub_ip]),
            DEFAULT_PUBLIC_DNS_V4.to_vec()
        );
    }

    #[test]
    fn host_ipv4_probe_failure_fails_closed_and_hardened_metadata_ports_blocked() {
        // 1. Probe error under hardened isolation fails closed when no --block-host-ipv4 given.
        let mut pol = EgressPolicy::public_only();
        pol.blocked_host_v4.clear();
        let err = pol
            .populate_host_local_ipv4s_with_probe(&[], true, || Err(libc::EAFNOSUPPORT))
            .expect_err("hardened mode must fail closed on EAFNOSUPPORT with empty blocklist");
        assert!(err.contains("--block-host-ipv4"), "unexpected error: {err}");

        // Providing explicit --block-host-ipv4 allows startup even when AF_NETLINK is disabled.
        let host_ip = Ipv4Addr::new(198, 51, 100, 7);
        pol.populate_host_local_ipv4s_with_probe(&[host_ip], true, || Err(libc::EAFNOSUPPORT))
            .unwrap();
        assert!(!pol.allows_ipv4(host_ip));

        // 2. dns= targeting a blocked host IPv4 fails closed after host blocklist population.
        let dns_err = EgressPolicy::from_cli_and_env_with_blocked_hosts(
            Some("public-only,dns=198.51.100.7"),
            None,
            false,
            false,
            true,
            &[host_ip],
        )
        .expect_err("dns override pointing to blocked host IPv4 must fail closed");
        assert!(dns_err.contains("198.51.100.7") || dns_err.contains("dns"));

        // 3. Cloud metadata endpoints 100.100.100.200 and fd00:ec2::254 are always forbidden.
        assert!(is_always_forbidden_v4(Ipv4Addr::new(100, 100, 100, 200)));
        assert!(is_always_forbidden_v6("fd00:ec2::254".parse().unwrap()));
        assert!(EgressPolicy::from_cli_and_env(
            Some("public-only,allow=100.100.100.200/32,internal=100.100.100.200/32"),
            None,
            false,
            false,
            true,
        )
        .is_err());
        assert!(EgressPolicy::from_cli_and_env(
            Some("public-only,allow=fd00:ec2::254/128,internal=fd00:ec2::254/128"),
            None,
            false,
            false,
            true,
        )
        .is_err());

        // 4. Default abuse ports are denied under hardened isolation.
        let hardened = EgressPolicy::from_cli_and_env_with_blocked_hosts(
            Some("public-only"),
            None,
            false,
            false,
            true,
            &[host_ip],
        )
        .unwrap();
        for p in [25u16, 123, 135, 136, 137, 138, 139, 179, 445, 465, 587, 1900, 11211] {
            assert!(hardened.is_port_denied(p), "expected port {p} denied in hardened mode");
        }
        assert!(!hardened.is_port_denied(80));
        assert!(!hardened.is_port_denied(443));
    }

    #[test]
    fn http_framing_enforces_connection_close_and_rejects_pipelining_and_bad_ports() {
        // 1. Valid GET rewrites Connection: keep-alive to Connection: close.
        let req = b"GET /simple/ HTTP/1.1\r\nHost: PyPI.org:80\r\nConnection: keep-alive\r\nKeep-Alive: timeout=5\r\n\r\n";
        match inspect_http_request_with_framing(req, 80) {
            HttpInspectOutcome::Allow {
                host,
                rewritten,
                mut framing,
            } => {
                assert_eq!(host, "pypi.org");
                let text = String::from_utf8(rewritten).unwrap();
                assert!(text.contains("Connection: close\r\n"), "missing Connection: close: {text}");
                assert!(!text.to_ascii_lowercase().contains("keep-alive"));
                // Any subsequent pipelined/keep-alive byte after zero-body GET is rejected.
                assert!(framing.consume(b"GET / HTTP/1.1\r\n").is_err());
            }
            other => panic!("expected Allow, got {other:?}"),
        }

        // 2. Pipelined second request in the initial buffer is rejected.
        let pipelined = b"GET /a HTTP/1.1\r\nHost: pypi.org\r\n\r\nGET /b HTTP/1.1\r\nHost: evil.com\r\n\r\n";
        assert_eq!(
            inspect_http_request_with_framing(pipelined, 80),
            HttpInspectOutcome::Deny
        );

        // 3. Binary POST body with NUL/control bytes succeeds for exact Content-Length, then denies extra.
        let post = b"POST /upload HTTP/1.1\r\nHost: pypi.org\r\nContent-Length: 4\r\n\r\n\x00\x01";
        match inspect_http_request_with_framing(post, 80) {
            HttpInspectOutcome::Allow { mut framing, .. } => {
                assert!(framing.consume(b"\x02\x03").is_ok());
                assert!(framing.consume(b"G").is_err());
            }
            other => panic!("expected Allow for binary POST, got {other:?}"),
        }

        // 4. Chunked body allows valid chunks + terminal chunk and rejects trailing pipelined bytes.
        let chunked = b"POST /c HTTP/1.1\r\nHost: pypi.org\r\nTransfer-Encoding: chunked\r\n\r\n";
        match inspect_http_request_with_framing(chunked, 80) {
            HttpInspectOutcome::Allow { mut framing, .. } => {
                assert!(framing.consume(b"3\r\nabc\r\n0\r\n\r\n").is_ok());
                assert!(framing.consume(b"GET / HTTP/1.1\r\n").is_err());
            }
            other => panic!("expected Allow for chunked POST, got {other:?}"),
        }

        // 5. Request smuggling, Upgrade, duplicate headers, and mismatched/leading-zero :port fail closed.
        for bad in [
            &b"GET / HTTP/1.1\r\nHost: pypi.org:8080\r\n\r\n"[..],
            &b"GET / HTTP/1.1\r\nHost: pypi.org:080\r\n\r\n"[..],
            &b"GET / HTTP/1.1\r\nHost: pypi.org\r\nHost: evil.com\r\n\r\n"[..],
            &b"GET / HTTP/1.1\r\nHost: pypi.org\r\nUpgrade: websocket\r\n\r\n"[..],
            &b"GET / HTTP/1.1\r\nHost: pypi.org\r\nConnection: upgrade\r\n\r\n"[..],
            &b"POST / HTTP/1.1\r\nHost: pypi.org\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
            &b"POST / HTTP/1.1\r\nHost: pypi.org\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\na"[..],
            &b"POST / HTTP/1.1\r\nHost: pypi.org\r\nTransfer-Encoding: gzip\r\n\r\n"[..],
            &b"POST / HTTP/1.0\r\nHost: pypi.org\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"[..],
            &b"HEAD / HTTP/1.1\r\nHost: pypi.org\r\nContent-Length: 4\r\n\r\ntest"[..],
            &b"TRACE / HTTP/1.1\r\nHost: pypi.org\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"[..],
            &b"GET / HTTP/1.1\r\nHost: pypi.org\r\nBad[Name]: x\r\n\r\n"[..],
            &b"GET ftp://pypi.org/file HTTP/1.1\r\nHost: pypi.org\r\n\r\n"[..],
            &b"GET pypi.org:80 HTTP/1.1\r\nHost: pypi.org\r\n\r\n"[..],
            &b"GET * HTTP/1.1\r\nHost: pypi.org\r\n\r\n"[..],
            &b"POST / HTTP/1.1\r\nHost: pypi.org\r\nContent-Length: 9223372036854775808\r\n\r\n"[..],
            &b"POST / HTTP/1.1\r\nHost: pypi.org\r\nTransfer-Encoding: chunked\r\n\r\n8000000000000000\r\n"[..],
        ] {
            assert_eq!(
                inspect_http_request_with_framing(bad, 80),
                HttpInspectOutcome::Deny,
                "expected Deny for {:?}",
                String::from_utf8_lossy(bad)
            );
        }
        // Valid OPTIONS * and absolute http:// target matching Host succeed.
        assert!(matches!(
            inspect_http_request_with_framing(b"OPTIONS * HTTP/1.1\r\nHost: pypi.org\r\n\r\n", 80),
            HttpInspectOutcome::Allow { .. }
        ));
        assert!(matches!(
            inspect_http_request_with_framing(
                b"GET http://pypi.org/simple/ HTTP/1.1\r\nHost: pypi.org\r\n\r\n",
                80
            ),
            HttpInspectOutcome::Allow { .. }
        ));
        assert!(matches!(
            inspect_http_request_with_framing(
                b"HEAD / HTTP/1.1\r\nHost: pypi.org\r\nContent-Length: 0\r\n\r\n",
                80
            ),
            HttpInspectOutcome::Allow { .. }
        ));
        assert_eq!(parse_http_host_value_for_port("pypi.org:80", Some(80)).as_deref(), Some("pypi.org"));
        assert_eq!(parse_http_host_value_for_port("pypi.org:080", Some(80)), None);
        assert_eq!(parse_http_host_value_for_port("pypi.org:81", Some(80)), None);
    }

    #[test]
    fn dns_query_filter_enforces_strict_sections_edns_opt_trailing_bytes_and_qtype() {
        let pol = EgressPolicy::from_spec("allowlist,allow-domain=pypi.org").unwrap();

        // Single valid EDNS0 OPT additional RR (root owner 0x00, type 41, UDP size 1232, rdlen 0) passes.
        let mut with_opt = build_dns_query(0x5001, b"\x04pypi\x03org\x00", DNS_TYPE_A);
        with_opt[10..12].copy_from_slice(&1u16.to_be_bytes()); // ARCOUNT = 1
        with_opt.push(0x00); // root owner
        with_opt.extend_from_slice(&41u16.to_be_bytes()); // OPT
        with_opt.extend_from_slice(&1232u16.to_be_bytes()); // class (payload size)
        with_opt.extend_from_slice(&0u32.to_be_bytes()); // ext rcode + flags
        with_opt.extend_from_slice(&0u16.to_be_bytes()); // rdlen = 0
        assert_eq!(filter_dns_query(&with_opt, &pol), DnsFilterDecision::Allow);

        // Trailing garbage after question or OPT is refused (never forwarded).
        let mut trailing = with_opt.clone();
        trailing.push(0xde);
        assert!(matches!(
            filter_dns_query(&trailing, &pol),
            DnsFilterDecision::Refuse(_)
        ));

        // Non-zero ANCOUNT or NSCOUNT is rejected.
        let mut bad_an = build_dns_query(0x5002, b"\x04pypi\x03org\x00", DNS_TYPE_A);
        bad_an[6..8].copy_from_slice(&1u16.to_be_bytes());
        assert_ne!(filter_dns_query(&bad_an, &pol), DnsFilterDecision::Allow);

        let mut bad_ns = build_dns_query(0x5003, b"\x04pypi\x03org\x00", DNS_TYPE_A);
        bad_ns[8..10].copy_from_slice(&1u16.to_be_bytes());
        assert_ne!(filter_dns_query(&bad_ns, &pol), DnsFilterDecision::Allow);

        // ARCOUNT > 1 is rejected.
        let mut bad_ar = with_opt.clone();
        bad_ar[10..12].copy_from_slice(&2u16.to_be_bytes());
        assert_ne!(filter_dns_query(&bad_ar, &pol), DnsFilterDecision::Allow);

        // Non-OPT additional RR (type A instead of 41) is rejected.
        let mut non_opt = build_dns_query(0x5004, b"\x04pypi\x03org\x00", DNS_TYPE_A);
        non_opt[10..12].copy_from_slice(&1u16.to_be_bytes());
        non_opt.push(0x00);
        non_opt.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
        non_opt.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        non_opt.extend_from_slice(&0u32.to_be_bytes());
        non_opt.extend_from_slice(&4u16.to_be_bytes());
        non_opt.extend_from_slice(&[1, 2, 3, 4]);
        assert_ne!(filter_dns_query(&non_opt, &pol), DnsFilterDecision::Allow);

        // Disallowed QTYPEs (ANY=255, NULL=10, AXFR=252) are refused/dropped.
        for bad_qtype in [10u16, 252, 255] {
            let q = build_dns_query(0x5005, b"\x04pypi\x03org\x00", bad_qtype);
            assert_ne!(
                filter_dns_query(&q, &pol),
                DnsFilterDecision::Allow,
                "expected QTYPE {bad_qtype} to be rejected"
            );
        }

        // EDNS0 OPT with valid RFC 7873 8-byte client cookie + RFC 6975 DAU is allowed.
        let build_opt_query = |ext_ver_flags: u32, rdata: &[u8]| -> Vec<u8> {
            let mut q = build_dns_query(0x5006, b"\x04pypi\x03org\x00", DNS_TYPE_A);
            q[10..12].copy_from_slice(&1u16.to_be_bytes());
            q.push(0x00);
            q.extend_from_slice(&41u16.to_be_bytes());
            q.extend_from_slice(&1232u16.to_be_bytes());
            q.extend_from_slice(&ext_ver_flags.to_be_bytes());
            q.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            q.extend_from_slice(rdata);
            q
        };
        let mut ok_rdata = Vec::new();
        ok_rdata.extend_from_slice(&EDNS_OPT_COOKIE.to_be_bytes());
        ok_rdata.extend_from_slice(&8u16.to_be_bytes());
        ok_rdata.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        ok_rdata.extend_from_slice(&EDNS_OPT_DAU.to_be_bytes());
        ok_rdata.extend_from_slice(&2u16.to_be_bytes());
        ok_rdata.extend_from_slice(&[13, 15]);
        assert_eq!(
            filter_dns_query(&build_opt_query(0x0000_8000, &ok_rdata), &pol),
            DnsFilterDecision::Allow
        );

        // Covert-channel / oversized / unknown / truncated / duplicate EDNS OPT payloads are refused.
        let big_rdata = vec![0u8; MAX_EDNS_OPT_RDATA_BYTES + 4];
        assert!(matches!(
            filter_dns_query(&build_opt_query(0, &big_rdata), &pol),
            DnsFilterDecision::Refuse(_)
        ));
        // Unknown option code 65001 (experimental covert payload).
        let mut unknown_opt = Vec::new();
        unknown_opt.extend_from_slice(&65001u16.to_be_bytes());
        unknown_opt.extend_from_slice(&4u16.to_be_bytes());
        unknown_opt.extend_from_slice(b"exfi");
        assert!(matches!(
            filter_dns_query(&build_opt_query(0, &unknown_opt), &pol),
            DnsFilterDecision::Refuse(_)
        ));
        // Truncated option TLV header (2 bytes) and truncated option value.
        assert!(matches!(
            filter_dns_query(&build_opt_query(0, &[0x00, 0x0a]), &pol),
            DnsFilterDecision::Refuse(_)
        ));
        assert!(matches!(
            filter_dns_query(&build_opt_query(0, &[0x00, 0x0a, 0x00, 0x08, 1, 2]), &pol),
            DnsFilterDecision::Refuse(_)
        ));
        // Duplicate cookie option code rejected.
        let mut dup_cookie = Vec::new();
        for _ in 0..2 {
            dup_cookie.extend_from_slice(&EDNS_OPT_COOKIE.to_be_bytes());
            dup_cookie.extend_from_slice(&8u16.to_be_bytes());
            dup_cookie.extend_from_slice(&[0xaa; 8]);
        }
        assert!(matches!(
            filter_dns_query(&build_opt_query(0, &dup_cookie), &pol),
            DnsFilterDecision::Refuse(_)
        ));
        // Invalid EDNS cookie length (12 is not 8 or 16..=40), non-zero version, or reserved Z bits.
        let mut bad_cookie_len = Vec::new();
        bad_cookie_len.extend_from_slice(&EDNS_OPT_COOKIE.to_be_bytes());
        bad_cookie_len.extend_from_slice(&12u16.to_be_bytes());
        bad_cookie_len.extend_from_slice(&[0xbb; 12]);
        assert!(matches!(
            filter_dns_query(&build_opt_query(0, &bad_cookie_len), &pol),
            DnsFilterDecision::Refuse(_)
        ));
        assert!(matches!(
            filter_dns_query(&build_opt_query(0x0001_0000, &[]), &pol),
            DnsFilterDecision::Refuse(_)
        ));
        assert!(matches!(
            filter_dns_query(&build_opt_query(0x0000_0001, &[]), &pol),
            DnsFilterDecision::Refuse(_)
        ));
    }
}
