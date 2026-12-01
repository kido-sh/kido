#ifndef KIDO_NAT_PROXY_H
#define KIDO_NAT_PROXY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// Outbound egress firewall mode for guest networking.
// Zero-initialized state defaults to KIDO_EGRESS_STANDARD for backward compatibility.
typedef enum {
  KIDO_EGRESS_STANDARD = 0,
  KIDO_EGRESS_PUBLIC_ONLY = 1,
  KIDO_EGRESS_ALLOWLIST = 2,
  KIDO_EGRESS_NONE = 3,
} kido_egress_mode_t;

enum {
  KIDO_EGRESS_MAX_ALLOW = 64,
  KIDO_EGRESS_MAX_DNS = 16,
  KIDO_NAT_MAX_GW_FLOWS = 256,
};

typedef struct {
  uint32_t net_host;
  uint32_t mask_host;
  uint8_t prefix;
} kido_cidr_v4_t;

typedef struct {
  uint8_t net[16];
  uint8_t prefix;
} kido_cidr_v6_t;

typedef struct {
  kido_egress_mode_t mode;
  kido_cidr_v4_t allow_v4[KIDO_EGRESS_MAX_ALLOW];
  size_t allow_v4_count;
  kido_cidr_v6_t allow_v6[KIDO_EGRESS_MAX_ALLOW];
  size_t allow_v6_count;
  uint32_t dns_overrides[KIDO_EGRESS_MAX_DNS];  // network byte order
  size_t dns_count;
  uint32_t max_conn_rate_per_sec;  // 0 = unlimited
  uint32_t max_conn_burst;         // 0 = auto (max_conn_rate_per_sec)
} kido_egress_policy_t;

typedef struct {
  uint16_t gw_port;     // host-side TCP port (host byte order)
  uint16_t guest_port;  // guest-side TCP port (host byte order)
  uint64_t last_seq;    // monotonic activity counter for FIN-aware LRU eviction
  uint8_t fin_mask;     // bit 0: host FIN seen, bit 1: guest FIN seen
  bool active;
} kido_gw_tcp_flow_t;

// Stateless 1:1 L2/L3 NAT packet translator for forked macOS VZ micro-VMs.
// Translates between a forked guest's frozen internal (orig_ip, orig_gw, orig_mac)
// and its unique external (ext_ip, ext_gw, ext_mac) on a vmnet interface so
// arbitrarily many clones of the same snapshot run concurrently with zero
// IP, MAC, or ARP collisions.
typedef struct {
  uint32_t orig_ip;    // network byte order
  uint32_t orig_gw;    // network byte order
  uint32_t orig_mask;  // network byte order
  uint8_t orig_mac[6];
  uint32_t ext_ip;     // network byte order
  uint32_t ext_gw;     // network byte order
  uint8_t ext_mac[6];
  uint8_t ext_gw_mac[6];
  bool has_ext_gw_mac;
  kido_egress_policy_t egress;
  kido_gw_tcp_flow_t gw_flows[KIDO_NAT_MAX_GW_FLOWS];
  uint64_t gw_flow_seq;
  double rate_tokens;
  uint64_t rate_last_ns;
  bool rate_initialized;
} kido_nat_state;

// Returns true when pol activates any filtering, DNS override, or rate ceiling
// that requires packet inspection through nat_proxy.
bool kido_egress_requires_enforcement(const kido_egress_policy_t *pol);

// Returns true for IPv4 destinations that are never safe for guest egress
// (0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/4, 240.0.0.0/4).
bool kido_egress_is_always_forbidden_v4(uint32_t ip_be);

// Returns true for RFC 1918, CGNAT (100.64.0.0/10), RFC 6890 non-global,
// loopback, link-local/IMDS, unspecified, multicast, and reserved IPv4 addresses.
bool kido_egress_is_private_or_reserved_v4(uint32_t ip_be);

// Returns true for IPv6 destinations that are never safe for guest egress
// (::/96 incl. :: and ::1, fe80::/10, ff00::/8, or embedded forbidden IPv4).
bool kido_egress_is_always_forbidden_v6(const uint8_t ip6[16]);

// Returns true for private/reserved IPv6 addresses including ULA (fc00::/7),
// link-local (fe80::/10), loopback (::1), multicast, RFC 6890 special-purpose,
// and IPv4-mapped/NAT64/6to4/Teredo addresses carrying private/reserved IPv4.
bool kido_egress_is_private_or_reserved_v6(const uint8_t ip6[16]);

// Evaluates whether an IPv4 destination (network byte order) is permitted by pol.
bool kido_egress_allows_v4(const kido_egress_policy_t *pol, uint32_t ip_be);

// Evaluates whether an IPv6 destination is permitted by pol (unwrapping ::ffff:0:0/96).
bool kido_egress_allows_v6(const kido_egress_policy_t *pol, const uint8_t ip6[16]);

// Inspects a DNS reply payload and returns true only if all A, AAAA, and SVCB/HTTPS
// hint records resolve to addresses permitted by pol.
bool kido_egress_dns_reply_allowed(const uint8_t *pkt, size_t len, const kido_egress_policy_t *pol);

// Parses a comma-separated egress spec ("standard", "public-only", "allowlist",
// "none", plus optional "allow=CIDR", "dns=IPv4", "max-conn-rate=N", "max-conn-burst=N").
// Fail-closed: returns false on any syntax error or unsupported option.
bool kido_egress_parse_spec(const char *spec, kido_egress_policy_t *out);

// Translates an Ethernet frame sent by the guest before writing to vmnet.
// Returns true if the frame should be forwarded, false to drop it.
bool kido_nat_guest_to_ext(kido_nat_state *st, uint8_t *frame, size_t len);

// Translates an Ethernet frame read from vmnet before delivering to the guest.
// If learned_gw_mac is non-NULL, sets *learned_gw_mac = true on the first packet
// that learns or updates ext_gw_mac (so caller can inject a GARP to the guest).
// Returns true if the frame should be delivered to the guest, false to drop it.
bool kido_nat_ext_to_guest(kido_nat_state *st, uint8_t *frame, size_t len, bool *learned_gw_mac);

// Builds a 42-byte Ethernet ARP Request on vmnet asking who has ext_gw.
size_t kido_nat_build_arp_probe(const kido_nat_state *st, uint8_t out[42]);

// Builds a 42-byte Gratuitous ARP Reply for the guest mapping orig_gw -> ext_gw_mac.
// Returns 0 if ext_gw_mac has not been learned yet.
size_t kido_nat_build_gw_garp(const kido_nat_state *st, uint8_t out[42]);

// Parses "aa:bb:cc:dd:ee:ff" into 6 bytes. Returns true on success.
bool kido_parse_mac(const char *s, uint8_t out[6]);

#endif
