#include "nat_proxy.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

enum {
  ETH_HDR_LEN = 14,
  ARP_PKT_LEN = 42,
  IPV4_MIN_LEN = 20,
  TCP_MIN_LEN = 20,
  UDP_HDR_LEN = 8,
  ETH_TYPE_IPV4 = 0x0800,
  ETH_TYPE_ARP = 0x0806,
  IP_PROTO_TCP = 6,
  IP_PROTO_UDP = 17,
  DNS_CLASS_IN = 1,
  DNS_TYPE_A = 1,
  DNS_TYPE_AAAA = 28,
  DNS_TYPE_SVCB = 64,
  DNS_TYPE_HTTPS = 65,
  DNS_SVCPARAM_IPV4HINT = 4,
  DNS_SVCPARAM_IPV6HINT = 6,
  DNS_MAX_QUESTIONS = 64,
  DNS_MAX_RECORDS = 1024,
  DNS_MAX_POINTER_JUMPS = 64,
  DNS_MAX_NAME_LABELS = 128,
  DNS_MAX_NAME_LEN = 255,
};

typedef enum {
  EMBED_V4_NONE = 0,
  EMBED_V4_MAPPED = 1,
  EMBED_V4_NAT64_OR_6TO4 = 2,
  EMBED_V4_TEREDO = 3,
} embed_v4_kind_t;

static uint16_t read_be16(const uint8_t *p) {
  return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static void write_be16(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)(v >> 8);
  p[1] = (uint8_t)(v & 0xff);
}

static uint32_t read_u32_raw(const uint8_t *p) {
  uint32_t v;
  memcpy(&v, p, sizeof(v));
  return v;
}

static void write_u32_raw(uint8_t *p, uint32_t v) {
  memcpy(p, &v, sizeof(v));
}

static uint16_t read_u16_raw(const uint8_t *p) {
  uint16_t v;
  memcpy(&v, p, sizeof(v));
  return v;
}

static void write_u16_raw(uint8_t *p, uint16_t v) {
  memcpy(p, &v, sizeof(v));
}

static uint64_t monotonic_now_ns(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
    return 0;
  }
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

bool kido_egress_is_always_forbidden_v4(uint32_t ip_be) {
  uint32_t ip = ntohl(ip_be);
  uint8_t o0 = (uint8_t)(ip >> 24);
  uint8_t o1 = (uint8_t)((ip >> 16) & 0xffu);
  // 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/4 (multicast), 240.0.0.0/4 (reserved/broadcast)
  return o0 == 0u || o0 == 127u || (o0 == 169u && o1 == 254u) || o0 >= 224u;
}

bool kido_egress_is_private_or_reserved_v4(uint32_t ip_be) {
  if (kido_egress_is_always_forbidden_v4(ip_be)) {
    return true;
  }
  uint32_t ip = ntohl(ip_be);
  uint8_t o0 = (uint8_t)(ip >> 24);
  uint8_t o1 = (uint8_t)((ip >> 16) & 0xffu);
  uint8_t o2 = (uint8_t)((ip >> 8) & 0xffu);
  // RFC 1918: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
  if (o0 == 10u || (o0 == 172u && (o1 & 0xf0u) == 16u) || (o0 == 192u && o1 == 168u)) {
    return true;
  }
  // RFC 6598 CGNAT: 100.64.0.0/10
  if (o0 == 100u && (o1 & 0xc0u) == 64u) {
    return true;
  }
  // RFC 6890 non-global special-purpose ranges
  if (o0 == 192u && o1 == 0u && (o2 == 0u || o2 == 2u)) return true;
  if (o0 == 192u && o1 == 88u && o2 == 99u) return true;
  if (o0 == 198u && (o1 & 0xfeu) == 18u) return true;
  if (o0 == 198u && o1 == 51u && o2 == 100u) return true;
  if (o0 == 203u && o1 == 0u && o2 == 113u) return true;
  return false;
}

static embed_v4_kind_t unwrap_embedded_v4(const uint8_t ip6[16], uint32_t *out_v4_be) {
  static const uint8_t kMappedPrefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
  static const uint8_t kNat64Prefix[12] = {0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0};
  if (memcmp(ip6, kMappedPrefix, 12) == 0) {
    memcpy(out_v4_be, ip6 + 12, 4);
    return EMBED_V4_MAPPED;
  }
  if (memcmp(ip6, kNat64Prefix, 12) == 0) {
    memcpy(out_v4_be, ip6 + 12, 4);
    return EMBED_V4_NAT64_OR_6TO4;
  }
  if (ip6[0] == 0x20u && ip6[1] == 0x02u) {
    memcpy(out_v4_be, ip6 + 2, 4);
    return EMBED_V4_NAT64_OR_6TO4;
  }
  // RFC 4380 Teredo (2001:0000::/32): client IPv4 is bitwise-inverted in last 4 bytes.
  if (ip6[0] == 0x20u && ip6[1] == 0x01u && ip6[2] == 0x00u && ip6[3] == 0x00u) {
    uint8_t inv[4] = {
      (uint8_t)(~ip6[12]),
      (uint8_t)(~ip6[13]),
      (uint8_t)(~ip6[14]),
      (uint8_t)(~ip6[15]),
    };
    memcpy(out_v4_be, inv, 4);
    return EMBED_V4_TEREDO;
  }
  return EMBED_V4_NONE;
}

bool kido_egress_is_always_forbidden_v6(const uint8_t ip6[16]) {
  if (!ip6) return true;
  uint32_t v4_be = 0;
  if (unwrap_embedded_v4(ip6, &v4_be) != EMBED_V4_NONE) {
    return kido_egress_is_always_forbidden_v4(v4_be);
  }
  static const uint8_t kZero12[12] = {0};
  static const uint8_t kV4TransPrefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0};
  // ::/96 (incl. ::, ::1, deprecated IPv4-compatible), ::ffff:0:0:0/96, fe80::/10, ff00::/8
  if (memcmp(ip6, kZero12, 12) == 0) return true;
  if (memcmp(ip6, kV4TransPrefix, 12) == 0) return true;
  if (ip6[0] == 0xfeu && (ip6[1] & 0xc0u) == 0x80u) return true;
  if (ip6[0] == 0xffu) return true;
  return false;
}

bool kido_egress_is_private_or_reserved_v6(const uint8_t ip6[16]) {
  if (!ip6) return true;
  if (ip6[0] == 0x20u && ip6[1] == 0x01u && ip6[2] == 0x00u && ip6[3] == 0x00u) {
    return true;
  }
  uint32_t v4_be = 0;
  if (unwrap_embedded_v4(ip6, &v4_be) != EMBED_V4_NONE) {
    return kido_egress_is_private_or_reserved_v4(v4_be);
  }
  if (kido_egress_is_always_forbidden_v6(ip6)) {
    return true;
  }
  // fc00::/7 (ULA), fec0::/10 (site-local), 100::/64 (discard), 64:ff9b:1::/48 (local NAT64),
  // 2001:2::/48 (benchmarking), 2001:db8::/32 (documentation), 5f00::/16 (SRv6)
  if ((ip6[0] & 0xfeu) == 0xfcu) return true;
  if (ip6[0] == 0xfeu && (ip6[1] & 0xc0u) == 0xc0u) return true;
  static const uint8_t kDiscardPrefix[8] = {0x01, 0x00, 0, 0, 0, 0, 0, 0};
  if (memcmp(ip6, kDiscardPrefix, 8) == 0) return true;
  static const uint8_t kLocalNat64Prefix[6] = {0x00, 0x64, 0xff, 0x9b, 0x00, 0x01};
  if (memcmp(ip6, kLocalNat64Prefix, 6) == 0) return true;
  if (ip6[0] == 0x20u && ip6[1] == 0x01u) {
    if (ip6[2] == 0x0du && ip6[3] == 0xb8u) return true;
    if (ip6[2] == 0x00u && ip6[3] == 0x02u && ip6[4] == 0x00u && ip6[5] == 0x00u) return true;
  }
  if (ip6[0] == 0x5fu && ip6[1] == 0x00u) return true;
  return false;
}

static bool cidr_v4_contains(const kido_cidr_v4_t *c, uint32_t ip_be) {
  if (c->prefix > 32u) return false;
  uint32_t ip_host = ntohl(ip_be);
  return (ip_host & c->mask_host) == c->net_host;
}

static bool cidr_v6_contains(const kido_cidr_v6_t *c, const uint8_t ip6[16]) {
  if (c->prefix > 128u) return false;
  size_t full_bytes = (size_t)(c->prefix / 8u);
  unsigned rem_bits = (unsigned)(c->prefix % 8u);
  if (full_bytes > 0 && memcmp(c->net, ip6, full_bytes) != 0) {
    return false;
  }
  if (rem_bits > 0) {
    uint8_t mask = (uint8_t)(0xffu << (8u - rem_bits));
    if ((ip6[full_bytes] & mask) != c->net[full_bytes]) {
      return false;
    }
  }
  return true;
}

static bool policy_matches_allow_v4(const kido_egress_policy_t *pol, uint32_t ip_be) {
  size_t n = pol->allow_v4_count;
  if (n > KIDO_EGRESS_MAX_ALLOW) n = KIDO_EGRESS_MAX_ALLOW;
  for (size_t i = 0; i < n; i++) {
    if (cidr_v4_contains(&pol->allow_v4[i], ip_be)) {
      return true;
    }
  }
  return false;
}

static bool policy_matches_allow_v6(const kido_egress_policy_t *pol, const uint8_t ip6[16]) {
  size_t n = pol->allow_v6_count;
  if (n > KIDO_EGRESS_MAX_ALLOW) n = KIDO_EGRESS_MAX_ALLOW;
  for (size_t i = 0; i < n; i++) {
    if (cidr_v6_contains(&pol->allow_v6[i], ip6)) {
      return true;
    }
  }
  return false;
}

bool kido_egress_allows_v4(const kido_egress_policy_t *pol, uint32_t ip_be) {
  if (!pol) return false;
  if (pol->mode == KIDO_EGRESS_NONE) return false;
  if (kido_egress_is_always_forbidden_v4(ip_be)) return false;
  switch (pol->mode) {
    case KIDO_EGRESS_STANDARD:
      return true;
    case KIDO_EGRESS_PUBLIC_ONLY:
      return !kido_egress_is_private_or_reserved_v4(ip_be) || policy_matches_allow_v4(pol, ip_be);
    case KIDO_EGRESS_ALLOWLIST:
      return policy_matches_allow_v4(pol, ip_be);
    case KIDO_EGRESS_NONE:
    default:
      return false;
  }
}

bool kido_egress_allows_v6(const kido_egress_policy_t *pol, const uint8_t ip6[16]) {
  if (!pol || !ip6) return false;
  if (pol->mode == KIDO_EGRESS_NONE) return false;
  uint32_t v4_be = 0;
  embed_v4_kind_t emb = unwrap_embedded_v4(ip6, &v4_be);
  if (emb != EMBED_V4_NONE) {
    if (kido_egress_is_always_forbidden_v4(v4_be)) return false;
    if (emb == EMBED_V4_MAPPED) {
      return kido_egress_allows_v4(pol, v4_be);
    }
    switch (pol->mode) {
      case KIDO_EGRESS_STANDARD:
        return true;
      case KIDO_EGRESS_PUBLIC_ONLY:
        if (emb == EMBED_V4_TEREDO) {
          return policy_matches_allow_v6(pol, ip6);
        }
        return !kido_egress_is_private_or_reserved_v4(v4_be) || policy_matches_allow_v6(pol, ip6) ||
               policy_matches_allow_v4(pol, v4_be);
      case KIDO_EGRESS_ALLOWLIST:
        return policy_matches_allow_v6(pol, ip6);
      case KIDO_EGRESS_NONE:
      default:
        return false;
    }
  }
  if (kido_egress_is_always_forbidden_v6(ip6)) return false;
  switch (pol->mode) {
    case KIDO_EGRESS_STANDARD:
      return true;
    case KIDO_EGRESS_PUBLIC_ONLY:
      return !kido_egress_is_private_or_reserved_v6(ip6) || policy_matches_allow_v6(pol, ip6);
    case KIDO_EGRESS_ALLOWLIST:
      return policy_matches_allow_v6(pol, ip6);
    case KIDO_EGRESS_NONE:
    default:
      return false;
  }
}

static bool skip_dns_name(const uint8_t *pkt, size_t len, size_t start, size_t *out_end) {
  size_t pos = start;
  bool has_wire_end = false;
  size_t wire_end = 0;
  size_t jumps = 0;
  size_t labels = 0;
  size_t expanded = 0;

  for (;;) {
    if (pos >= len) return false;
    uint8_t b = pkt[pos];
    uint8_t tag = (uint8_t)(b & 0xc0u);
    if (tag == 0x00u) {
      if (b == 0u) {
        *out_end = has_wire_end ? wire_end : (pos + 1u);
        return true;
      }
      size_t llen = (size_t)b;
      labels++;
      expanded += llen + 1u;
      if (labels > DNS_MAX_NAME_LABELS || expanded > DNS_MAX_NAME_LEN) return false;
      if (llen + 1u > len - pos) return false;
      pos += 1u + llen;
    } else if (tag == 0xc0u) {
      if (pos + 1u >= len) return false;
      size_t ptr = (((size_t)(b & 0x3fu)) << 8) | (size_t)pkt[pos + 1u];
      if (ptr < 12u || ptr >= pos) return false;
      if (!has_wire_end) {
        wire_end = pos + 2u;
        has_wire_end = true;
      }
      jumps++;
      if (jumps > DNS_MAX_POINTER_JUMPS) return false;
      pos = ptr;
    } else {
      return false;
    }
  }
}

static bool check_svcb_rdata_allowed(const uint8_t *rdata, size_t rlen,
                                     const kido_egress_policy_t *pol) {
  if (rlen < 3u) return false;
  uint16_t priority = read_be16(rdata);
  size_t off = 2u;
  size_t labels = 0;
  for (;;) {
    if (off >= rlen) return false;
    uint8_t b = rdata[off];
    if (b == 0u) {
      off++;
      break;
    }
    if ((b & 0xc0u) != 0u) return false;
    labels++;
    if (labels > DNS_MAX_NAME_LABELS) return false;
    size_t step = 1u + (size_t)b;
    if (step > rlen - off) return false;
    off += step;
  }
  if (priority == 0u) {
    return off == rlen;
  }
  while (off < rlen) {
    if (rlen - off < 4u) return false;
    uint16_t key = read_be16(rdata + off);
    uint16_t vlen = read_be16(rdata + off + 2u);
    off += 4u;
    if ((size_t)vlen > rlen - off) return false;
    const uint8_t *val = rdata + off;
    if (key == DNS_SVCPARAM_IPV4HINT) {
      if (vlen == 0u || (vlen % 4u) != 0u) return false;
      for (size_t i = 0; i < vlen; i += 4u) {
        uint32_t ip_be = read_u32_raw(val + i);
        if (!kido_egress_allows_v4(pol, ip_be)) return false;
      }
    } else if (key == DNS_SVCPARAM_IPV6HINT) {
      if (vlen == 0u || (vlen % 16u) != 0u) return false;
      for (size_t i = 0; i < vlen; i += 16u) {
        if (!kido_egress_allows_v6(pol, val + i)) return false;
      }
    }
    off += vlen;
  }
  return true;
}

bool kido_egress_dns_reply_allowed(const uint8_t *pkt, size_t len, const kido_egress_policy_t *pol) {
  if (!pol) return false;
  if (pol->mode == KIDO_EGRESS_STANDARD) return true;
  if (pol->mode == KIDO_EGRESS_NONE) return false;
  if (!pkt || len < 12u) return false;

  uint16_t qdcount = read_be16(pkt + 4u);
  uint16_t ancount = read_be16(pkt + 6u);
  uint16_t nscount = read_be16(pkt + 8u);
  uint16_t arcount = read_be16(pkt + 10u);
  if (qdcount > DNS_MAX_QUESTIONS) return false;

  size_t off = 12u;
  for (uint16_t i = 0; i < qdcount; i++) {
    if (!skip_dns_name(pkt, len, off, &off)) return false;
    if (len - off < 4u) return false;
    off += 4u;
  }

  size_t total_rrs = (size_t)ancount + (size_t)nscount + (size_t)arcount;
  if (total_rrs > DNS_MAX_RECORDS) return false;

  for (size_t i = 0; i < total_rrs; i++) {
    if (!skip_dns_name(pkt, len, off, &off)) return false;
    if (len - off < 10u) return false;
    uint16_t rtype = read_be16(pkt + off);
    uint16_t rclass = read_be16(pkt + off + 2u);
    uint16_t rdlen = read_be16(pkt + off + 8u);
    off += 10u;
    if ((size_t)rdlen > len - off) return false;
    const uint8_t *rdata = pkt + off;

    if (rclass == DNS_CLASS_IN) {
      if (rtype == DNS_TYPE_A) {
        if (rdlen != 4u) return false;
        uint32_t ip_be = read_u32_raw(rdata);
        if (!kido_egress_allows_v4(pol, ip_be)) return false;
      } else if (rtype == DNS_TYPE_AAAA) {
        if (rdlen != 16u) return false;
        if (!kido_egress_allows_v6(pol, rdata)) return false;
      } else if (rtype == DNS_TYPE_SVCB || rtype == DNS_TYPE_HTTPS) {
        if (!check_svcb_rdata_allowed(rdata, rdlen, pol)) return false;
      }
    }
    off += rdlen;
  }
  return true;
}

static bool parse_strict_uint(const char *s, size_t len, unsigned long max_val, unsigned long *out) {
  if (!s || len == 0) return false;
  unsigned long v = 0;
  for (size_t i = 0; i < len; i++) {
    if (s[i] < '0' || s[i] > '9') return false;
    unsigned d = (unsigned)(s[i] - '0');
    if (v > (max_val - d) / 10ul) return false;
    v = v * 10ul + d;
  }
  *out = v;
  return true;
}

static bool add_allow_cidr(kido_egress_policy_t *pol, const char *val, size_t len) {
  if (len == 0 || len >= 128) return false;
  char buf[128];
  memcpy(buf, val, len);
  buf[len] = '\0';

  char *slash = strchr(buf, '/');
  const char *prefix_str = NULL;
  if (slash) {
    *slash = '\0';
    prefix_str = slash + 1;
  }

  struct in_addr v4;
  if (inet_pton(AF_INET, buf, &v4) == 1) {
    unsigned long p = 32;
    if (prefix_str && !parse_strict_uint(prefix_str, strlen(prefix_str), 32, &p)) {
      return false;
    }
    if (pol->allow_v4_count >= KIDO_EGRESS_MAX_ALLOW) return false;
    uint32_t mask = (p == 0) ? 0u : (0xffffffffu << (32u - (unsigned)p));
    kido_cidr_v4_t c;
    c.mask_host = mask;
    c.net_host = ntohl(v4.s_addr) & mask;
    c.prefix = (uint8_t)p;
    pol->allow_v4[pol->allow_v4_count++] = c;
    return true;
  }

  struct in6_addr v6;
  if (inet_pton(AF_INET6, buf, &v6) == 1) {
    unsigned long p = 128;
    if (prefix_str && !parse_strict_uint(prefix_str, strlen(prefix_str), 128, &p)) {
      return false;
    }
    uint32_t mapped_v4_be = 0;
    if (unwrap_embedded_v4(v6.s6_addr, &mapped_v4_be) == EMBED_V4_MAPPED && p >= 96) {
      if (pol->allow_v4_count >= KIDO_EGRESS_MAX_ALLOW) return false;
      unsigned p4 = (unsigned)(p - 96);
      uint32_t mask = (p4 == 0) ? 0u : (0xffffffffu << (32u - p4));
      kido_cidr_v4_t c;
      c.mask_host = mask;
      c.net_host = ntohl(mapped_v4_be) & mask;
      c.prefix = (uint8_t)p4;
      pol->allow_v4[pol->allow_v4_count++] = c;
      return true;
    }
    if (pol->allow_v6_count >= KIDO_EGRESS_MAX_ALLOW) return false;
    kido_cidr_v6_t c6;
    memset(&c6, 0, sizeof(c6));
    c6.prefix = (uint8_t)p;
    size_t full_bytes = (size_t)(p / 8ul);
    unsigned rem_bits = (unsigned)(p % 8ul);
    if (full_bytes > 0) {
      memcpy(c6.net, v6.s6_addr, full_bytes);
    }
    if (rem_bits > 0) {
      uint8_t mask = (uint8_t)(0xffu << (8u - rem_bits));
      c6.net[full_bytes] = (uint8_t)(v6.s6_addr[full_bytes] & mask);
    }
    pol->allow_v6[pol->allow_v6_count++] = c6;
    return true;
  }

  return false;
}

static bool token_eq(const char *s, size_t len, const char *lit) {
  size_t llen = strlen(lit);
  return len == llen && memcmp(s, lit, llen) == 0;
}

bool kido_egress_parse_spec(const char *spec, kido_egress_policy_t *out) {
  if (!spec || !out) return false;
  kido_egress_policy_t pol;
  memset(&pol, 0, sizeof(pol));

  const char *p = spec;
  while (*p && isspace((unsigned char)*p)) p++;
  if (*p == '\0') return false;

  bool has_mode = false;
  for (;;) {
    const char *comma = strchr(p, ',');
    const char *end = comma ? comma : (p + strlen(p));
    const char *ts = p;
    const char *te = end;
    while (ts < te && isspace((unsigned char)*ts)) ts++;
    while (te > ts && isspace((unsigned char)*(te - 1))) te--;
    size_t tlen = (size_t)(te - ts);
    if (tlen == 0) return false;

    const char *eq = memchr(ts, '=', tlen);
    if (eq) {
      const char *ks = ts;
      const char *ke = eq;
      while (ke > ks && isspace((unsigned char)*(ke - 1))) ke--;
      const char *vs = eq + 1;
      const char *ve = te;
      while (vs < ve && isspace((unsigned char)*vs)) vs++;
      size_t klen = (size_t)(ke - ks);
      size_t vlen = (size_t)(ve - vs);
      if (klen == 0 || vlen == 0) return false;

      if (token_eq(ks, klen, "allow")) {
        if (!add_allow_cidr(&pol, vs, vlen)) return false;
      } else if (token_eq(ks, klen, "dns")) {
        if (vlen == 0 || vlen >= 64) return false;
        char dbuf[64];
        memcpy(dbuf, vs, vlen);
        dbuf[vlen] = '\0';
        struct in_addr dns_ip;
        if (inet_pton(AF_INET, dbuf, &dns_ip) != 1) return false;
        if (kido_egress_is_always_forbidden_v4(dns_ip.s_addr)) return false;
        bool dup = false;
        for (size_t i = 0; i < pol.dns_count; i++) {
          if (pol.dns_overrides[i] == dns_ip.s_addr) {
            dup = true;
            break;
          }
        }
        if (!dup) {
          if (pol.dns_count >= KIDO_EGRESS_MAX_DNS) return false;
          pol.dns_overrides[pol.dns_count++] = dns_ip.s_addr;
        }
      } else if (token_eq(ks, klen, "max-conn-rate")) {
        unsigned long v = 0;
        if (!parse_strict_uint(vs, vlen, UINT32_MAX, &v)) return false;
        pol.max_conn_rate_per_sec = (uint32_t)v;
      } else if (token_eq(ks, klen, "max-conn-burst")) {
        unsigned long v = 0;
        if (!parse_strict_uint(vs, vlen, UINT32_MAX, &v)) return false;
        pol.max_conn_burst = (uint32_t)v;
      } else if (token_eq(ks, klen, "max-conns")) {
        // Fail closed on non-zero active connection caps (stateless L2 NAT cannot enforce total active conns).
        unsigned long v = 0;
        if (!parse_strict_uint(vs, vlen, UINT32_MAX, &v) || v > 0) return false;
      } else {
        return false;
      }
    } else {
      if (has_mode) return false;
      if (token_eq(ts, tlen, "standard") || token_eq(ts, tlen, "default") ||
          token_eq(ts, tlen, "unrestricted")) {
        pol.mode = KIDO_EGRESS_STANDARD;
      } else if (token_eq(ts, tlen, "public-only") || token_eq(ts, tlen, "strict")) {
        pol.mode = KIDO_EGRESS_PUBLIC_ONLY;
      } else if (token_eq(ts, tlen, "allowlist")) {
        pol.mode = KIDO_EGRESS_ALLOWLIST;
      } else if (token_eq(ts, tlen, "none") || token_eq(ts, tlen, "deny-all")) {
        pol.mode = KIDO_EGRESS_NONE;
      } else {
        return false;
      }
      has_mode = true;
    }

    if (!comma) break;
    p = comma + 1;
  }

  if (!has_mode) return false;
  if (pol.mode == KIDO_EGRESS_NONE &&
      (pol.allow_v4_count > 0 || pol.allow_v6_count > 0 || pol.dns_count > 0)) {
    return false;
  }
  if (pol.mode == KIDO_EGRESS_PUBLIC_ONLY) {
    for (size_t i = 0; i < pol.dns_count; i++) {
      if (kido_egress_is_private_or_reserved_v4(pol.dns_overrides[i]) &&
          !policy_matches_allow_v4(&pol, pol.dns_overrides[i])) {
        return false;
      }
    }
  } else if (pol.mode == KIDO_EGRESS_ALLOWLIST) {
    for (size_t i = 0; i < pol.dns_count; i++) {
      if (!policy_matches_allow_v4(&pol, pol.dns_overrides[i])) {
        return false;
      }
    }
  }
  *out = pol;
  return true;
}

// RFC 1624 incremental one's-complement checksum update for a 4-byte aligned field.
// Operates in raw memory order (endian-independent for 16-bit one's complement sums).
static uint16_t csum_replace4(uint16_t old_csum, uint32_t old_val, uint32_t new_val) {
  uint32_t sum = (~old_csum) & 0xffffu;
  uint16_t o0 = (uint16_t)(old_val & 0xffffu);
  uint16_t o1 = (uint16_t)(old_val >> 16);
  uint16_t n0 = (uint16_t)(new_val & 0xffffu);
  uint16_t n1 = (uint16_t)(new_val >> 16);
  sum += (~o0) & 0xffffu;
  sum += (~o1) & 0xffffu;
  sum += n0;
  sum += n1;
  while (sum >> 16) {
    sum = (sum & 0xffffu) + (sum >> 16);
  }
  return (uint16_t)(~sum);
}

bool kido_egress_requires_enforcement(const kido_egress_policy_t *pol) {
  if (!pol) return false;
  return pol->mode != KIDO_EGRESS_STANDARD ||
         pol->max_conn_rate_per_sec > 0u ||
         pol->dns_count > 0u;
}

static bool is_broadcast_or_multicast(const uint8_t mac[6]) {
  return (mac[0] & 1u) != 0;
}

static void gw_flow_record(kido_nat_state *st, uint16_t gw_port, uint16_t guest_port) {
  uint64_t seq = ++st->gw_flow_seq;
  for (size_t i = 0; i < KIDO_NAT_MAX_GW_FLOWS; i++) {
    if (st->gw_flows[i].active && st->gw_flows[i].gw_port == gw_port &&
        st->gw_flows[i].guest_port == guest_port) {
      st->gw_flows[i].last_seq = seq;
      st->gw_flows[i].fin_mask = 0;
      return;
    }
  }
  for (size_t i = 0; i < KIDO_NAT_MAX_GW_FLOWS; i++) {
    if (!st->gw_flows[i].active) {
      st->gw_flows[i].gw_port = gw_port;
      st->gw_flows[i].guest_port = guest_port;
      st->gw_flows[i].last_seq = seq;
      st->gw_flows[i].fin_mask = 0;
      st->gw_flows[i].active = true;
      return;
    }
  }
  // Evict in priority order: oldest both-FIN, else oldest single-FIN, else oldest LRU active flow.
  size_t victim = 0;
  uint8_t best_prio = 0;
  uint64_t best_seq = UINT64_MAX;
  for (size_t i = 0; i < KIDO_NAT_MAX_GW_FLOWS; i++) {
    uint8_t fm = st->gw_flows[i].fin_mask;
    uint8_t prio = (fm == 0x03u) ? 3u : (fm != 0u ? 2u : 1u);
    if (prio > best_prio || (prio == best_prio && st->gw_flows[i].last_seq < best_seq)) {
      best_prio = prio;
      best_seq = st->gw_flows[i].last_seq;
      victim = i;
    }
  }
  st->gw_flows[victim].gw_port = gw_port;
  st->gw_flows[victim].guest_port = guest_port;
  st->gw_flows[victim].last_seq = seq;
  st->gw_flows[victim].fin_mask = 0;
  st->gw_flows[victim].active = true;
}

static bool gw_flow_touch(kido_nat_state *st, uint16_t gw_port, uint16_t guest_port,
                          uint8_t fin_bit) {
  for (size_t i = 0; i < KIDO_NAT_MAX_GW_FLOWS; i++) {
    if (st->gw_flows[i].active && st->gw_flows[i].gw_port == gw_port &&
        st->gw_flows[i].guest_port == guest_port) {
      st->gw_flows[i].last_seq = ++st->gw_flow_seq;
      st->gw_flows[i].fin_mask |= fin_bit;
      return true;
    }
  }
  return false;
}

static void gw_flow_remove(kido_nat_state *st, uint16_t gw_port, uint16_t guest_port) {
  for (size_t i = 0; i < KIDO_NAT_MAX_GW_FLOWS; i++) {
    if (st->gw_flows[i].active && st->gw_flows[i].gw_port == gw_port &&
        st->gw_flows[i].guest_port == guest_port) {
      st->gw_flows[i].active = false;
      st->gw_flows[i].fin_mask = 0;
      st->gw_flows[i].last_seq = 0;
      return;
    }
  }
}

static bool nat_rate_allow_syn(kido_nat_state *st) {
  uint32_t rate = st->egress.max_conn_rate_per_sec;
  if (rate == 0u) return true;
  double burst = (double)(st->egress.max_conn_burst > 0u ? st->egress.max_conn_burst : rate);
  if (burst < 1.0) burst = 1.0;
  uint64_t now = monotonic_now_ns();
  if (!st->rate_initialized) {
    st->rate_tokens = burst;
    st->rate_last_ns = now;
    st->rate_initialized = true;
  } else if (now > st->rate_last_ns) {
    double dt = (double)(now - st->rate_last_ns) / 1e9;
    st->rate_tokens += dt * (double)rate;
    if (st->rate_tokens > burst) st->rate_tokens = burst;
    st->rate_last_ns = now;
  }
  if (st->rate_tokens < 1.0) return false;
  st->rate_tokens -= 1.0;
  return true;
}

static bool is_valid_dhcp_client_request(const uint8_t *payload, size_t len, const uint8_t orig_mac[6]) {
  static const uint8_t kCookie[4] = {0x63, 0x82, 0x53, 0x63};
  if (len < 244u || len > 576u) return false;
  if (payload[0] != 1u || payload[1] != 1u || payload[2] != 6u) return false;
  if (memcmp(payload + 28u, orig_mac, 6u) != 0) return false;
  if (memcmp(payload + 236u, kCookie, 4u) != 0) return false;

  bool saw_msg_type = false;
  bool saw_end = false;
  size_t i = 240u;
  while (i < len) {
    uint8_t opt = payload[i];
    if (opt == 255u) {
      saw_end = true;
      break;
    }
    if (opt == 0u) {
      i++;
      continue;
    }
    if (i + 1u >= len) return false;
    uint8_t olen = payload[i + 1u];
    if (i + 2u + (size_t)olen > len) return false;
    if (opt == 53u) {
      if (olen != 1u) return false;
      uint8_t mt = payload[i + 2u];
      // DISCOVER=1, REQUEST=3, DECLINE=4, RELEASE=7, INFORM=8
      if (mt != 1u && mt != 3u && mt != 4u && mt != 7u && mt != 8u) return false;
      saw_msg_type = true;
    }
    i += 2u + (size_t)olen;
  }
  return saw_msg_type && saw_end;
}

static uint16_t compute_udp_checksum(uint32_t src_ip, uint32_t dst_ip, const uint8_t *udp,
                                     size_t udp_len) {
  uint32_t sum = 0;
  sum += (uint16_t)(src_ip & 0xffffu);
  sum += (uint16_t)(src_ip >> 16);
  sum += (uint16_t)(dst_ip & 0xffffu);
  sum += (uint16_t)(dst_ip >> 16);
  uint16_t proto_word = htons(IP_PROTO_UDP);
  uint16_t len_word = htons((uint16_t)udp_len);
  sum += proto_word;
  sum += len_word;

  size_t i = 0;
  while (i + 1u < udp_len) {
    uint16_t w = read_u16_raw(udp + i);
    sum += w;
    i += 2u;
  }
  if (i < udp_len) {
    uint16_t w = 0;
    memcpy(&w, udp + i, 1u);
    sum += w;
  }
  while (sum >> 16) {
    sum = (sum & 0xffffu) + (sum >> 16);
  }
  uint16_t res = (uint16_t)(~sum);
  return res == 0u ? 0xffffu : res;
}

static void sanitize_dhcp_reply_dns(const kido_nat_state *st, uint8_t *ip, size_t tot_len,
                                    size_t ihl) {
  static const uint8_t kCookie[4] = {0x63, 0x82, 0x53, 0x63};
  if (st->egress.mode == KIDO_EGRESS_STANDARD && st->egress.dns_count == 0u) return;
  if (ihl + UDP_HDR_LEN > tot_len) return;
  uint8_t *udp = ip + ihl;
  uint16_t sport = read_be16(udp);
  uint16_t dport = read_be16(udp + 2u);
  if (sport != 67u || dport != 68u) return;
  uint16_t ulen = read_be16(udp + 4u);
  if (ulen < UDP_HDR_LEN || ihl + (size_t)ulen > tot_len) return;
  uint8_t *bootp = udp + UDP_HDR_LEN;
  size_t blen = (size_t)ulen - UDP_HDR_LEN;
  if (blen < 244u || bootp[0] != 2u || memcmp(bootp + 236u, kCookie, 4u) != 0) return;

  bool has_replacement = false;
  uint32_t repl_dns_be = 0;
  if (st->egress.mode == KIDO_EGRESS_STANDARD && st->egress.dns_count > 0u) {
    has_replacement = true;
    repl_dns_be = st->egress.dns_overrides[0];
  } else if (st->egress.mode == KIDO_EGRESS_PUBLIC_ONLY) {
    has_replacement = true;
    if (st->egress.dns_count > 0u) {
      repl_dns_be = st->egress.dns_overrides[0];
    } else {
      repl_dns_be = htonl(0x01010101u);  // 1.1.1.1 safe public DNS fallback
    }
  } else if (st->egress.mode == KIDO_EGRESS_ALLOWLIST && st->egress.dns_count > 0u) {
    has_replacement = true;
    repl_dns_be = st->egress.dns_overrides[0];
  }

  bool modified = false;
  size_t i = 240u;
  while (i < blen) {
    uint8_t opt = bootp[i];
    if (opt == 255u) break;
    if (opt == 0u) {
      i++;
      continue;
    }
    if (i + 1u >= blen) break;
    uint8_t olen = bootp[i + 1u];
    if (i + 2u + (size_t)olen > blen) break;
    if (opt == 6u) {
      if (has_replacement && olen >= 4u && (olen % 4u) == 0u) {
        for (size_t off = 0; off < olen; off += 4u) {
          write_u32_raw(bootp + i + 2u + off, repl_dns_be);
        }
        modified = true;
      } else {
        // Strip Option 6 by overwriting with DHCP PAD (0x00) bytes.
        memset(bootp + i, 0, 2u + (size_t)olen);
        modified = true;
      }
    }
    i += 2u + (size_t)olen;
  }

  if (modified) {
    uint16_t old_csum = read_u16_raw(udp + 6u);
    if (old_csum != 0u) {
      write_u16_raw(udp + 6u, 0u);
      uint32_t src_ip = read_u32_raw(ip + 12u);
      uint32_t dst_ip = read_u32_raw(ip + 16u);
      uint16_t new_csum = compute_udp_checksum(src_ip, dst_ip, udp, (size_t)ulen);
      write_u16_raw(udp + 6u, new_csum);
    }
  }
}

static void rewrite_ipv4_addr(uint8_t *ip, size_t ip_len, size_t field_off, uint32_t old_ip, uint32_t new_ip) {
  write_u32_raw(ip + field_off, new_ip);

  // Update IPv4 header checksum at offset 10.
  uint16_t ip_csum = read_u16_raw(ip + 10);
  ip_csum = csum_replace4(ip_csum, old_ip, new_ip);
  write_u16_raw(ip + 10, ip_csum);

  // Update L4 TCP/UDP pseudo-header checksum on non-fragmented / first-fragment packets.
  uint16_t frag = read_be16(ip + 6);
  if ((frag & 0x1fffu) != 0) {
    return;
  }
  size_t ihl = (size_t)(ip[0] & 0x0fu) * 4u;
  uint8_t proto = ip[9];
  if (proto == IP_PROTO_TCP && ihl + TCP_MIN_LEN <= ip_len) {
    uint16_t l4 = read_u16_raw(ip + ihl + 16);
    l4 = csum_replace4(l4, old_ip, new_ip);
    write_u16_raw(ip + ihl + 16, l4);
  } else if (proto == IP_PROTO_UDP && ihl + UDP_HDR_LEN <= ip_len) {
    uint16_t l4 = read_u16_raw(ip + ihl + 6);
    if (l4 != 0) {
      l4 = csum_replace4(l4, old_ip, new_ip);
      if (l4 == 0) {
        l4 = 0xffffu; // RFC 768: transmitted zero checksum is represented as 0xffff
      }
      write_u16_raw(ip + ihl + 6, l4);
    }
  }
}

bool kido_nat_guest_to_ext(kido_nat_state *st, uint8_t *frame, size_t len) {
  if (!st || !frame || len < ETH_HDR_LEN) {
    return false;
  }
  uint16_t ethertype = read_be16(frame + 12);

  if (ethertype == ETH_TYPE_ARP) {
    if (len < ARP_PKT_LEN) {
      return false;
    }
    if (read_be16(frame + 14) != 1 || read_be16(frame + 16) != ETH_TYPE_IPV4 ||
        frame[18] != 6 || frame[19] != 4) {
      return false;
    }
    if (memcmp(frame + 6, st->orig_mac, 6) != 0 || memcmp(frame + 22, st->orig_mac, 6) != 0) {
      return false;
    }
    if (st->egress.mode != KIDO_EGRESS_STANDARD) {
      uint16_t arp_op = read_be16(frame + 20);
      uint32_t spa = read_u32_raw(frame + 28);
      uint32_t tpa = read_u32_raw(frame + 38);
      if (arp_op != 1u && arp_op != 2u) {
        return false;
      }
      bool valid_dad = (arp_op == 1u && spa == 0u && tpa == st->orig_ip);
      bool valid_self_or_gw = (spa == st->orig_ip && (tpa == st->orig_ip || tpa == st->orig_gw));
      if (!valid_dad && !valid_self_or_gw) {
        return false;
      }
    }
    memcpy(frame + 6, st->ext_mac, 6);
    memcpy(frame + 22, st->ext_mac, 6);
    if (read_u32_raw(frame + 28) == st->orig_ip) {
      write_u32_raw(frame + 28, st->ext_ip);
    }
    if (read_u32_raw(frame + 38) == st->orig_ip) {
      write_u32_raw(frame + 38, st->ext_ip);
    } else if (st->orig_gw != st->ext_gw && read_u32_raw(frame + 38) == st->orig_gw) {
      write_u32_raw(frame + 38, st->ext_gw);
    }
    if (st->has_ext_gw_mac && !is_broadcast_or_multicast(frame) &&
        read_u32_raw(frame + 38) == st->ext_gw) {
      memcpy(frame, st->ext_gw_mac, 6);
      memcpy(frame + 32, st->ext_gw_mac, 6);
    }
    return true;
  }

  if (ethertype == ETH_TYPE_IPV4) {
    if (len < ETH_HDR_LEN + IPV4_MIN_LEN) {
      return false;
    }
    if (memcmp(frame + 6, st->orig_mac, 6) != 0) {
      return false;
    }
    uint8_t *ip = frame + ETH_HDR_LEN;
    size_t ip_len = len - ETH_HDR_LEN;
    if ((ip[0] >> 4) != 4) {
      return false;
    }
    size_t ihl = (size_t)(ip[0] & 0x0fu) * 4u;
    if (ihl < IPV4_MIN_LEN || ihl > ip_len) {
      return false;
    }
    uint16_t tot_len = read_be16(ip + 2);
    if (tot_len < ihl || tot_len > ip_len) {
      return false;
    }

    uint32_t src_ip = read_u32_raw(ip + 12);
    uint32_t dst_ip = read_u32_raw(ip + 16);

    uint16_t frag = read_be16(ip + 6);
    bool is_fragmented = (frag & 0x3fffu) != 0;
    uint8_t proto = ip[9];

    if (st->egress.mode != KIDO_EGRESS_STANDARD) {
      // Disallow IPv4 options (LSRR/SSRR) and IPv4 fragmentation under enforced egress policies.
      if (ihl != IPV4_MIN_LEN || is_fragmented) {
        return false;
      }
      bool allowed = false;

      // Validate genuine BOOTP/DHCP client requests (UDP 68 -> 67) to broadcast or gateway.
      if (proto == IP_PROTO_UDP && ihl + UDP_HDR_LEN <= tot_len &&
          (dst_ip == 0xffffffffu || dst_ip == st->orig_gw) &&
          (src_ip == 0u || src_ip == st->orig_ip)) {
        uint16_t sport = read_be16(ip + ihl);
        uint16_t dport = read_be16(ip + ihl + 2u);
        uint16_t ulen = read_be16(ip + ihl + 4u);
        if (sport == 68u && dport == 67u && ulen >= UDP_HDR_LEN &&
            ihl + (size_t)ulen <= tot_len &&
            is_valid_dhcp_client_request(ip + ihl + UDP_HDR_LEN, (size_t)ulen - UDP_HDR_LEN,
                                         st->orig_mac)) {
          allowed = true;
        }
      }

      if (!allowed) {
        // Reject source-IP spoofing on all non-DHCP outbound traffic.
        if (src_ip != st->orig_ip) {
          return false;
        }
        // Allow guest replies back to host gateway ONLY for host-initiated inbound TCP flows
        // tracked from kido_nat_ext_to_guest (kido-agent and port forwards).
        if (dst_ip == st->orig_gw) {
          if (proto == IP_PROTO_TCP && ihl + TCP_MIN_LEN <= tot_len) {
            uint16_t sport = read_be16(ip + ihl);
            uint16_t dport = read_be16(ip + ihl + 2u);
            uint8_t tcp_flags = ip[ihl + 13u];
            bool is_syn_only = ((tcp_flags & 0x02u) != 0) && ((tcp_flags & 0x10u) == 0);
            uint8_t fin_bit = (tcp_flags & 0x01u) ? 0x02u : 0u;
            if (!is_syn_only && gw_flow_touch(st, dport, sport, fin_bit)) {
              if ((tcp_flags & 0x04u) != 0) {
                gw_flow_remove(st, dport, sport);
              }
              allowed = true;
            }
          }
        }
      }

      if (!allowed) {
        if (!kido_egress_allows_v4(&st->egress, dst_ip)) {
          return false;
        }
        // Enforce optional connection-rate token bucket on outbound TCP SYN packets.
        if (proto == IP_PROTO_TCP && ihl + TCP_MIN_LEN <= tot_len) {
          uint8_t tcp_flags = ip[ihl + 13u];
          if (((tcp_flags & 0x02u) != 0) && ((tcp_flags & 0x10u) == 0)) {
            if (!nat_rate_allow_syn(st)) {
              return false;
            }
          }
        }
      }
    } else if (st->egress.max_conn_rate_per_sec > 0u) {
      if (is_fragmented) {
        return false;
      }
      if (dst_ip != st->orig_gw && proto == IP_PROTO_TCP && ihl + TCP_MIN_LEN <= tot_len) {
        uint8_t tcp_flags = ip[ihl + 13u];
        if (((tcp_flags & 0x02u) != 0) && ((tcp_flags & 0x10u) == 0)) {
          if (!nat_rate_allow_syn(st)) {
            return false;
          }
        }
      }
    }

    memcpy(frame + 6, st->ext_mac, 6);

    // Rewrite destination MAC to current gateway MAC for gateway or off-subnet traffic,
    // which handles bridge MAC changes across snapshots or switching to a different subnet.
    bool to_gw = (dst_ip == st->orig_gw) ||
                 ((dst_ip & st->orig_mask) != (st->orig_gw & st->orig_mask));
    if (st->has_ext_gw_mac && to_gw && !is_broadcast_or_multicast(frame)) {
      memcpy(frame, st->ext_gw_mac, 6);
    }

    if (src_ip == st->orig_ip && st->orig_ip != st->ext_ip) {
      rewrite_ipv4_addr(ip, tot_len, 12, st->orig_ip, st->ext_ip);
    }
    if (dst_ip == st->orig_gw && st->orig_gw != st->ext_gw) {
      rewrite_ipv4_addr(ip, tot_len, 16, st->orig_gw, st->ext_gw);
    }
    return true;
  }

  // Drop non-IPv4/ARP (e.g. IPv6 link-local/multicast) to prevent L2 cross-talk.
  return false;
}

bool kido_nat_ext_to_guest(kido_nat_state *st, uint8_t *frame, size_t len, bool *learned_gw_mac) {
  if (learned_gw_mac) {
    *learned_gw_mac = false;
  }
  if (!st || !frame || len < ETH_HDR_LEN) {
    return false;
  }
  // Never loop back our own frames.
  if (memcmp(frame + 6, st->ext_mac, 6) == 0) {
    return false;
  }
  uint16_t ethertype = read_be16(frame + 12);

  if (ethertype == ETH_TYPE_ARP) {
    if (len < ARP_PKT_LEN) {
      return false;
    }
    if (read_be16(frame + 14) != 1 || read_be16(frame + 16) != ETH_TYPE_IPV4 ||
        frame[18] != 6 || frame[19] != 4) {
      return false;
    }
    uint32_t spa = read_u32_raw(frame + 28);
    uint32_t tpa = read_u32_raw(frame + 38);
    if (spa == st->ext_gw && !is_broadcast_or_multicast(frame + 22)) {
      if (!st->has_ext_gw_mac || memcmp(st->ext_gw_mac, frame + 22, 6) != 0) {
        memcpy(st->ext_gw_mac, frame + 22, 6);
        st->has_ext_gw_mac = true;
        if (learned_gw_mac) {
          *learned_gw_mac = true;
        }
      }
    }
    if (tpa != st->ext_ip) {
      return false;
    }
    if (st->egress.mode != KIDO_EGRESS_STANDARD && spa != st->ext_gw && spa != st->ext_ip) {
      // Block inbound ARP from sibling VMs or arbitrary LAN peers under enforced egress.
      return false;
    }
    if (memcmp(frame, st->ext_mac, 6) == 0) {
      memcpy(frame, st->orig_mac, 6);
    }
    if (memcmp(frame + 32, st->ext_mac, 6) == 0) {
      memcpy(frame + 32, st->orig_mac, 6);
    }
    write_u32_raw(frame + 38, st->orig_ip);
    if (spa == st->ext_gw && st->ext_gw != st->orig_gw) {
      write_u32_raw(frame + 28, st->orig_gw);
    }
    return true;
  }

  if (ethertype == ETH_TYPE_IPV4) {
    if (len < ETH_HDR_LEN + IPV4_MIN_LEN) {
      return false;
    }
    uint8_t *ip = frame + ETH_HDR_LEN;
    size_t ip_len = len - ETH_HDR_LEN;
    if ((ip[0] >> 4) != 4) {
      return false;
    }
    size_t ihl = (size_t)(ip[0] & 0x0fu) * 4u;
    if (ihl < IPV4_MIN_LEN || ihl > ip_len) {
      return false;
    }
    uint16_t tot_len = read_be16(ip + 2);
    if (tot_len < ihl || tot_len > ip_len) {
      return false;
    }

    uint32_t src_ip = read_u32_raw(ip + 12);
    uint32_t dst_ip = read_u32_raw(ip + 16);
    if (src_ip == st->ext_gw && !is_broadcast_or_multicast(frame + 6)) {
      if (!st->has_ext_gw_mac || memcmp(st->ext_gw_mac, frame + 6, 6) != 0) {
        memcpy(st->ext_gw_mac, frame + 6, 6);
        st->has_ext_gw_mac = true;
        if (learned_gw_mac) {
          *learned_gw_mac = true;
        }
      }
    }
    if (dst_ip != st->ext_ip) {
      return false;
    }

    uint16_t frag = read_be16(ip + 6);
    bool is_fragmented = (frag & 0x3fffu) != 0;
    uint8_t proto = ip[9];

    if (st->egress.mode != KIDO_EGRESS_STANDARD) {
      // Drop fragmented inbound IPv4 packets so L4 DNS/DHCP/TCP filters cannot be bypassed.
      if (is_fragmented) {
        return false;
      }
      // Block unsolicited lateral inbound packets from sibling VMs / private LAN peers.
      if (src_ip != st->ext_gw && !kido_egress_allows_v4(&st->egress, src_ip)) {
        return false;
      }
    } else if (st->egress.dns_count > 0u && is_fragmented && src_ip == st->ext_gw) {
      return false;
    }

    // Track host-initiated inbound TCP connections from ext_gw (e.g. kido-agent, port forwards).
    if (!is_fragmented && src_ip == st->ext_gw && proto == IP_PROTO_TCP &&
        ihl + TCP_MIN_LEN <= tot_len) {
      uint16_t sport = read_be16(ip + ihl);
      uint16_t dport = read_be16(ip + ihl + 2u);
      uint8_t tcp_flags = ip[ihl + 13u];
      if (((tcp_flags & 0x02u) != 0) && ((tcp_flags & 0x10u) == 0)) {
        gw_flow_record(st, sport, dport);
      } else if ((tcp_flags & 0x04u) != 0) {
        gw_flow_remove(st, sport, dport);
      } else {
        uint8_t fin_bit = (tcp_flags & 0x01u) ? 0x01u : 0u;
        (void)gw_flow_touch(st, sport, dport, fin_bit);
      }
    }

    // Filter inbound UDP DNS replies against private/reserved IP rebinding under enforced egress.
    if (st->egress.mode != KIDO_EGRESS_STANDARD && proto == IP_PROTO_UDP &&
        ihl + UDP_HDR_LEN <= tot_len) {
      uint16_t sport = read_be16(ip + ihl);
      uint16_t ulen = read_be16(ip + ihl + 4u);
      if (sport == 53u) {
        if (ulen < UDP_HDR_LEN || ihl + (size_t)ulen > tot_len ||
            !kido_egress_dns_reply_allowed(ip + ihl + UDP_HDR_LEN, (size_t)ulen - UDP_HDR_LEN,
                                           &st->egress)) {
          return false;
        }
      }
    }

    if (memcmp(frame, st->ext_mac, 6) == 0) {
      memcpy(frame, st->orig_mac, 6);
    }
    if (st->ext_ip != st->orig_ip) {
      rewrite_ipv4_addr(ip, tot_len, 16, st->ext_ip, st->orig_ip);
    }
    if (src_ip == st->ext_gw && st->ext_gw != st->orig_gw) {
      rewrite_ipv4_addr(ip, tot_len, 12, st->ext_gw, st->orig_gw);
    }
    if ((st->egress.mode != KIDO_EGRESS_STANDARD || st->egress.dns_count > 0u) &&
        !is_fragmented && src_ip == st->ext_gw && proto == IP_PROTO_UDP) {
      sanitize_dhcp_reply_dns(st, ip, tot_len, ihl);
    }
    return true;
  }

  return false;
}

size_t kido_nat_build_arp_probe(const kido_nat_state *st, uint8_t out[42]) {
  memset(out, 0, ARP_PKT_LEN);
  memset(out, 0xff, 6);                   // dst = broadcast
  memcpy(out + 6, st->ext_mac, 6);        // src = ext_mac
  write_be16(out + 12, ETH_TYPE_ARP);
  write_be16(out + 14, 1);                // Ethernet
  write_be16(out + 16, ETH_TYPE_IPV4);
  out[18] = 6;
  out[19] = 4;
  write_be16(out + 20, 1);                // ARP Request
  memcpy(out + 22, st->ext_mac, 6);
  write_u32_raw(out + 28, st->ext_ip);
  write_u32_raw(out + 38, st->ext_gw);
  return ARP_PKT_LEN;
}

size_t kido_nat_build_gw_garp(const kido_nat_state *st, uint8_t out[42]) {
  if (!st || !st->has_ext_gw_mac) {
    return 0;
  }
  memset(out, 0, ARP_PKT_LEN);
  memcpy(out, st->orig_mac, 6);           // dst = guest orig_mac
  memcpy(out + 6, st->ext_gw_mac, 6);     // src = ext_gw_mac
  write_be16(out + 12, ETH_TYPE_ARP);
  write_be16(out + 14, 1);
  write_be16(out + 16, ETH_TYPE_IPV4);
  out[18] = 6;
  out[19] = 4;
  write_be16(out + 20, 2);                // ARP Reply
  memcpy(out + 22, st->ext_gw_mac, 6);
  write_u32_raw(out + 28, st->orig_gw);
  memcpy(out + 32, st->orig_mac, 6);
  write_u32_raw(out + 38, st->orig_ip);
  return ARP_PKT_LEN;
}

static int hex_nibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

bool kido_parse_mac(const char *s, uint8_t out[6]) {
  if (!s || strlen(s) != 17) {
    return false;
  }
  for (int i = 0; i < 6; i++) {
    int hi = hex_nibble(s[i * 3]);
    int lo = hex_nibble(s[i * 3 + 1]);
    if (hi < 0 || lo < 0) return false;
    if (i < 5 && s[i * 3 + 2] != ':') return false;
    out[i] = (uint8_t)((hi << 4) | lo);
  }
  return true;
}
