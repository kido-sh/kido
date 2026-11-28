#include "nat_proxy.h"

#include <arpa/inet.h>
#include <string.h>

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
};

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

static bool is_broadcast_or_multicast(const uint8_t mac[6]) {
  return (mac[0] & 1u) != 0;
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

    if (memcmp(frame, st->ext_mac, 6) == 0) {
      memcpy(frame, st->orig_mac, 6);
    }
    if (st->ext_ip != st->orig_ip) {
      rewrite_ipv4_addr(ip, tot_len, 16, st->ext_ip, st->orig_ip);
    }
    if (src_ip == st->ext_gw && st->ext_gw != st->orig_gw) {
      rewrite_ipv4_addr(ip, tot_len, 12, st->ext_gw, st->orig_gw);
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
