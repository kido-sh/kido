#ifndef KIDO_NAT_PROXY_H
#define KIDO_NAT_PROXY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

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
} kido_nat_state;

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
