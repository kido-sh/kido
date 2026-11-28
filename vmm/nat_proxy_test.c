#include "nat_proxy.h"

#include <arpa/inet.h>
#include <assert.h>
#include <stdio.h>
#include <string.h>

static uint16_t ones_checksum(const uint8_t *buf, size_t len) {
  uint32_t sum = 0;
  size_t i = 0;
  while (i + 1 < len) {
    uint16_t word;
    memcpy(&word, buf + i, 2);
    sum += word;
    i += 2;
  }
  if (i < len) {
    uint16_t word = 0;
    memcpy(&word, buf + i, 1);
    sum += word;
  }
  while (sum >> 16) {
    sum = (sum & 0xffffu) + (sum >> 16);
  }
  return (uint16_t)(~sum);
}

static uint16_t l4_checksum(uint32_t src_ip, uint32_t dst_ip, uint8_t proto, const uint8_t *l4, size_t l4_len) {
  uint8_t pseudo[12];
  memcpy(pseudo, &src_ip, 4);
  memcpy(pseudo + 4, &dst_ip, 4);
  pseudo[8] = 0;
  pseudo[9] = proto;
  pseudo[10] = (uint8_t)(l4_len >> 8);
  pseudo[11] = (uint8_t)(l4_len & 0xff);

  uint8_t combined[256];
  assert(12 + l4_len <= sizeof(combined));
  memcpy(combined, pseudo, 12);
  memcpy(combined + 12, l4, l4_len);
  return ones_checksum(combined, 12 + l4_len);
}

static uint32_t ip4(const char *s) {
  struct in_addr a;
  assert(inet_pton(AF_INET, s, &a) == 1);
  return a.s_addr;
}

static kido_nat_state make_state(const char *orig_ip, const char *orig_gw, const char *ext_ip, const char *ext_gw) {
  kido_nat_state st;
  memset(&st, 0, sizeof(st));
  st.orig_ip = ip4(orig_ip);
  st.orig_gw = ip4(orig_gw);
  st.orig_mask = ip4("255.255.255.0");
  st.ext_ip = ip4(ext_ip);
  st.ext_gw = ip4(ext_gw);
  assert(kido_parse_mac("02:dc:72:40:00:b4", st.orig_mac));
  assert(kido_parse_mac("da:7c:c0:93:4e:7c", st.ext_mac));
  return st;
}

static void test_arp_and_gw_learning(void) {
  kido_nat_state st = make_state("192.168.64.180", "192.168.64.1", "192.168.128.2", "192.168.128.1");
  uint8_t probe[42];
  assert(kido_nat_build_arp_probe(&st, probe) == 42);
  assert(memcmp(probe + 6, st.ext_mac, 6) == 0);
  assert(kido_nat_build_gw_garp(&st, probe) == 0); // not learned yet

  // Incoming ARP request from ext_gw (192.168.128.1) asking for ext_ip (192.168.128.2)
  uint8_t gw_mac[6] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01};
  uint8_t arp[42];
  memset(arp, 0, sizeof(arp));
  memset(arp, 0xff, 6);
  memcpy(arp + 6, gw_mac, 6);
  arp[12] = 0x08; arp[13] = 0x06;
  arp[15] = 1; arp[16] = 0x08; arp[18] = 6; arp[19] = 4; arp[21] = 1;
  memcpy(arp + 22, gw_mac, 6);
  memcpy(arp + 28, &st.ext_gw, 4);
  memcpy(arp + 38, &st.ext_ip, 4);

  bool learned = false;
  assert(kido_nat_ext_to_guest(&st, arp, sizeof(arp), &learned));
  assert(learned);
  assert(st.has_ext_gw_mac);
  assert(memcmp(st.ext_gw_mac, gw_mac, 6) == 0);
  assert(memcmp(arp + 28, &st.orig_gw, 4) == 0);
  assert(memcmp(arp + 38, &st.orig_ip, 4) == 0);

  // GARP should now succeed
  uint8_t garp[42];
  assert(kido_nat_build_gw_garp(&st, garp) == 42);
  assert(memcmp(garp, st.orig_mac, 6) == 0);
  assert(memcmp(garp + 22, gw_mac, 6) == 0);
  assert(memcmp(garp + 28, &st.orig_gw, 4) == 0);

  // ARP for another VM's IP must be dropped
  uint32_t other_ip = ip4("192.168.128.99");
  memcpy(arp + 28, &st.ext_gw, 4);
  memcpy(arp + 38, &other_ip, 4);
  assert(!kido_nat_ext_to_guest(&st, arp, sizeof(arp), &learned));
  assert(!learned);
}

static void test_tcp_and_udp_checksum_roundtrip(void) {
  kido_nat_state st = make_state("192.168.64.180", "192.168.64.1", "192.168.128.2", "192.168.128.1");
  uint8_t gw_mac[6] = {0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc};
  memcpy(st.ext_gw_mac, gw_mac, 6);
  st.has_ext_gw_mac = true;

  // Build TCP SYN from host ext_gw -> ext_ip:1023
  uint8_t pkt[14 + 20 + 20 + 5];
  memset(pkt, 0, sizeof(pkt));
  memcpy(pkt, st.ext_mac, 6);
  memcpy(pkt + 6, gw_mac, 6);
  pkt[12] = 0x08; pkt[13] = 0x00;
  uint8_t *ip = pkt + 14;
  ip[0] = 0x45;
  uint16_t tot = 20 + 20 + 5;
  ip[2] = (uint8_t)(tot >> 8); ip[3] = (uint8_t)(tot & 0xff);
  ip[8] = 64; ip[9] = 6; // TCP
  memcpy(ip + 12, &st.ext_gw, 4);
  memcpy(ip + 16, &st.ext_ip, 4);
  uint16_t ipcsum = ones_checksum(ip, 20);
  memcpy(ip + 10, &ipcsum, 2);

  uint8_t *tcp = ip + 20;
  tcp[0] = 0xc0; tcp[1] = 0x01; // sport 49153
  tcp[2] = 0x03; tcp[3] = 0xff; // dport 1023
  tcp[12] = 0x50; tcp[13] = 0x02; // data offset 5, SYN
  memcpy(tcp + 20, "hello", 5);
  uint16_t tcpcsum = l4_checksum(st.ext_gw, st.ext_ip, 6, tcp, 25);
  memcpy(tcp + 16, &tcpcsum, 2);

  // Translate ext -> guest
  assert(kido_nat_ext_to_guest(&st, pkt, sizeof(pkt), NULL));
  assert(memcmp(pkt, st.orig_mac, 6) == 0);
  assert(memcmp(ip + 12, &st.orig_gw, 4) == 0);
  assert(memcmp(ip + 16, &st.orig_ip, 4) == 0);
  assert(ones_checksum(ip, 20) == 0);
  assert(l4_checksum(st.orig_gw, st.orig_ip, 6, tcp, 25) == 0);

  // Build reply from guest orig_ip -> orig_gw with stale old_gw_mac
  uint8_t old_gw[6] = {0xde, 0xad, 0xbe, 0xef, 0x00, 0x01};
  memcpy(pkt, old_gw, 6);
  memcpy(pkt + 6, st.orig_mac, 6);
  memcpy(ip + 12, &st.orig_ip, 4);
  memcpy(ip + 16, &st.orig_gw, 4);
  memset(ip + 10, 0, 2);
  ipcsum = ones_checksum(ip, 20);
  memcpy(ip + 10, &ipcsum, 2);
  memset(tcp + 16, 0, 2);
  tcpcsum = l4_checksum(st.orig_ip, st.orig_gw, 6, tcp, 25);
  memcpy(tcp + 16, &tcpcsum, 2);

  assert(kido_nat_guest_to_ext(&st, pkt, sizeof(pkt)));
  assert(memcmp(pkt, gw_mac, 6) == 0); // rewritten to live ext_gw_mac!
  assert(memcmp(pkt + 6, st.ext_mac, 6) == 0);
  assert(memcmp(ip + 12, &st.ext_ip, 4) == 0);
  assert(memcmp(ip + 16, &st.ext_gw, 4) == 0);
  assert(ones_checksum(ip, 20) == 0);
  assert(l4_checksum(st.ext_ip, st.ext_gw, 6, tcp, 25) == 0);

  // UDP with non-zero checksum and UDP with zero checksum
  uint8_t upkt[14 + 20 + 8 + 4];
  memset(upkt, 0, sizeof(upkt));
  memcpy(upkt, st.ext_mac, 6);
  memcpy(upkt + 6, gw_mac, 6);
  upkt[12] = 0x08; upkt[13] = 0x00;
  uint8_t *uip = upkt + 14;
  uip[0] = 0x45;
  uip[3] = 32; uip[8] = 64; uip[9] = 17;
  memcpy(uip + 12, &st.ext_gw, 4);
  memcpy(uip + 16, &st.ext_ip, 4);
  ipcsum = ones_checksum(uip, 20);
  memcpy(uip + 10, &ipcsum, 2);
  uint8_t *udp = uip + 20;
  udp[1] = 53; udp[3] = 53; udp[5] = 12;
  memcpy(udp + 8, "ping", 4);
  uint16_t ucsum = l4_checksum(st.ext_gw, st.ext_ip, 17, udp, 12);
  if (ucsum == 0) ucsum = 0xffff;
  memcpy(udp + 6, &ucsum, 2);

  assert(kido_nat_ext_to_guest(&st, upkt, sizeof(upkt), NULL));
  assert(ones_checksum(uip, 20) == 0);
  assert(l4_checksum(st.orig_gw, st.orig_ip, 17, udp, 12) == 0);

  // Truncated / malformed frames rejected safely
  uint8_t tiny[10] = {0};
  assert(!kido_nat_guest_to_ext(&st, tiny, sizeof(tiny)));
  assert(!kido_nat_ext_to_guest(&st, tiny, sizeof(tiny), NULL));
  // Loopback from own ext_mac dropped
  memcpy(upkt + 6, st.ext_mac, 6);
  assert(!kido_nat_ext_to_guest(&st, upkt, sizeof(upkt), NULL));
}

static void test_mac_isolation_and_arp_dad(void) {
  kido_nat_state st = make_state("192.168.64.180", "192.168.64.1", "192.168.64.201", "192.168.64.1");

  // Guest GARP/DAD for orig_ip rewrites both SPA and TPA to ext_ip.
  uint8_t dad[42];
  memset(dad, 0, sizeof(dad));
  memset(dad, 0xff, 6);
  memcpy(dad + 6, st.orig_mac, 6);
  dad[12] = 0x08; dad[13] = 0x06;
  dad[15] = 1; dad[16] = 0x08; dad[18] = 6; dad[19] = 4; dad[21] = 1;
  memcpy(dad + 22, st.orig_mac, 6);
  memcpy(dad + 28, &st.orig_ip, 4);
  memcpy(dad + 38, &st.orig_ip, 4);
  assert(kido_nat_guest_to_ext(&st, dad, sizeof(dad)));
  assert(memcmp(dad + 6, st.ext_mac, 6) == 0);
  assert(memcmp(dad + 22, st.ext_mac, 6) == 0);
  assert(memcmp(dad + 28, &st.ext_ip, 4) == 0);
  assert(memcmp(dad + 38, &st.ext_ip, 4) == 0);

  // Spoofed guest source MAC in ARP or IPv4 is dropped.
  uint8_t spoof[42];
  memcpy(spoof, dad, sizeof(spoof));
  spoof[6] = 0x02; spoof[7] = 0x99;
  assert(!kido_nat_guest_to_ext(&st, spoof, sizeof(spoof)));

  uint8_t ipkt[14 + 20 + 8];
  memset(ipkt, 0, sizeof(ipkt));
  ipkt[6] = 0x02; ipkt[7] = 0x99;
  ipkt[12] = 0x08; ipkt[13] = 0x00;
  ipkt[14] = 0x45; ipkt[17] = 28; ipkt[23] = 17;
  assert(!kido_nat_guest_to_ext(&st, ipkt, sizeof(ipkt)));

  // UDP packet with zero checksum stays zero after translation.
  memcpy(ipkt + 6, st.orig_mac, 6);
  memcpy(ipkt + 14 + 12, &st.orig_ip, 4);
  memcpy(ipkt + 14 + 16, &st.orig_gw, 4);
  uint16_t ipcsum = ones_checksum(ipkt + 14, 20);
  memcpy(ipkt + 14 + 10, &ipcsum, 2);
  ipkt[14 + 20 + 5] = 8;
  assert(kido_nat_guest_to_ext(&st, ipkt, sizeof(ipkt)));
  assert(ones_checksum(ipkt + 14, 20) == 0);
  assert(ipkt[14 + 20 + 6] == 0 && ipkt[14 + 20 + 7] == 0);
}

int main(void) {
  test_arp_and_gw_learning();
  test_tcp_and_udp_checksum_roundtrip();
  test_mac_isolation_and_arp_dad();
  printf("nat_proxy_test: ok\n");
  return 0;
}
