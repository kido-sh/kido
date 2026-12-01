#include "nat_proxy.h"
#define KIDO_PORT_RELAY_IMPL
#include "port_relay.h"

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

  uint8_t combined[512];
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

typedef struct {
  int listen_fd;
  int stop_pipe[2];
  bool udp;
} echo_srv_t;

static void *tcp_echo_loop(void *arg) {
  echo_srv_t *s = (echo_srv_t *)arg;
  int kq = kqueue();
  assert(kq >= 0);
  struct kevent ch[2];
  EV_SET(&ch[0], (uintptr_t)s->listen_fd, EVFILT_READ, EV_ADD, 0, 0, NULL);
  EV_SET(&ch[1], (uintptr_t)s->stop_pipe[0], EVFILT_READ, EV_ADD, 0, 0, NULL);
  assert(kevent(kq, ch, 2, NULL, 0, NULL) == 0);

  int *fds = NULL;
  size_t nfds = 0, cap = 0;
  char buf[4096];
  bool stopping = false;
  while (!stopping) {
    struct kevent evs[64];
    int n = kevent(kq, NULL, 0, evs, 64, NULL);
    if (n < 0) {
      if (errno == EINTR) continue;
      break;
    }
    for (int i = 0; i < n; i++) {
      int fd = (int)evs[i].ident;
      if (fd == s->stop_pipe[0]) {
        stopping = true;
        break;
      }
      if (fd == s->listen_fd) {
        for (;;) {
          int cfd = accept(s->listen_fd, NULL, NULL);
          if (cfd < 0) break;
          kido_relay_setup_sock(cfd, true);
          struct kevent cev;
          EV_SET(&cev, (uintptr_t)cfd, EVFILT_READ, EV_ADD, 0, 0, NULL);
          (void)kevent(kq, &cev, 1, NULL, 0, NULL);
          if (nfds == cap) {
            size_t ncap = cap ? cap * 2 : 64;
            int *g = (int *)realloc(fds, ncap * sizeof(int));
            assert(g != NULL);
            fds = g;
            cap = ncap;
          }
          fds[nfds++] = cfd;
        }
        continue;
      }
      for (;;) {
        ssize_t r = read(fd, buf, sizeof(buf));
        if (r > 0) {
          ssize_t off = 0;
          while (off < r) {
            ssize_t w = write(fd, buf + off, (size_t)(r - off));
            if (w > 0) off += w;
            else if (w < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) usleep(100);
            else break;
          }
        } else if (r == 0 || (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
          close(fd);
          for (size_t k = 0; k < nfds; k++) {
            if (fds[k] == fd) {
              fds[k] = fds[--nfds];
              break;
            }
          }
          break;
        } else {
          break;
        }
      }
    }
  }
  for (size_t k = 0; k < nfds; k++) close(fds[k]);
  free(fds);
  close(kq);
  return NULL;
}

static void *udp_echo_loop(void *arg) {
  echo_srv_t *s = (echo_srv_t *)arg;
  int kq = kqueue();
  assert(kq >= 0);
  struct kevent ch[2];
  EV_SET(&ch[0], (uintptr_t)s->listen_fd, EVFILT_READ, EV_ADD, 0, 0, NULL);
  EV_SET(&ch[1], (uintptr_t)s->stop_pipe[0], EVFILT_READ, EV_ADD, 0, 0, NULL);
  assert(kevent(kq, ch, 2, NULL, 0, NULL) == 0);

  char buf[2048];
  bool stopping = false;
  while (!stopping) {
    struct kevent evs[16];
    int n = kevent(kq, NULL, 0, evs, 16, NULL);
    if (n < 0) {
      if (errno == EINTR) continue;
      break;
    }
    for (int i = 0; i < n; i++) {
      int fd = (int)evs[i].ident;
      if (fd == s->stop_pipe[0]) {
        stopping = true;
        break;
      }
      for (;;) {
        struct sockaddr_in from;
        socklen_t flen = sizeof(from);
        ssize_t r = recvfrom(s->listen_fd, buf, sizeof(buf), 0, (struct sockaddr *)&from, &flen);
        if (r < 0) break;
        (void)sendto(s->listen_fd, buf, (size_t)r, 0, (struct sockaddr *)&from, flen);
      }
    }
  }
  close(kq);
  return NULL;
}

static int bind_loopback_sock(bool udp, struct sockaddr_in *out_addr) {
  int fd = socket(AF_INET, udp ? SOCK_DGRAM : SOCK_STREAM, 0);
  assert(fd >= 0);
  int one = 1;
  (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  struct sockaddr_in sa;
  memset(&sa, 0, sizeof(sa));
  sa.sin_len = sizeof(sa);
  sa.sin_family = AF_INET;
  sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  sa.sin_port = 0;
  assert(bind(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0);
  if (!udp) assert(listen(fd, SOMAXCONN) == 0);
  socklen_t alen = sizeof(*out_addr);
  assert(getsockname(fd, (struct sockaddr *)out_addr, &alen) == 0);
  kido_relay_setup_sock(fd, !udp);
  return fd;
}

static void write_all_blocking(int fd, const void *buf, size_t len) {
  const uint8_t *p = (const uint8_t *)buf;
  size_t off = 0;
  while (off < len) {
    ssize_t w = write(fd, p + off, len - off);
    if (w > 0) off += (size_t)w;
    else assert(w < 0 && errno == EINTR);
  }
}

static void read_exact_blocking(int fd, void *buf, size_t len) {
  uint8_t *p = (uint8_t *)buf;
  size_t off = 0;
  while (off < len) {
    ssize_t r = read(fd, p + off, len - off);
    if (r > 0) off += (size_t)r;
    else assert(r < 0 && errno == EINTR);
  }
}

static void test_kqueue_tcp_relay_uncapped(void) {
  enum { kNumConns = 320 };
  struct sockaddr_in backend_addr, relay_addr;
  echo_srv_t srv;
  memset(&srv, 0, sizeof(srv));
  srv.listen_fd = bind_loopback_sock(false, &backend_addr);
  assert(pipe(srv.stop_pipe) == 0);
  pthread_t srv_thr;
  assert(pthread_create(&srv_thr, NULL, tcp_echo_loop, &srv) == 0);

  kido_port_relay_t relay;
  memset(&relay, 0, sizeof(relay));
  relay.fd = bind_loopback_sock(false, &relay_addr);
  relay.host = relay_addr;
  relay.guest = backend_addr;
  relay.udp = false;
  relay.bind_bridge = false;
  assert(kido_relay_start(&relay) == 0);

  int clients[kNumConns];
  for (int i = 0; i < kNumConns; i++) {
    int c = socket(AF_INET, SOCK_STREAM, 0);
    assert(c >= 0);
    assert(connect(c, (struct sockaddr *)&relay_addr, sizeof(relay_addr)) == 0);
    clients[i] = c;
  }

  /* Verify all 320 simultaneous connections (>256 old cap) echo bit-exact while concurrently open. */
  for (int i = 0; i < kNumConns; i++) {
    char msg[64], reply[64];
    int n = snprintf(msg, sizeof(msg), "kido-tcp-conn-%04d-payload-check-ok", i);
    assert(n > 0);
    write_all_blocking(clients[i], msg, (size_t)n);
    read_exact_blocking(clients[i], reply, (size_t)n);
    assert(memcmp(msg, reply, (size_t)n) == 0);
  }
  assert(atomic_load(&relay.peak_count) >= kNumConns);

  /* Half-close every client and confirm clean EOF propagation and zero stuck sessions. */
  for (int i = 0; i < kNumConns; i++) {
    assert(shutdown(clients[i], SHUT_WR) == 0);
  }
  for (int i = 0; i < kNumConns; i++) {
    char eof_buf[8];
    ssize_t r = read(clients[i], eof_buf, sizeof(eof_buf));
    assert(r == 0);
    close(clients[i]);
  }
  for (int w = 0; w < 200 && atomic_load(&relay.active_count) > 0; w++) {
    usleep(5000);
  }
  assert(atomic_load(&relay.active_count) == 0);

  kido_relay_stop(&relay);
  close(relay.fd);
  uint8_t stopb = 1;
  (void)write(srv.stop_pipe[1], &stopb, 1);
  assert(pthread_join(srv_thr, NULL) == 0);
  close(srv.stop_pipe[0]);
  close(srv.stop_pipe[1]);
  close(srv.listen_fd);
}

static void test_kqueue_udp_relay_uncapped(void) {
  enum { kNumSessions = 320, kBatch = 32 };
  struct sockaddr_in backend_addr, relay_addr;
  echo_srv_t srv;
  memset(&srv, 0, sizeof(srv));
  srv.udp = true;
  srv.listen_fd = bind_loopback_sock(true, &backend_addr);
  assert(pipe(srv.stop_pipe) == 0);
  pthread_t srv_thr;
  assert(pthread_create(&srv_thr, NULL, udp_echo_loop, &srv) == 0);

  kido_port_relay_t relay;
  memset(&relay, 0, sizeof(relay));
  relay.fd = bind_loopback_sock(true, &relay_addr);
  relay.host = relay_addr;
  relay.guest = backend_addr;
  relay.udp = true;
  relay.bind_bridge = false;
  relay.udp_idle_sec = 90;
  assert(kido_relay_start(&relay) == 0);

  int clients[kNumSessions];
  struct timeval tv = {.tv_sec = 2, .tv_usec = 0};
  for (int i = 0; i < kNumSessions; i++) {
    int c = socket(AF_INET, SOCK_DGRAM, 0);
    assert(c >= 0);
    assert(setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == 0);
    struct sockaddr_in bind_sa;
    memset(&bind_sa, 0, sizeof(bind_sa));
    bind_sa.sin_len = sizeof(bind_sa);
    bind_sa.sin_family = AF_INET;
    bind_sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind_sa.sin_port = 0;
    assert(bind(c, (struct sockaddr *)&bind_sa, sizeof(bind_sa)) == 0);
    clients[i] = c;
  }

  /* Send in batches of 32 while holding all 320 UDP sessions concurrently live. */
  for (int base = 0; base < kNumSessions; base += kBatch) {
    for (int i = base; i < base + kBatch; i++) {
      char msg[48];
      int n = snprintf(msg, sizeof(msg), "kido-udp-sess-%04d", i);
      assert(sendto(clients[i], msg, (size_t)n, 0, (struct sockaddr *)&relay_addr, sizeof(relay_addr)) == n);
    }
    for (int i = base; i < base + kBatch; i++) {
      char expected[48], reply[48];
      int n = snprintf(expected, sizeof(expected), "kido-udp-sess-%04d", i);
      ssize_t r = recv(clients[i], reply, sizeof(reply), 0);
      assert(r == n && memcmp(expected, reply, (size_t)n) == 0);
    }
  }
  assert(atomic_load(&relay.active_count) == kNumSessions);
  assert(atomic_load(&relay.peak_count) >= kNumSessions);

  /* Confirm oldest session #0 was NOT evicted at 256 and still echoes cleanly. */
  const char *probe = "session-zero-alive";
  assert(sendto(clients[0], probe, strlen(probe), 0, (struct sockaddr *)&relay_addr, sizeof(relay_addr)) ==
         (ssize_t)strlen(probe));
  char pbuf[64];
  ssize_t pr = recv(clients[0], pbuf, sizeof(pbuf), 0);
  assert(pr == (ssize_t)strlen(probe) && memcmp(pbuf, probe, strlen(probe)) == 0);

  for (int i = 0; i < kNumSessions; i++) close(clients[i]);
  kido_relay_stop(&relay);
  close(relay.fd);
  uint8_t stopb = 1;
  (void)write(srv.stop_pipe[1], &stopb, 1);
  assert(pthread_join(srv_thr, NULL) == 0);
  close(srv.stop_pipe[0]);
  close(srv.stop_pipe[1]);
  close(srv.listen_fd);
}

static void test_relay_fd_and_oom_hardening(void) {
  /* Low-NOFILE & multi-relay FD budget invariants: never exceed nofile - reserve. */
  const uint64_t nofiles[] = {32, 64, 256, 512, 1024, 4096, 184320};
  const size_t counts[] = {1, 2, 4, 8};
  for (size_t ni = 0; ni < sizeof(nofiles) / sizeof(nofiles[0]); ni++) {
    uint64_t nf = nofiles[ni];
    size_t res = kido_relay_fd_reserve(nf);
    assert(res <= nf / 2ULL);
    if (nf >= 512ULL) assert(res >= 256u);
    for (size_t ci = 0; ci < sizeof(counts) / sizeof(counts[0]); ci++) {
      size_t nrel = counts[ci];
      size_t budget = kido_relay_fd_budget(nf, nrel);
      size_t tcap = kido_relay_tcp_cap(nf, nrel);
      size_t ucap = kido_relay_udp_cap(nf, nrel);
      if (budget >= 2u) {
        assert(tcap * 2u <= budget);
        assert((tcap * 2u + 4u) * nrel <= nf - res);
      }
      if (budget >= 1u) {
        assert(ucap <= budget);
        assert((ucap + 4u) * nrel <= nf - res);
      }
    }
  }
  assert(kido_relay_tcp_cap(64, 1) == 14u);
  assert(kido_relay_udp_cap(64, 1) == 28u);
  assert(kido_relay_tcp_cap(1024, 8) == 46u);
  assert(kido_relay_udp_cap(1024, 8) == 92u);

  /* Defensive per-buffer cap in kido_relay_buf_append. */
  kido_relay_buf_t qb = {0};
  uint8_t chunk[512];
  memset(chunk, 0xAB, sizeof(chunk));
  assert(kido_relay_buf_append(&qb, chunk, 512, 1024));
  assert(kido_relay_buf_append(&qb, chunk, 512, 1024));
  assert(!kido_relay_buf_append(&qb, chunk, 1, 1024));
  assert(qb.len == 1024 && qb.cap == 1024);
  kido_relay_buf_free(&qb);

  /* kido_tcp_arm returns false and leaves armed flag cleared on kevent failure. */
  int kq = kqueue();
  assert(kq >= 0);
  kido_tcp_conn_t badc;
  memset(&badc, 0, sizeof(badc));
  badc.cfd = -1;
  badc.gfd = 999999;
  assert(!kido_tcp_arm(kq, &badc, true, EVFILT_READ, true));
  assert(!badc.c_read_armed);
  assert(!kido_tcp_arm(kq, &badc, false, EVFILT_READ, true));
  assert(!badc.g_read_armed);
  close(kq);

  /* Global queued_bytes anti-OOM ceiling closes stalled connections cleanly. */
  struct sockaddr_in stall_addr, relay_addr;
  int stall_listen = bind_loopback_sock(false, &stall_addr);
  kido_port_relay_t relay;
  memset(&relay, 0, sizeof(relay));
  relay.fd = bind_loopback_sock(false, &relay_addr);
  relay.host = relay_addr;
  relay.guest = stall_addr;
  relay.udp = false;
  relay.bind_bridge = false;
  relay.max_queued_bytes = 64u << 10;
  assert(kido_relay_start(&relay) == 0);

  int client = socket(AF_INET, SOCK_STREAM, 0);
  assert(client >= 0);
  int one = 1;
  (void)setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
  assert(connect(client, (struct sockaddr *)&relay_addr, sizeof(relay_addr)) == 0);

  /* Accept on backend with small SO_RCVBUF and intentionally never read to induce backpressure. */
  int backend_peer = -1;
  for (int w = 0; w < 200 && backend_peer < 0; w++) {
    backend_peer = accept(stall_listen, NULL, NULL);
    if (backend_peer < 0) usleep(5000);
  }
  assert(backend_peer >= 0);
  int small_rcv = 4096;
  (void)setsockopt(backend_peer, SOL_SOCKET, SO_RCVBUF, &small_rcv, sizeof(small_rcv));

  uint8_t blast[32768];
  memset(blast, 0x55, sizeof(blast));
  bool dropped = false;
  for (int i = 0; i < 128; i++) {
    ssize_t w = write(client, blast, sizeof(blast));
    if (w <= 0) {
      dropped = true;
      break;
    }
  }
  if (!dropped) {
    /* Wait briefly for relay to observe backpressure overflow and close the stalled socket. */
    struct timeval tv = {.tv_sec = 2, .tv_usec = 0};
    (void)setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    uint8_t b = 0;
    ssize_t r = read(client, &b, 1);
    assert(r <= 0);
  }
  for (int w = 0; w < 200 && atomic_load(&relay.active_count) > 0; w++) {
    usleep(5000);
  }
  assert(atomic_load(&relay.active_count) == 0);

  close(client);
  close(backend_peer);
  kido_relay_stop(&relay);
  close(relay.fd);
  close(stall_listen);
}

static void ip6_parse(const char *s, uint8_t out[16]) {
  struct in6_addr a;
  assert(inet_pton(AF_INET6, s, &a) == 1);
  memcpy(out, a.s6_addr, 16);
}

static void build_guest_tcp_frame(const kido_nat_state *st, uint32_t dst_ip, uint16_t sport,
                                  uint16_t dport, uint8_t tcp_flags, uint16_t frag_field,
                                  uint8_t out[14 + 20 + 20]) {
  memset(out, 0, 54);
  memcpy(out, st->ext_gw_mac, 6);
  memcpy(out + 6, st->orig_mac, 6);
  out[12] = 0x08;
  out[13] = 0x00;
  uint8_t *ip = out + 14;
  ip[0] = 0x45;
  ip[3] = 40;
  ip[6] = (uint8_t)(frag_field >> 8);
  ip[7] = (uint8_t)(frag_field & 0xffu);
  ip[8] = 64;
  ip[9] = 6;
  memcpy(ip + 12, &st->orig_ip, 4);
  memcpy(ip + 16, &dst_ip, 4);
  uint16_t ipcsum = ones_checksum(ip, 20);
  memcpy(ip + 10, &ipcsum, 2);
  uint8_t *tcp = ip + 20;
  tcp[0] = (uint8_t)(sport >> 8);
  tcp[1] = (uint8_t)(sport & 0xffu);
  tcp[2] = (uint8_t)(dport >> 8);
  tcp[3] = (uint8_t)(dport & 0xffu);
  tcp[12] = 0x50;
  tcp[13] = tcp_flags;
  uint16_t tcpcsum = l4_checksum(st->orig_ip, dst_ip, 6, tcp, 20);
  memcpy(tcp + 16, &tcpcsum, 2);
}

static void test_egress_ssrf_policy_and_packet_filtering(void) {
  kido_egress_policy_t pol;
  assert(kido_egress_parse_spec("public-only", &pol));
  assert(pol.mode == KIDO_EGRESS_PUBLIC_ONLY);

  // IPv4 RFC 1918, CGNAT, RFC 6890, loopback, link-local/IMDS, unspecified, multicast, reserved blocked.
  const char *blocked_v4[] = {
    "0.0.0.0", "0.1.2.3",
    "10.0.0.1", "10.255.255.254",
    "100.64.0.1", "100.127.255.254",
    "127.0.0.1", "127.255.255.254",
    "169.254.169.254", "169.254.0.1",
    "172.16.0.1", "172.31.255.254",
    "192.0.0.1", "192.0.2.1", "192.88.99.1",
    "192.168.1.1", "192.168.255.254",
    "198.18.0.1", "198.19.255.254", "198.51.100.1", "203.0.113.1",
    "224.0.0.1", "239.255.255.250",
    "240.0.0.1", "255.255.255.255",
  };
  for (size_t i = 0; i < sizeof(blocked_v4) / sizeof(blocked_v4[0]); i++) {
    assert(!kido_egress_allows_v4(&pol, ip4(blocked_v4[i])));
  }

  const char *allowed_v4[] = {
    "1.1.1.1", "8.8.8.8", "93.184.216.34",
    "100.63.255.255", "100.128.0.1",
    "172.15.255.255", "172.32.0.1",
    "192.167.255.255", "192.169.0.1",
  };
  for (size_t i = 0; i < sizeof(allowed_v4) / sizeof(allowed_v4[0]); i++) {
    assert(kido_egress_allows_v4(&pol, ip4(allowed_v4[i])));
  }

  // IPv6 loopback, link-local, ULA, multicast, Teredo, RFC 6890, IPv4-mapped/NAT64/6to4 private blocked.
  const char *blocked_v6[] = {
    "::", "::1", "::127.0.0.1",
    "fe80::1", "febf::ffff",
    "fc00::1", "fd12:3456:789a::1",
    "ff02::1",
    "::ffff:10.0.0.1", "::ffff:127.0.0.1", "::ffff:169.254.169.254",
    "::ffff:172.16.0.1", "::ffff:192.168.1.1", "::ffff:100.64.0.1",
    "64:ff9b::169.254.169.254", "2002:0a00:0001::1",
    "2001::4136:e378:8000:63bf:3fff:fdd2", "2001:db8::1", "2001:2::1", "5f00::1",
  };
  for (size_t i = 0; i < sizeof(blocked_v6) / sizeof(blocked_v6[0]); i++) {
    uint8_t ip6[16];
    ip6_parse(blocked_v6[i], ip6);
    assert(!kido_egress_allows_v6(&pol, ip6));
  }

  const char *allowed_v6[] = {
    "2606:4700:4700::1111", "2001:4860:4860::8888",
    "::ffff:1.1.1.1", "::ffff:93.184.216.34",
    "64:ff9b::93.184.216.34",
  };
  for (size_t i = 0; i < sizeof(allowed_v6) / sizeof(allowed_v6[0]); i++) {
    uint8_t ip6[16];
    ip6_parse(allowed_v6[i], ip6);
    assert(kido_egress_allows_v6(&pol, ip6));
  }

  // Allowlist override + IPv4-mapped normalization + always-forbidden invariants.
  assert(kido_egress_parse_spec("public-only,allow=10.1.2.0/24,allow=fd00:abcd::/32,dns=1.1.1.1", &pol));
  assert(kido_egress_allows_v4(&pol, ip4("10.1.2.55")));
  assert(!kido_egress_allows_v4(&pol, ip4("10.1.3.1")));
  uint8_t ip6_ok[16], ip6_mapped[16], ip6_bad[16];
  ip6_parse("fd00:abcd::42", ip6_ok);
  ip6_parse("::ffff:10.1.2.55", ip6_mapped);
  ip6_parse("fd00:1234::42", ip6_bad);
  assert(kido_egress_allows_v6(&pol, ip6_ok));
  assert(kido_egress_allows_v6(&pol, ip6_mapped));
  assert(!kido_egress_allows_v6(&pol, ip6_bad));

  // Broad 0.0.0.0/0 allowlist still cannot bypass always-forbidden loopback/IMDS.
  kido_egress_policy_t wide;
  assert(kido_egress_parse_spec("allowlist,allow=0.0.0.0/0", &wide));
  assert(!kido_egress_allows_v4(&wide, ip4("127.0.0.1")));
  assert(!kido_egress_allows_v4(&wide, ip4("169.254.169.254")));
  assert(!kido_egress_allows_v4(&wide, ip4("0.0.0.0")));
  assert(kido_egress_allows_v4(&wide, ip4("10.1.2.3")));

  // Fail-closed invalid specs (including private dns without allow=, allowlist un-allowlisted dns, non-zero max-conns).
  const char *bad_specs[] = {
    "", "bogus", "public-only,", "public-only,allow=10.0.0.1/33",
    "public-only,allow=::1/129", "none,allow=1.1.1.1/32", "none,dns=1.1.1.1",
    "public-only,dns=127.0.0.1", "public-only,dns=192.168.1.1",
    "allowlist,allow=93.184.216.34/32,dns=1.1.1.1",
    "public-only,max-conns=10",
    "public-only,unknown=1",
    "allow=10.1.2.0/24", "public-only,standard",
  };
  for (size_t i = 0; i < sizeof(bad_specs) / sizeof(bad_specs[0]); i++) {
    kido_egress_policy_t tmp;
    assert(!kido_egress_parse_spec(bad_specs[i], &tmp));
  }

  // Packet-level enforcement through kido_nat_guest_to_ext and kido_nat_ext_to_guest.
  kido_nat_state st = make_state("192.168.64.180", "192.168.64.1", "192.168.128.2", "192.168.128.1");
  uint8_t gw_mac[6] = {0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc};
  memcpy(st.ext_gw_mac, gw_mac, 6);
  st.has_ext_gw_mac = true;
  assert(kido_egress_parse_spec("public-only,allow=10.1.2.0/24,max-conn-rate=10,max-conn-burst=2", &st.egress));

  uint8_t frame[54];
  // 1. Public destination allowed (consumes token 1 of burst 2).
  build_guest_tcp_frame(&st, ip4("93.184.216.34"), 50000, 443, 0x02, 0, frame);
  assert(kido_nat_guest_to_ext(&st, frame, sizeof(frame)));
  // 2. Allowlisted private subnet allowed (consumes token 2 of burst 2).
  build_guest_tcp_frame(&st, ip4("10.1.2.10"), 50001, 443, 0x02, 0, frame);
  assert(kido_nat_guest_to_ext(&st, frame, sizeof(frame)));
  // 2b. 3rd immediate SYN exceeds max-conn-burst=2 and is dropped!
  build_guest_tcp_frame(&st, ip4("93.184.216.34"), 50099, 443, 0x02, 0, frame);
  assert(!kido_nat_guest_to_ext(&st, frame, sizeof(frame)));
  // Reset burst for remaining functional checks.
  st.egress.max_conn_rate_per_sec = 0;

  // 3. Unlisted RFC 1918, CGNAT, and IMDS dropped.
  build_guest_tcp_frame(&st, ip4("10.0.0.1"), 50002, 80, 0x02, 0, frame);
  assert(!kido_nat_guest_to_ext(&st, frame, sizeof(frame)));
  build_guest_tcp_frame(&st, ip4("100.64.0.1"), 50003, 80, 0x02, 0, frame);
  assert(!kido_nat_guest_to_ext(&st, frame, sizeof(frame)));
  build_guest_tcp_frame(&st, ip4("169.254.169.254"), 50004, 80, 0x02, 0, frame);
  assert(!kido_nat_guest_to_ext(&st, frame, sizeof(frame)));

  // 3b. Spoofed source IP and IPv4 options (ihl=6 -> 24B) are dropped.
  build_guest_tcp_frame(&st, ip4("93.184.216.34"), 50010, 443, 0x02, 0, frame);
  uint32_t spoof_src = ip4("192.168.128.1");
  memcpy(frame + 14 + 12, &spoof_src, 4);
  assert(!kido_nat_guest_to_ext(&st, frame, sizeof(frame)));

  uint8_t opt_frame[58];
  memset(opt_frame, 0, sizeof(opt_frame));
  memcpy(opt_frame, gw_mac, 6);
  memcpy(opt_frame + 6, st.orig_mac, 6);
  opt_frame[12] = 0x08; opt_frame[13] = 0x00;
  opt_frame[14] = 0x46; // IPv4 + 4 bytes of options (LSRR/NOP)
  opt_frame[17] = 44; opt_frame[22] = 64; opt_frame[23] = 6;
  uint32_t pub_dst = ip4("93.184.216.34");
  memcpy(opt_frame + 14 + 12, &st.orig_ip, 4);
  memcpy(opt_frame + 14 + 16, &pub_dst, 4);
  assert(!kido_nat_guest_to_ext(&st, opt_frame, sizeof(opt_frame)));

  // 4. Unsolicited TCP packets to gateway (SYN, ACK, SYN+ACK, RST) are ALL dropped until host initiates flow!
  build_guest_tcp_frame(&st, st.orig_gw, 50005, 22, 0x02, 0, frame);
  assert(!kido_nat_guest_to_ext(&st, frame, sizeof(frame)));
  build_guest_tcp_frame(&st, st.orig_gw, 1023, 49153, 0x12, 0, frame); // unsolicited SYN+ACK
  assert(!kido_nat_guest_to_ext(&st, frame, sizeof(frame)));
  build_guest_tcp_frame(&st, st.orig_gw, 1023, 49153, 0x10, 0, frame); // unsolicited ACK
  assert(!kido_nat_guest_to_ext(&st, frame, sizeof(frame)));

  // Host initiates inbound TCP SYN from ext_gw:49153 -> ext_ip:1023 (kido-agent).
  uint8_t in_syn[54];
  memset(in_syn, 0, sizeof(in_syn));
  memcpy(in_syn, st.ext_mac, 6);
  memcpy(in_syn + 6, gw_mac, 6);
  in_syn[12] = 0x08; in_syn[13] = 0x00;
  in_syn[14] = 0x45; in_syn[17] = 40; in_syn[22] = 64; in_syn[23] = 6;
  memcpy(in_syn + 14 + 12, &st.ext_gw, 4);
  memcpy(in_syn + 14 + 16, &st.ext_ip, 4);
  in_syn[34] = (uint8_t)(49153 >> 8); in_syn[35] = (uint8_t)(49153 & 0xff);
  in_syn[36] = (uint8_t)(1023 >> 8);  in_syn[37] = (uint8_t)(1023 & 0xff);
  in_syn[46] = 0x50; in_syn[47] = 0x02; // SYN
  assert(kido_nat_ext_to_guest(&st, in_syn, sizeof(in_syn), NULL));

  // Now guest SYN+ACK and ACK replies for that exact (49153, 1023) flow pass cleanly!
  build_guest_tcp_frame(&st, st.orig_gw, 1023, 49153, 0x12, 0, frame);
  assert(kido_nat_guest_to_ext(&st, frame, sizeof(frame)));
  build_guest_tcp_frame(&st, st.orig_gw, 1023, 49153, 0x10, 0, frame);
  assert(kido_nat_guest_to_ext(&st, frame, sizeof(frame)));
  // Fragmented packet to gateway still dropped.
  build_guest_tcp_frame(&st, st.orig_gw, 1023, 49153, 0x10, 0x2000, frame);
  assert(!kido_nat_guest_to_ext(&st, frame, sizeof(frame)));
  // Guest RST closes tracked flow so subsequent spoofed ACK is dropped.
  build_guest_tcp_frame(&st, st.orig_gw, 1023, 49153, 0x14, 0, frame);
  assert(kido_nat_guest_to_ext(&st, frame, sizeof(frame)));
  build_guest_tcp_frame(&st, st.orig_gw, 1023, 49153, 0x10, 0, frame);
  assert(!kido_nat_guest_to_ext(&st, frame, sizeof(frame)));

  // 5. Covert broadcast UDP 68->67 payload dropped; genuine BOOTP/DHCP DISCOVER allowed.
  uint8_t bad_dhcp[14 + 20 + 8 + 16];
  memset(bad_dhcp, 0, sizeof(bad_dhcp));
  memset(bad_dhcp, 0xff, 6);
  memcpy(bad_dhcp + 6, st.orig_mac, 6);
  bad_dhcp[12] = 0x08; bad_dhcp[13] = 0x00;
  bad_dhcp[14] = 0x45; bad_dhcp[17] = 44; bad_dhcp[22] = 64; bad_dhcp[23] = 17;
  uint32_t bcast = 0xffffffffu;
  memcpy(bad_dhcp + 14 + 16, &bcast, 4);
  bad_dhcp[35] = 68; bad_dhcp[37] = 67; bad_dhcp[39] = 24;
  memcpy(bad_dhcp + 42, "covert-channel!", 15);
  assert(!kido_nat_guest_to_ext(&st, bad_dhcp, sizeof(bad_dhcp)));

  uint8_t good_dhcp[14 + 20 + 8 + 244];
  memset(good_dhcp, 0, sizeof(good_dhcp));
  memset(good_dhcp, 0xff, 6);
  memcpy(good_dhcp + 6, st.orig_mac, 6);
  good_dhcp[12] = 0x08; good_dhcp[13] = 0x00;
  good_dhcp[14] = 0x45;
  uint16_t dtot = 20 + 8 + 244;
  good_dhcp[16] = (uint8_t)(dtot >> 8); good_dhcp[17] = (uint8_t)(dtot & 0xff);
  good_dhcp[22] = 64; good_dhcp[23] = 17;
  memcpy(good_dhcp + 14 + 16, &bcast, 4);
  good_dhcp[35] = 68; good_dhcp[37] = 67;
  uint16_t dulen = 8 + 244;
  good_dhcp[38] = (uint8_t)(dulen >> 8); good_dhcp[39] = (uint8_t)(dulen & 0xff);
  uint8_t *bp = good_dhcp + 42;
  bp[0] = 1; bp[1] = 1; bp[2] = 6;
  memcpy(bp + 28, st.orig_mac, 6);
  bp[236] = 0x63; bp[237] = 0x82; bp[238] = 0x53; bp[239] = 0x63;
  bp[240] = 53; bp[241] = 1; bp[242] = 1; bp[243] = 255;
  assert(kido_nat_guest_to_ext(&st, good_dhcp, sizeof(good_dhcp)));

  // 6. ARP neighbor scan and ARP SPA spoofing dropped under strict egress.
  uint8_t arp[42];
  memset(arp, 0, sizeof(arp));
  memset(arp, 0xff, 6);
  memcpy(arp + 6, st.orig_mac, 6);
  arp[12] = 0x08; arp[13] = 0x06;
  arp[15] = 1; arp[16] = 0x08; arp[18] = 6; arp[19] = 4; arp[21] = 1;
  memcpy(arp + 22, st.orig_mac, 6);
  memcpy(arp + 28, &st.orig_ip, 4);
  uint32_t neighbor = ip4("192.168.64.99");
  memcpy(arp + 38, &neighbor, 4);
  assert(!kido_nat_guest_to_ext(&st, arp, sizeof(arp)));
  // Spoofed SPA=ext_gw attempting ARP poisoning is dropped.
  memcpy(arp + 28, &st.ext_gw, 4);
  memcpy(arp + 38, &st.orig_gw, 4);
  assert(!kido_nat_guest_to_ext(&st, arp, sizeof(arp)));
  // Legitimate ARP for orig_gw passes.
  memcpy(arp + 28, &st.orig_ip, 4);
  memcpy(arp + 38, &st.orig_gw, 4);
  assert(kido_nat_guest_to_ext(&st, arp, sizeof(arp)));

  // 7. Inbound UDP DNS reply filtering blocks private A rebinding and allows public A.
  uint8_t dns_pkt[14 + 20 + 8 + 46];
  memset(dns_pkt, 0, sizeof(dns_pkt));
  memcpy(dns_pkt, st.ext_mac, 6);
  memcpy(dns_pkt + 6, gw_mac, 6);
  dns_pkt[12] = 0x08; dns_pkt[13] = 0x00;
  dns_pkt[14] = 0x45; dns_pkt[17] = 20 + 8 + 46; dns_pkt[22] = 64; dns_pkt[23] = 17;
  uint32_t pub_dns = ip4("1.1.1.1");
  memcpy(dns_pkt + 14 + 12, &pub_dns, 4);
  memcpy(dns_pkt + 14 + 16, &st.ext_ip, 4);
  dns_pkt[35] = 53; dns_pkt[36] = 0xc0; dns_pkt[37] = 0x01; dns_pkt[39] = 8 + 46;
  uint8_t *dp = dns_pkt + 42;
  dp[0] = 0x12; dp[1] = 0x34; dp[2] = 0x81; dp[3] = 0x80; dp[5] = 1; dp[7] = 1;
  memcpy(dp + 12, "\x04" "rebd" "\x07" "example\x00", 14);
  dp[27] = 1; dp[29] = 1; // QTYPE=A, QCLASS=IN
  dp[30] = 0xc0; dp[31] = 0x0c; // pointer to offset 12
  dp[33] = 1; dp[35] = 1; dp[39] = 60; dp[41] = 4;
  dp[42] = 169; dp[43] = 254; dp[44] = 169; dp[45] = 254;
  assert(!kido_nat_ext_to_guest(&st, dns_pkt, sizeof(dns_pkt), NULL));
  // Replacing answer with public 93.184.216.34 passes cleanly.
  dp[42] = 93; dp[43] = 184; dp[44] = 216; dp[45] = 34;
  assert(kido_nat_ext_to_guest(&st, dns_pkt, sizeof(dns_pkt), NULL));

  // 7b. Fragmented inbound UDP/53 DNS reply and fragmented outbound TCP SYN are dropped fail-closed.
  uint8_t frag_dns[sizeof(dns_pkt)];
  memcpy(frag_dns, dns_pkt, sizeof(dns_pkt));
  frag_dns[14 + 6] = 0x20; frag_dns[14 + 7] = 0x00; // MF=1
  assert(!kido_nat_ext_to_guest(&st, frag_dns, sizeof(frag_dns), NULL));

  build_guest_tcp_frame(&st, ip4("93.184.216.34"), 50077, 443, 0x02, 0x2000, frame);
  assert(!kido_nat_guest_to_ext(&st, frame, sizeof(frame)));

  // 7c. Inbound sibling-VM private IPv4 and ARP packets are dropped under public-only, allowlist, and none.
  uint8_t lateral_ip[54];
  memset(lateral_ip, 0, sizeof(lateral_ip));
  memcpy(lateral_ip, st.ext_mac, 6);
  memcpy(lateral_ip + 6, gw_mac, 6);
  lateral_ip[12] = 0x08; lateral_ip[13] = 0x00;
  lateral_ip[14] = 0x45; lateral_ip[17] = 40; lateral_ip[22] = 64; lateral_ip[23] = 6;
  uint32_t sibling_ip = ip4("192.168.128.99");
  memcpy(lateral_ip + 14 + 12, &sibling_ip, 4);
  memcpy(lateral_ip + 14 + 16, &st.ext_ip, 4);
  assert(!kido_nat_ext_to_guest(&st, lateral_ip, sizeof(lateral_ip), NULL));

  uint8_t lateral_arp[42];
  memset(lateral_arp, 0, sizeof(lateral_arp));
  memcpy(lateral_arp, st.ext_mac, 6);
  memcpy(lateral_arp + 6, gw_mac, 6);
  lateral_arp[12] = 0x08; lateral_arp[13] = 0x06;
  lateral_arp[15] = 1; lateral_arp[16] = 0x08; lateral_arp[18] = 6; lateral_arp[19] = 4; lateral_arp[21] = 1;
  memcpy(lateral_arp + 22, gw_mac, 6);
  memcpy(lateral_arp + 28, &sibling_ip, 4);
  memcpy(lateral_arp + 38, &st.ext_ip, 4);
  assert(!kido_nat_ext_to_guest(&st, lateral_arp, sizeof(lateral_arp), NULL));

  kido_nat_state st_none = st;
  assert(kido_egress_parse_spec("none", &st_none.egress));
  uint8_t pub_inbound[54];
  memcpy(pub_inbound, lateral_ip, sizeof(pub_inbound));
  uint32_t pub_src = ip4("93.184.216.34");
  memcpy(pub_inbound + 14 + 12, &pub_src, 4);
  assert(!kido_nat_ext_to_guest(&st_none, pub_inbound, sizeof(pub_inbound), NULL));

  // 7d. Persistent host->guest TCP flow survives 260 short FIN-closed gateway RPC flows (FIN-aware LRU).
  kido_nat_state st_lru = make_state("192.168.64.180", "192.168.64.1", "192.168.128.2", "192.168.128.1");
  memcpy(st_lru.ext_gw_mac, gw_mac, 6);
  st_lru.has_ext_gw_mac = true;
  assert(kido_egress_parse_spec("public-only", &st_lru.egress));
  // Open persistent host->guest flow (gw_port=40000 -> guest_port=1023).
  memcpy(in_syn, st_lru.ext_mac, 6);
  memcpy(in_syn + 14 + 12, &st_lru.ext_gw, 4);
  memcpy(in_syn + 14 + 16, &st_lru.ext_ip, 4);
  in_syn[34] = (uint8_t)(40000 >> 8); in_syn[35] = (uint8_t)(40000 & 0xff);
  in_syn[36] = (uint8_t)(1023 >> 8);  in_syn[37] = (uint8_t)(1023 & 0xff);
  in_syn[47] = 0x02;
  assert(kido_nat_ext_to_guest(&st_lru, in_syn, sizeof(in_syn), NULL));
  // Open and FIN-close 260 short-lived flows (> KIDO_NAT_MAX_GW_FLOWS = 256).
  for (uint16_t k = 0; k < 260; k++) {
    uint16_t gwp = (uint16_t)(41000u + k);
    uint8_t tmp_in[54];
    memcpy(tmp_in, in_syn, sizeof(tmp_in));
    memcpy(tmp_in, st_lru.ext_mac, 6);
    memcpy(tmp_in + 14 + 12, &st_lru.ext_gw, 4);
    memcpy(tmp_in + 14 + 16, &st_lru.ext_ip, 4);
    tmp_in[34] = (uint8_t)(gwp >> 8); tmp_in[35] = (uint8_t)(gwp & 0xff);
    tmp_in[36] = (uint8_t)(1023 >> 8); tmp_in[37] = (uint8_t)(1023 & 0xff);
    tmp_in[47] = 0x02; // host SYN
    assert(kido_nat_ext_to_guest(&st_lru, tmp_in, sizeof(tmp_in), NULL));
    // Host FIN + Guest FIN close the short flow cleanly.
    memcpy(tmp_in, st_lru.ext_mac, 6);
    memcpy(tmp_in + 14 + 12, &st_lru.ext_gw, 4);
    memcpy(tmp_in + 14 + 16, &st_lru.ext_ip, 4);
    tmp_in[47] = 0x11; // host FIN+ACK
    assert(kido_nat_ext_to_guest(&st_lru, tmp_in, sizeof(tmp_in), NULL));
    build_guest_tcp_frame(&st_lru, st_lru.orig_gw, 1023, gwp, 0x11, 0, frame);
    assert(kido_nat_guest_to_ext(&st_lru, frame, sizeof(frame)));
  }
  // Persistent flow (40000, 1023) must NOT have been evicted!
  build_guest_tcp_frame(&st_lru, st_lru.orig_gw, 1023, 40000, 0x10, 0, frame);
  assert(kido_nat_guest_to_ext(&st_lru, frame, sizeof(frame)));

  // 8. Inbound DHCP OFFER Option 6 is rewritten from private ext_gw to public 1.1.1.1 with valid checksum.
  uint8_t offer[14 + 20 + 8 + 250];
  memset(offer, 0, sizeof(offer));
  memcpy(offer, st.ext_mac, 6);
  memcpy(offer + 6, gw_mac, 6);
  offer[12] = 0x08; offer[13] = 0x00;
  offer[14] = 0x45;
  uint16_t otot = 20 + 8 + 250;
  offer[16] = (uint8_t)(otot >> 8); offer[17] = (uint8_t)(otot & 0xff);
  offer[22] = 64; offer[23] = 17;
  memcpy(offer + 14 + 12, &st.ext_gw, 4);
  memcpy(offer + 14 + 16, &st.ext_ip, 4);
  uint16_t oipcsum = ones_checksum(offer + 14, 20);
  memcpy(offer + 14 + 10, &oipcsum, 2);
  offer[35] = 67; offer[37] = 68;
  uint16_t oulen = 8 + 250;
  offer[38] = (uint8_t)(oulen >> 8); offer[39] = (uint8_t)(oulen & 0xff);
  uint8_t *obp = offer + 42;
  obp[0] = 2; obp[1] = 1; obp[2] = 6;
  obp[236] = 0x63; obp[237] = 0x82; obp[238] = 0x53; obp[239] = 0x63;
  obp[240] = 6; obp[241] = 4;
  memcpy(obp + 242, &st.ext_gw, 4);
  obp[246] = 255;
  uint16_t oucsum = l4_checksum(st.ext_gw, st.ext_ip, 17, offer + 34, 8 + 250);
  memcpy(offer + 40, &oucsum, 2);
  assert(kido_nat_ext_to_guest(&st, offer, sizeof(offer), NULL));
  uint32_t expected_dns = ip4("1.1.1.1");
  assert(memcmp(obp + 242, &expected_dns, 4) == 0);
  assert(l4_checksum(st.orig_gw, st.orig_ip, 17, offer + 34, 8 + 250) == 0);

  // 9. Standard mode with explicit max-conn-rate and dns= requires enforcement and applies both.
  kido_nat_state st_std = make_state("192.168.64.180", "192.168.64.1", "192.168.128.2", "192.168.128.1");
  memcpy(st_std.ext_gw_mac, gw_mac, 6);
  st_std.has_ext_gw_mac = true;
  assert(kido_egress_parse_spec("standard,max-conn-rate=10,max-conn-burst=1,dns=8.8.8.8", &st_std.egress));
  assert(kido_egress_requires_enforcement(&st_std.egress));
  build_guest_tcp_frame(&st_std, ip4("10.0.0.1"), 51000, 80, 0x02, 0, frame);
  assert(kido_nat_guest_to_ext(&st_std, frame, sizeof(frame)));
  build_guest_tcp_frame(&st_std, ip4("10.0.0.1"), 51001, 80, 0x02, 0, frame);
  assert(!kido_nat_guest_to_ext(&st_std, frame, sizeof(frame)));
  // Plain standard requires no enforcement.
  kido_egress_policy_t plain_std;
  assert(kido_egress_parse_spec("standard", &plain_std));
  assert(!kido_egress_requires_enforcement(&plain_std));
}

int main(void) {
  test_arp_and_gw_learning();
  test_tcp_and_udp_checksum_roundtrip();
  test_mac_isolation_and_arp_dad();
  test_egress_ssrf_policy_and_packet_filtering();
  uint64_t nofile = kido_relay_raise_nofile();
  assert(nofile > 1024);
  test_relay_fd_and_oom_hardening();
  test_kqueue_tcp_relay_uncapped();
  test_kqueue_udp_relay_uncapped();
  printf("nat_proxy_test: ok (nofile=%llu tcp_320=OK udp_320=OK oom_fd_hardened=OK egress_ssrf=OK)\n",
         (unsigned long long)nofile);
  return 0;
}
