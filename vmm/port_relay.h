/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <limits.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <time.h>
#include <unistd.h>

enum {
  KIDO_RELAY_FD_MIN_RES  = 256,
  KIDO_RELAY_EV_BATCH    = 128,
  KIDO_RELAY_MAX_ACCEPTS = 128,
  KIDO_RELAY_TCP_BUF     = (256u << 10),
  KIDO_RELAY_MAX_QBYTES  = (64u << 20),
  KIDO_RELAY_UDP_BUF     = 65536,
  KIDO_RELAY_UDP_IDLE_S  = 90,
  KIDO_RELAY_DIAL_MS     = 2000,
  KIDO_RELAY_MAX_PUMPS   = 8,
  KIDO_RELAY_MAX_DGRM    = 64,
};

typedef void (*kido_relay_log_fn)(const char *msg);

typedef struct {
  struct sockaddr_in host;
  struct sockaddr_in guest;
  int fd;
  bool udp;
  bool bind_bridge;
  uint32_t dial_timeout_ms;
  uint32_t udp_idle_sec;
  size_t max_conns;        /* 0 = auto-scale from RLIMIT_NOFILE headroom */
  size_t max_queued_bytes; /* 0 = default KIDO_RELAY_MAX_QBYTES (64 MiB) */
  kido_relay_log_fn log_fn;
  int stop_pipe[2];
  pthread_t thread;
  bool thread_started;
  atomic_size_t active_count;
  atomic_size_t peak_count;
} kido_port_relay_t;

#ifdef KIDO_PORT_RELAY_IMPL

static uint64_t kido_relay_now_ns(void) {
  return clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
}

static uint64_t kido_relay_raise_nofile(void) {
  struct rlimit rl;
  if (getrlimit(RLIMIT_NOFILE, &rl) != 0) return 256;
  uint64_t cap = 65536;
  int maxproc = 0;
  size_t sz = sizeof(maxproc);
  if (sysctlbyname("kern.maxfilesperproc", &maxproc, &sz, NULL, 0) == 0 && maxproc > 0) {
    cap = (uint64_t)maxproc;
  }
  rlim_t target = rl.rlim_max;
  if (target == RLIM_INFINITY || (uint64_t)target > cap) {
    target = (rlim_t)cap;
  }
  if (rl.rlim_cur < target) {
    struct rlimit nrl = {.rlim_cur = target, .rlim_max = rl.rlim_max};
    if (setrlimit(RLIMIT_NOFILE, &nrl) != 0) {
      rlim_t fb = (rlim_t)OPEN_MAX;
      if (rl.rlim_max != RLIM_INFINITY && fb > rl.rlim_max) fb = rl.rlim_max;
      if (rl.rlim_cur < fb) {
        nrl.rlim_cur = fb;
        (void)setrlimit(RLIMIT_NOFILE, &nrl);
      }
    }
    (void)getrlimit(RLIMIT_NOFILE, &rl);
  }
  return (uint64_t)rl.rlim_cur;
}

static size_t kido_relay_fd_reserve(uint64_t nofile) {
  uint64_t r = nofile / 8ULL;
  if (r < (uint64_t)KIDO_RELAY_FD_MIN_RES) r = (uint64_t)KIDO_RELAY_FD_MIN_RES;
  if (r > nofile / 2ULL) r = nofile / 2ULL;
  return (size_t)r;
}

static size_t kido_relay_fd_budget(uint64_t nofile, size_t relay_count) {
  size_t reserve = kido_relay_fd_reserve(nofile);
  uint64_t avail = (nofile > (uint64_t)reserve) ? (nofile - (uint64_t)reserve) : 0ULL;
  size_t n = relay_count > 0 ? relay_count : 1u;
  uint64_t per = avail / (uint64_t)n;
  if (per > 4ULL) per -= 4ULL; /* listen sock + kq + stop_pipe[2] */
  else per = 0ULL;
  return (size_t)per;
}

static size_t kido_relay_tcp_cap(uint64_t nofile, size_t relay_count) {
  size_t budget = kido_relay_fd_budget(nofile, relay_count);
  size_t cap = budget / 2u;
  return cap > 0 ? cap : 1u;
}

static size_t kido_relay_udp_cap(uint64_t nofile, size_t relay_count) {
  size_t budget = kido_relay_fd_budget(nofile, relay_count);
  return budget > 0 ? budget : 1u;
}

static void kido_relay_record_peak(kido_port_relay_t *r, size_t cur) {
  atomic_store_explicit(&r->active_count, cur, memory_order_relaxed);
  size_t prev = atomic_load_explicit(&r->peak_count, memory_order_relaxed);
  while (cur > prev &&
         !atomic_compare_exchange_weak_explicit(&r->peak_count, &prev, cur,
                                                memory_order_relaxed, memory_order_relaxed)) {
  }
}

/* Finds the host bridge* interface whose IPv4 subnet holds the guest (VZ NAT bridge). */
static unsigned kido_relay_bridge_index(struct in_addr guest) {
  struct ifaddrs *list = NULL, *i = NULL;
  unsigned idx = 0;
  if (getifaddrs(&list) != 0) return 0;
  for (i = list; i && !idx; i = i->ifa_next) {
    if (!i->ifa_addr || !i->ifa_netmask || i->ifa_addr->sa_family != AF_INET || !(i->ifa_flags & IFF_UP)) {
      continue;
    }
    in_addr_t a = ((struct sockaddr_in *)i->ifa_addr)->sin_addr.s_addr;
    in_addr_t m = ((struct sockaddr_in *)i->ifa_netmask)->sin_addr.s_addr;
    if (a != guest.s_addr && m != 0 && (a & m) == (guest.s_addr & m) && strncmp(i->ifa_name, "bridge", 6) == 0) {
      idx = if_nametoindex(i->ifa_name);
    }
  }
  freeifaddrs(list);
  return idx;
}

static void kido_relay_setup_sock(int fd, bool is_tcp) {
  int one = 1;
  (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
  int fl = fcntl(fd, F_GETFL);
  if (fl >= 0) (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
  (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
  if (is_tcp) {
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
  }
}

static int kido_relay_dial_tcp_nb(const struct sockaddr_in *sa,
                                  bool bind_bridge,
                                  unsigned *cached_idx,
                                  bool *connected_now) {
  *connected_now = false;
  for (int attempt = 0; attempt < 2; attempt++) {
    unsigned idx = 0;
    if (bind_bridge) {
      idx = (cached_idx && *cached_idx) ? *cached_idx : kido_relay_bridge_index(sa->sin_addr);
      if (cached_idx) *cached_idx = idx;
      if (!idx) {
        errno = ENETUNREACH;
        return -1;
      }
    }
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return -1;
    kido_relay_setup_sock(s, true);
    if (bind_bridge && setsockopt(s, IPPROTO_IP, IP_BOUND_IF, &idx, sizeof(idx)) != 0) {
      int saved = errno;
      close(s);
      if (cached_idx) *cached_idx = 0;
      if (attempt == 0) continue;
      errno = saved;
      return -1;
    }
    if (connect(s, (const struct sockaddr *)sa, sizeof(*sa)) == 0) {
      *connected_now = true;
      return s;
    }
    if (errno == EINPROGRESS) {
      return s;
    }
    int saved = errno;
    close(s);
    if (bind_bridge && cached_idx && attempt == 0 &&
        (saved == ENXIO || saved == ENETDOWN || saved == ENETUNREACH || saved == EADDRNOTAVAIL)) {
      *cached_idx = 0;
      continue;
    }
    errno = saved;
    return -1;
  }
  errno = ENETUNREACH;
  return -1;
}

static int kido_relay_dial_udp_nb(const struct sockaddr_in *sa, bool bind_bridge, unsigned *cached_idx) {
  for (int attempt = 0; attempt < 2; attempt++) {
    unsigned idx = 0;
    if (bind_bridge) {
      idx = (cached_idx && *cached_idx) ? *cached_idx : kido_relay_bridge_index(sa->sin_addr);
      if (cached_idx) *cached_idx = idx;
      if (!idx) {
        errno = ENETUNREACH;
        return -1;
      }
    }
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return -1;
    kido_relay_setup_sock(s, false);
    if ((bind_bridge && setsockopt(s, IPPROTO_IP, IP_BOUND_IF, &idx, sizeof(idx)) != 0) ||
        connect(s, (const struct sockaddr *)sa, sizeof(*sa)) != 0) {
      int saved = errno;
      close(s);
      if (bind_bridge && cached_idx && attempt == 0) {
        *cached_idx = 0;
        continue;
      }
      errno = saved;
      return -1;
    }
    return s;
  }
  errno = ENETUNREACH;
  return -1;
}

/* --- kqueue TCP Relay --- */

typedef struct {
  uint8_t *data;
  size_t off;
  size_t len;
  size_t cap;
} kido_relay_buf_t;

typedef struct kido_tcp_conn {
  int cfd;
  int gfd;
  bool connecting;
  bool closed;
  bool c_eof;
  bool g_eof;
  bool c_shut_wr;
  bool g_shut_wr;
  bool c_read_armed;
  bool g_read_armed;
  bool c_write_armed;
  bool g_write_armed;
  uint64_t connect_deadline_ns;
  kido_relay_buf_t c2g;
  kido_relay_buf_t g2c;
  struct kido_tcp_conn *prev;
  struct kido_tcp_conn *next;
  struct kido_tcp_conn *dead_next;
} kido_tcp_conn_t;

static void kido_relay_buf_free(kido_relay_buf_t *b) {
  free(b->data);
  b->data = NULL;
  b->off = 0;
  b->len = 0;
  b->cap = 0;
}

static bool kido_relay_buf_append(kido_relay_buf_t *b, const uint8_t *src, size_t n, size_t max_buf) {
  if (n == 0) return true;
  if (b->off > 0 && b->off == b->len) {
    b->off = 0;
    b->len = 0;
  }
  size_t live = b->len - b->off;
  if (n > max_buf || live > max_buf - n) return false;
  if (b->len > SIZE_MAX - n) return false;
  if (b->len + n > b->cap) {
    if (b->off > 0 && live + n <= b->cap) {
      memmove(b->data, b->data + b->off, live);
      b->off = 0;
      b->len = live;
    } else {
      size_t need = live + n;
      size_t nc = b->cap ? b->cap : 4096u;
      while (nc < need) {
        if (nc > SIZE_MAX / 2u) {
          nc = need;
          break;
        }
        nc *= 2u;
      }
      if (nc > max_buf) nc = max_buf;
      uint8_t *nd = (uint8_t *)malloc(nc);
      if (!nd) return false;
      if (live > 0) memcpy(nd, b->data + b->off, live);
      free(b->data);
      b->data = nd;
      b->off = 0;
      b->len = live;
      b->cap = nc;
    }
  }
  memcpy(b->data + b->len, src, n);
  b->len += n;
  return true;
}

static bool kido_tcp_arm(int kq, kido_tcp_conn_t *c, bool client_side, int16_t filter, bool enable) {
  int fd = client_side ? c->cfd : c->gfd;
  if (fd < 0) return !enable;
  bool *flag = NULL;
  if (client_side) {
    flag = (filter == EVFILT_READ) ? &c->c_read_armed : &c->c_write_armed;
  } else {
    flag = (filter == EVFILT_READ) ? &c->g_read_armed : &c->g_write_armed;
  }
  if (*flag == enable) return true;
  struct kevent ev;
  EV_SET(&ev, (uintptr_t)fd, filter, enable ? (EV_ADD | EV_ENABLE) : EV_DELETE, 0, 0, c);
  if (kevent(kq, &ev, 1, NULL, 0, NULL) < 0) {
    if (enable) {
      *flag = false;
      return false;
    }
  }
  *flag = enable;
  return true;
}

typedef struct {
  kido_tcp_conn_t *head;
  kido_tcp_conn_t *dead_head;
  size_t active;
  size_t connecting;
  size_t queued_bytes;
  size_t max_queued_bytes;
} kido_tcp_state_t;

static void kido_tcp_mark_dead(kido_tcp_state_t *st, kido_port_relay_t *r, kido_tcp_conn_t *c) {
  if (c->closed) return;
  c->closed = true;
  size_t drop = (c->c2g.len - c->c2g.off) + (c->g2c.len - c->g2c.off);
  if (st->queued_bytes >= drop) st->queued_bytes -= drop;
  else st->queued_bytes = 0;
  kido_relay_buf_free(&c->c2g);
  kido_relay_buf_free(&c->g2c);
  if (c->connecting) {
    c->connecting = false;
    if (st->connecting > 0) st->connecting--;
  }
  if (c->cfd >= 0) {
    close(c->cfd);
    c->cfd = -1;
  }
  if (c->gfd >= 0) {
    close(c->gfd);
    c->gfd = -1;
  }
  if (c->prev) c->prev->next = c->next;
  else st->head = c->next;
  if (c->next) c->next->prev = c->prev;
  c->prev = NULL;
  c->next = NULL;
  if (st->active > 0) st->active--;
  atomic_store_explicit(&r->active_count, st->active, memory_order_relaxed);
  c->dead_next = st->dead_head;
  st->dead_head = c;
}

static void kido_tcp_reap_dead(kido_tcp_state_t *st) {
  kido_tcp_conn_t *c = st->dead_head;
  st->dead_head = NULL;
  while (c) {
    kido_tcp_conn_t *nxt = c->dead_next;
    kido_relay_buf_free(&c->c2g);
    kido_relay_buf_free(&c->g2c);
    free(c);
    c = nxt;
  }
}

static bool kido_tcp_pump_dir(int kq,
                              kido_tcp_state_t *st,
                              kido_tcp_conn_t *c,
                              bool from_client,
                              uint8_t *scratch,
                              size_t scratch_cap) {
  int sfd = from_client ? c->cfd : c->gfd;
  int dfd = from_client ? c->gfd : c->cfd;
  kido_relay_buf_t *pb = from_client ? &c->c2g : &c->g2c;
  bool *seof = from_client ? &c->c_eof : &c->g_eof;
  bool *dshut = from_client ? &c->g_shut_wr : &c->c_shut_wr;
  if (pb->off < pb->len) return true;

  for (int iter = 0; iter < KIDO_RELAY_MAX_PUMPS; iter++) {
    ssize_t n = read(sfd, scratch, scratch_cap);
    if (n < 0) {
      if (errno == EINTR) continue;
      if (errno == EAGAIN || errno == EWOULDBLOCK) return true;
      return false;
    }
    if (n == 0) {
      *seof = true;
      (void)kido_tcp_arm(kq, c, from_client, EVFILT_READ, false);
      if (pb->off == pb->len && !*dshut) {
        (void)shutdown(dfd, SHUT_WR);
        *dshut = true;
      }
      return true;
    }
    size_t off = 0;
    while (off < (size_t)n) {
      ssize_t w = write(dfd, scratch + off, (size_t)n - off);
      if (w < 0) {
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
          size_t rem = (size_t)n - off;
          if (rem > st->max_queued_bytes || st->queued_bytes > st->max_queued_bytes - rem) {
            return false;
          }
          if (!kido_relay_buf_append(pb, scratch + off, rem, KIDO_RELAY_TCP_BUF)) return false;
          st->queued_bytes += rem;
          (void)kido_tcp_arm(kq, c, from_client, EVFILT_READ, false);
          if (!kido_tcp_arm(kq, c, !from_client, EVFILT_WRITE, true)) return false;
          return true;
        }
        return false;
      }
      if (w == 0) return false;
      off += (size_t)w;
    }
    if ((size_t)n < scratch_cap) break;
  }
  return true;
}

static bool kido_tcp_flush_dir(int kq, kido_tcp_state_t *st, kido_tcp_conn_t *c, bool to_client) {
  int dfd = to_client ? c->cfd : c->gfd;
  kido_relay_buf_t *pb = to_client ? &c->g2c : &c->c2g;
  bool seof = to_client ? c->g_eof : c->c_eof;
  bool *dshut = to_client ? &c->c_shut_wr : &c->g_shut_wr;

  while (pb->off < pb->len) {
    ssize_t w = write(dfd, pb->data + pb->off, pb->len - pb->off);
    if (w < 0) {
      if (errno == EINTR) continue;
      if (errno == EAGAIN || errno == EWOULDBLOCK) return true;
      return false;
    }
    if (w == 0) return false;
    pb->off += (size_t)w;
    if (st->queued_bytes >= (size_t)w) st->queued_bytes -= (size_t)w;
    else st->queued_bytes = 0;
  }
  kido_relay_buf_free(pb);
  (void)kido_tcp_arm(kq, c, to_client, EVFILT_WRITE, false);
  if (seof) {
    if (!*dshut) {
      (void)shutdown(dfd, SHUT_WR);
      *dshut = true;
    }
  } else {
    if (!kido_tcp_arm(kq, c, !to_client, EVFILT_READ, true)) return false;
  }
  return true;
}

static void *kido_tcp_relay_thread(void *arg) {
  kido_port_relay_t *r = (kido_port_relay_t *)arg;
  uint64_t nofile = kido_relay_raise_nofile();
  size_t max_conns = r->max_conns > 0 ? r->max_conns : kido_relay_tcp_cap(nofile, 1u);
  uint64_t dial_ns = (uint64_t)(r->dial_timeout_ms ? r->dial_timeout_ms : KIDO_RELAY_DIAL_MS) * 1000000ULL;

  int kq = kqueue();
  if (kq < 0) return NULL;
  (void)fcntl(kq, F_SETFD, FD_CLOEXEC);

  int listen_tag = 0;
  int stop_tag = 0;
  struct kevent reg[2];
  int nreg = 0;
  EV_SET(&reg[nreg++], (uintptr_t)r->fd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, &listen_tag);
  if (r->stop_pipe[0] >= 0) {
    EV_SET(&reg[nreg++], (uintptr_t)r->stop_pipe[0], EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, &stop_tag);
  }
  (void)kevent(kq, reg, nreg, NULL, 0, NULL);

  uint8_t *scratch = (uint8_t *)malloc(KIDO_RELAY_TCP_BUF);
  if (!scratch) {
    close(kq);
    return NULL;
  }

  kido_tcp_state_t st = {0};
  st.max_queued_bytes = r->max_queued_bytes > 0 ? r->max_queued_bytes : KIDO_RELAY_MAX_QBYTES;
  struct kevent evs[KIDO_RELAY_EV_BATCH];
  bool listen_paused = false;
  size_t paused_at_active = 0;
  uint64_t resume_listen_ns = 0;
  unsigned cached_bridge_idx = 0;
  uint32_t dial_errs = 0;
  uint32_t refuse_errs = 0;
  bool reached = false;
  bool stopping = false;

  while (!stopping) {
    struct timespec ts = {0, 0};
    struct timespec *tsp = NULL;
    if (listen_paused) {
      ts.tv_sec = 0;
      ts.tv_nsec = 50000000L;
      tsp = &ts;
    } else if (st.connecting > 0) {
      ts.tv_sec = 0;
      ts.tv_nsec = 100000000L;
      tsp = &ts;
    }

    int nev = kevent(kq, NULL, 0, evs, KIDO_RELAY_EV_BATCH, tsp);
    if (nev < 0) {
      if (errno == EINTR) continue;
      break;
    }

    uint64_t now = kido_relay_now_ns();

    for (int i = 0; i < nev; i++) {
      void *ud = evs[i].udata;
      if (ud == &stop_tag) {
        stopping = true;
        break;
      }
      if (ud == &listen_tag) {
        for (int acc = 0; acc < KIDO_RELAY_MAX_ACCEPTS; acc++) {
          int cfd = accept(r->fd, NULL, NULL);
          if (cfd < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == ECONNABORTED) break;
            if (errno == EMFILE || errno == ENFILE) {
              struct kevent lev;
              EV_SET(&lev, (uintptr_t)r->fd, EVFILT_READ, EV_DELETE, 0, 0, &listen_tag);
              (void)kevent(kq, &lev, 1, NULL, 0, NULL);
              listen_paused = true;
              paused_at_active = st.active;
              resume_listen_ns = now + 50000000ULL;
            }
            break;
          }
          kido_relay_setup_sock(cfd, true);
          if (st.active >= max_conns) {
            if (r->log_fn && refuse_errs < 20) {
              refuse_errs++;
              char msg[128];
              snprintf(msg, sizeof(msg), "refusing a connection to guest port %d: %zu open (RLIMIT_NOFILE cap)",
                       ntohs(r->guest.sin_port), st.active);
              r->log_fn(msg);
            }
            close(cfd);
            continue;
          }
          bool connected_now = false;
          int gfd = kido_relay_dial_tcp_nb(&r->guest, r->bind_bridge, &cached_bridge_idx, &connected_now);
          if (gfd < 0) {
            int de = errno;
            if (de == EMFILE || de == ENFILE) {
              struct kevent lev;
              EV_SET(&lev, (uintptr_t)r->fd, EVFILT_READ, EV_DELETE, 0, 0, &listen_tag);
              (void)kevent(kq, &lev, 1, NULL, 0, NULL);
              listen_paused = true;
              paused_at_active = st.active;
              resume_listen_ns = now + 50000000ULL;
            }
            if (r->log_fn && de != ENETUNREACH && dial_errs < 20) {
              dial_errs++;
              char msg[128];
              snprintf(msg, sizeof(msg), "dial guest port %d: %s", ntohs(r->guest.sin_port), strerror(de));
              r->log_fn(msg);
            }
            close(cfd);
            if (listen_paused) break;
            continue;
          }
          kido_tcp_conn_t *c = (kido_tcp_conn_t *)calloc(1, sizeof(*c));
          if (!c) {
            close(gfd);
            close(cfd);
            continue;
          }
          c->cfd = cfd;
          c->gfd = gfd;
          c->next = st.head;
          if (st.head) st.head->prev = c;
          st.head = c;
          st.active++;
          kido_relay_record_peak(r, st.active);

          if (connected_now) {
            if (!reached && r->log_fn) {
              reached = true;
              r->log_fn("first connection to the guest");
            }
            if (!kido_tcp_arm(kq, c, true, EVFILT_READ, true) ||
                !kido_tcp_arm(kq, c, false, EVFILT_READ, true)) {
              kido_tcp_mark_dead(&st, r, c);
              continue;
            }
          } else {
            c->connecting = true;
            c->connect_deadline_ns = now + dial_ns;
            st.connecting++;
            if (!kido_tcp_arm(kq, c, false, EVFILT_WRITE, true)) {
              kido_tcp_mark_dead(&st, r, c);
              continue;
            }
          }
        }
        continue;
      }

      kido_tcp_conn_t *c = (kido_tcp_conn_t *)ud;
      if (!c || c->closed) continue;
      int fd = (int)evs[i].ident;
      bool is_client = (fd == c->cfd);
      if (!is_client && fd != c->gfd) continue;

      if (evs[i].flags & EV_ERROR) {
        kido_tcp_mark_dead(&st, r, c);
        continue;
      }

      if (c->connecting && !is_client && evs[i].filter == EVFILT_WRITE) {
        int soerr = 0;
        socklen_t slen = sizeof(soerr);
        if (getsockopt(c->gfd, SOL_SOCKET, SO_ERROR, &soerr, &slen) != 0 || soerr != 0) {
          if (r->bind_bridge && (soerr == ENETUNREACH || soerr == ENETDOWN || soerr == ENXIO)) {
            cached_bridge_idx = 0;
          }
          if (r->log_fn && soerr != ENETUNREACH && dial_errs < 20) {
            dial_errs++;
            char msg[128];
            snprintf(msg, sizeof(msg), "dial guest port %d: %s", ntohs(r->guest.sin_port),
                     strerror(soerr ? soerr : errno));
            r->log_fn(msg);
          }
          kido_tcp_mark_dead(&st, r, c);
          continue;
        }
        c->connecting = false;
        if (st.connecting > 0) st.connecting--;
        if (!reached && r->log_fn) {
          reached = true;
          r->log_fn("first connection to the guest");
        }
        (void)kido_tcp_arm(kq, c, false, EVFILT_WRITE, false);
        if (!kido_tcp_arm(kq, c, true, EVFILT_READ, true) ||
            !kido_tcp_arm(kq, c, false, EVFILT_READ, true)) {
          kido_tcp_mark_dead(&st, r, c);
          continue;
        }
        continue;
      }

      bool ok = true;
      if (evs[i].filter == EVFILT_READ) {
        ok = kido_tcp_pump_dir(kq, &st, c, is_client, scratch, KIDO_RELAY_TCP_BUF);
      } else if (evs[i].filter == EVFILT_WRITE) {
        ok = kido_tcp_flush_dir(kq, &st, c, is_client);
      }
      if (!ok || (c->c_eof && c->g_shut_wr && c->g_eof && c->c_shut_wr)) {
        kido_tcp_mark_dead(&st, r, c);
      }
    }

    if (st.connecting > 0 && !stopping) {
      kido_tcp_conn_t *c = st.head;
      while (c) {
        kido_tcp_conn_t *nxt = c->next;
        if (c->connecting && now >= c->connect_deadline_ns) {
          if (r->log_fn && dial_errs < 20) {
            dial_errs++;
            char msg[128];
            snprintf(msg, sizeof(msg), "dial guest port %d: timed out", ntohs(r->guest.sin_port));
            r->log_fn(msg);
          }
          kido_tcp_mark_dead(&st, r, c);
        }
        c = nxt;
      }
    }

    kido_tcp_reap_dead(&st);

    if (listen_paused && !stopping && (st.active < paused_at_active || now >= resume_listen_ns)) {
      struct kevent lev;
      EV_SET(&lev, (uintptr_t)r->fd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, &listen_tag);
      if (kevent(kq, &lev, 1, NULL, 0, NULL) == 0) {
        listen_paused = false;
      } else {
        resume_listen_ns = now + 50000000ULL;
      }
    }
  }

  while (st.head) {
    kido_tcp_mark_dead(&st, r, st.head);
  }
  kido_tcp_reap_dead(&st);
  free(scratch);
  close(kq);
  return NULL;
}

/* --- kqueue UDP Relay --- */

typedef struct kido_udp_sess {
  struct sockaddr_in client;
  int fd;
  uint64_t last_ns;
  bool closed;
  struct kido_udp_sess *hash_next;
  struct kido_udp_sess *lru_prev;
  struct kido_udp_sess *lru_next;
  struct kido_udp_sess *dead_next;
} kido_udp_sess_t;

typedef struct {
  kido_udp_sess_t **buckets;
  size_t bucket_cap;
  kido_udp_sess_t *lru_head;
  kido_udp_sess_t *lru_tail;
  kido_udp_sess_t *dead_head;
  size_t count;
} kido_udp_table_t;

static uint64_t kido_udp_hash(uint32_t ip, uint16_t port) {
  uint64_t k = ((uint64_t)ip << 16) | (uint64_t)port;
  return k * 11400714819323198485ULL;
}

static bool kido_udp_table_init(kido_udp_table_t *t, size_t init_buckets) {
  memset(t, 0, sizeof(*t));
  size_t cap = 64u;
  while (cap < init_buckets && cap < (1u << 20)) cap <<= 1;
  t->buckets = (kido_udp_sess_t **)calloc(cap, sizeof(*t->buckets));
  if (!t->buckets) return false;
  t->bucket_cap = cap;
  return true;
}

static void kido_udp_table_grow(kido_udp_table_t *t) {
  if (t->bucket_cap >= (1u << 20)) return;
  size_t nc = t->bucket_cap << 1;
  kido_udp_sess_t **nb = (kido_udp_sess_t **)calloc(nc, sizeof(*nb));
  if (!nb) return;
  size_t mask = nc - 1u;
  for (size_t i = 0; i < t->bucket_cap; i++) {
    kido_udp_sess_t *s = t->buckets[i];
    while (s) {
      kido_udp_sess_t *nxt = s->hash_next;
      size_t idx = (size_t)(kido_udp_hash(s->client.sin_addr.s_addr, s->client.sin_port) >> 32) & mask;
      s->hash_next = nb[idx];
      nb[idx] = s;
      s = nxt;
    }
  }
  free(t->buckets);
  t->buckets = nb;
  t->bucket_cap = nc;
}

static kido_udp_sess_t *kido_udp_find(kido_udp_table_t *t, uint32_t ip, uint16_t port) {
  size_t idx = (size_t)(kido_udp_hash(ip, port) >> 32) & (t->bucket_cap - 1u);
  for (kido_udp_sess_t *s = t->buckets[idx]; s; s = s->hash_next) {
    if (s->client.sin_addr.s_addr == ip && s->client.sin_port == port) return s;
  }
  return NULL;
}

static void kido_udp_lru_unlink(kido_udp_table_t *t, kido_udp_sess_t *s) {
  if (s->lru_prev) s->lru_prev->lru_next = s->lru_next;
  else if (t->lru_head == s) t->lru_head = s->lru_next;
  if (s->lru_next) s->lru_next->lru_prev = s->lru_prev;
  else if (t->lru_tail == s) t->lru_tail = s->lru_prev;
  s->lru_prev = NULL;
  s->lru_next = NULL;
}

static void kido_udp_lru_push_front(kido_udp_table_t *t, kido_udp_sess_t *s) {
  s->lru_prev = NULL;
  s->lru_next = t->lru_head;
  if (t->lru_head) t->lru_head->lru_prev = s;
  else t->lru_tail = s;
  t->lru_head = s;
}

static void kido_udp_lru_touch(kido_udp_table_t *t, kido_udp_sess_t *s, uint64_t now_ns) {
  s->last_ns = now_ns;
  if (t->lru_head == s) return;
  kido_udp_lru_unlink(t, s);
  kido_udp_lru_push_front(t, s);
}

static void kido_udp_insert(kido_udp_table_t *t, kido_udp_sess_t *s) {
  if (t->count + 1u > t->bucket_cap * 2u) {
    kido_udp_table_grow(t);
  }
  size_t idx = (size_t)(kido_udp_hash(s->client.sin_addr.s_addr, s->client.sin_port) >> 32) & (t->bucket_cap - 1u);
  s->hash_next = t->buckets[idx];
  t->buckets[idx] = s;
  kido_udp_lru_push_front(t, s);
  t->count++;
}

static void kido_udp_evict(kido_udp_table_t *t, kido_port_relay_t *r, kido_udp_sess_t *s) {
  if (!s || s->closed) return;
  s->closed = true;
  size_t idx = (size_t)(kido_udp_hash(s->client.sin_addr.s_addr, s->client.sin_port) >> 32) & (t->bucket_cap - 1u);
  kido_udp_sess_t **pp = &t->buckets[idx];
  while (*pp) {
    if (*pp == s) {
      *pp = s->hash_next;
      break;
    }
    pp = &(*pp)->hash_next;
  }
  s->hash_next = NULL;
  kido_udp_lru_unlink(t, s);
  if (s->fd >= 0) {
    close(s->fd);
    s->fd = -1;
  }
  if (t->count > 0) t->count--;
  atomic_store_explicit(&r->active_count, t->count, memory_order_relaxed);
  s->dead_next = t->dead_head;
  t->dead_head = s;
}

static void kido_udp_reap_dead(kido_udp_table_t *t) {
  kido_udp_sess_t *s = t->dead_head;
  t->dead_head = NULL;
  while (s) {
    kido_udp_sess_t *nxt = s->dead_next;
    free(s);
    s = nxt;
  }
}

static void *kido_udp_relay_thread(void *arg) {
  kido_port_relay_t *r = (kido_port_relay_t *)arg;
  uint64_t nofile = kido_relay_raise_nofile();
  size_t max_sessions = r->max_conns > 0 ? r->max_conns : kido_relay_udp_cap(nofile, 1u);
  uint64_t idle_ns = (uint64_t)(r->udp_idle_sec ? r->udp_idle_sec : KIDO_RELAY_UDP_IDLE_S) * 1000000000ULL;

  int kq = kqueue();
  if (kq < 0) return NULL;
  (void)fcntl(kq, F_SETFD, FD_CLOEXEC);

  kido_udp_table_t tbl;
  if (!kido_udp_table_init(&tbl, 256u)) {
    close(kq);
    return NULL;
  }

  uint8_t *buf = (uint8_t *)malloc(KIDO_RELAY_UDP_BUF);
  if (!buf) {
    free(tbl.buckets);
    close(kq);
    return NULL;
  }

  int listen_tag = 0;
  int stop_tag = 0;
  struct kevent reg[2];
  int nreg = 0;
  EV_SET(&reg[nreg++], (uintptr_t)r->fd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, &listen_tag);
  if (r->stop_pipe[0] >= 0) {
    EV_SET(&reg[nreg++], (uintptr_t)r->stop_pipe[0], EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, &stop_tag);
  }
  (void)kevent(kq, reg, nreg, NULL, 0, NULL);

  struct kevent evs[KIDO_RELAY_EV_BATCH];
  unsigned cached_bridge_idx = 0;
  uint32_t dial_errs = 0;
  bool stopping = false;

  while (!stopping) {
    struct timespec ts = {.tv_sec = 1, .tv_nsec = 0};
    struct timespec *tsp = (tbl.count > 0) ? &ts : NULL;
    int nev = kevent(kq, NULL, 0, evs, KIDO_RELAY_EV_BATCH, tsp);
    if (nev < 0) {
      if (errno == EINTR) continue;
      break;
    }

    uint64_t now = kido_relay_now_ns();

    for (int i = 0; i < nev; i++) {
      void *ud = evs[i].udata;
      if (ud == &stop_tag) {
        stopping = true;
        break;
      }
      if (ud == &listen_tag) {
        for (int pkts = 0; pkts < KIDO_RELAY_MAX_DGRM; pkts++) {
          struct sockaddr_in from;
          socklen_t flen = sizeof(from);
          ssize_t m = recvfrom(r->fd, buf, KIDO_RELAY_UDP_BUF, 0, (struct sockaddr *)&from, &flen);
          if (m < 0) {
            if (errno == EINTR) continue;
            break;
          }
          if (flen < (socklen_t)sizeof(from) || from.sin_family != AF_INET) {
            continue;
          }
          kido_udp_sess_t *s = kido_udp_find(&tbl, from.sin_addr.s_addr, from.sin_port);
          if (!s) {
            if (tbl.count >= max_sessions && tbl.lru_tail) {
              kido_udp_evict(&tbl, r, tbl.lru_tail);
            }
            int gfd = kido_relay_dial_udp_nb(&r->guest, r->bind_bridge, &cached_bridge_idx);
            if (gfd < 0) {
              int de = errno;
              if (r->log_fn && de != ENETUNREACH && dial_errs < 20) {
                dial_errs++;
                char msg[128];
                snprintf(msg, sizeof(msg), "udp to guest port %d: %s", ntohs(r->guest.sin_port), strerror(de));
                r->log_fn(msg);
              }
              continue;
            }
            s = (kido_udp_sess_t *)calloc(1, sizeof(*s));
            if (!s) {
              close(gfd);
              continue;
            }
            s->client = from;
            s->fd = gfd;
            s->last_ns = now;
            struct kevent sev;
            EV_SET(&sev, (uintptr_t)gfd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, s);
            if (kevent(kq, &sev, 1, NULL, 0, NULL) != 0) {
              close(gfd);
              free(s);
              continue;
            }
            kido_udp_insert(&tbl, s);
            kido_relay_record_peak(r, tbl.count);
          } else {
            kido_udp_lru_touch(&tbl, s, now);
          }
          (void)send(s->fd, buf, (size_t)m, 0);
        }
        continue;
      }

      kido_udp_sess_t *s = (kido_udp_sess_t *)ud;
      if (!s || s->closed) continue;
      for (int pkts = 0; pkts < KIDO_RELAY_MAX_DGRM; pkts++) {
        ssize_t m = recv(s->fd, buf, KIDO_RELAY_UDP_BUF, 0);
        if (m < 0) {
          if (errno == EINTR) continue;
          break;
        }
        (void)sendto(r->fd, buf, (size_t)m, 0, (struct sockaddr *)&s->client, sizeof(s->client));
        kido_udp_lru_touch(&tbl, s, now);
      }
    }

    while (!stopping && tbl.lru_tail && now >= tbl.lru_tail->last_ns && (now - tbl.lru_tail->last_ns) > idle_ns) {
      kido_udp_evict(&tbl, r, tbl.lru_tail);
    }
    kido_udp_reap_dead(&tbl);
  }

  while (tbl.lru_tail) {
    kido_udp_evict(&tbl, r, tbl.lru_tail);
  }
  kido_udp_reap_dead(&tbl);
  free(tbl.buckets);
  free(buf);
  close(kq);
  return NULL;
}

static int kido_relay_start(kido_port_relay_t *r) {
  if (!r || r->fd < 0) return -1;
  r->stop_pipe[0] = -1;
  r->stop_pipe[1] = -1;
  r->thread_started = false;
  atomic_init(&r->active_count, 0);
  atomic_init(&r->peak_count, 0);
  if (pipe(r->stop_pipe) != 0) return -1;
  for (int pi = 0; pi < 2; pi++) {
    (void)fcntl(r->stop_pipe[pi], F_SETFD, FD_CLOEXEC);
    int pfl = fcntl(r->stop_pipe[pi], F_GETFL);
    if (pfl >= 0) (void)fcntl(r->stop_pipe[pi], F_SETFL, pfl | O_NONBLOCK);
  }
  kido_relay_setup_sock(r->fd, !r->udp);

  int rc = pthread_create(&r->thread, NULL, r->udp ? kido_udp_relay_thread : kido_tcp_relay_thread, r);
  if (rc != 0) {
    close(r->stop_pipe[0]);
    close(r->stop_pipe[1]);
    r->stop_pipe[0] = -1;
    r->stop_pipe[1] = -1;
    errno = rc;
    return -1;
  }
  r->thread_started = true;
  return 0;
}

static void kido_relay_stop(kido_port_relay_t *r) {
  if (!r) return;
  if (r->stop_pipe[1] >= 0) {
    uint8_t b = 1;
    (void)write(r->stop_pipe[1], &b, 1);
  }
  if (r->thread_started) {
    (void)pthread_join(r->thread, NULL);
    r->thread_started = false;
  }
  if (r->stop_pipe[0] >= 0) {
    close(r->stop_pipe[0]);
    r->stop_pipe[0] = -1;
  }
  if (r->stop_pipe[1] >= 0) {
    close(r->stop_pipe[1]);
    r->stop_pipe[1] = -1;
  }
}

#endif /* KIDO_PORT_RELAY_IMPL */
