/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#define _GNU_SOURCE

#include "kmtl_core_wire.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#if defined(__linux__)
#include <sys/random.h>
#endif

uint64_t kmtl_monotonic_ns(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ULL;
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

uint64_t kmtl_random_u64(void) {
  uint64_t val = 0ULL;
#if defined(__APPLE__)
  arc4random_buf(&val, sizeof(val));
  return val;
#elif defined(__linux__)
  ssize_t r = getrandom(&val, sizeof(val), 0);
  if (r == (ssize_t)sizeof(val)) return val;
#endif
  int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
  if (fd >= 0) {
    size_t done = 0u;
    uint8_t *p = (uint8_t *)&val;
    while (done < sizeof(val)) {
      ssize_t n = read(fd, p + done, sizeof(val) - done);
      if (n < 0 && errno == EINTR) continue;
      if (n <= 0) break;
      done += (size_t)n;
    }
    close(fd);
    if (done == sizeof(val)) return val;
  }
  uint64_t t = kmtl_monotonic_ns();
  t ^= ((uint64_t)(uintptr_t)&val << 17) ^ ((uint64_t)getpid() << 32);
  t ^= t >> 33;
  t *= 0xff51afd7ed558ccdULL;
  t ^= t >> 33;
  return t;
}

bool kmtl_read_full(int fd, void *buf, size_t n) {
  uint8_t *p = (uint8_t *)buf;
  size_t done = 0u;
  while (done < n) {
    ssize_t r = read(fd, p + done, n - done);
    if (r < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (r == 0) return false;
    done += (size_t)r;
  }
  return true;
}

bool kmtl_read_full_incremental(int fd, size_t total_len, uint64_t timeout_ms, uint8_t **out_buf) {
  if (!out_buf) return false;
  *out_buf = NULL;
  if (total_len == 0u) return true;

  bool has_deadline = (timeout_ms > 0ULL);
  uint64_t deadline = 0ULL;
  if (has_deadline) {
    uint64_t now = kmtl_monotonic_ns();
    uint64_t add = (timeout_ms > UINT64_MAX / 1000000ULL) ? UINT64_MAX : (timeout_ms * 1000000ULL);
    deadline = (add > UINT64_MAX - now) ? UINT64_MAX : (now + add);
  }

  size_t cap = (total_len < KMTL_WIRE_INIT_READ_CAP) ? total_len : (size_t)KMTL_WIRE_INIT_READ_CAP;
  uint8_t *buf = (uint8_t *)malloc(cap);
  if (!buf) return false;

  size_t done = 0u;
  while (done < total_len) {
    if (has_deadline) {
      uint64_t now = kmtl_monotonic_ns();
      if (now >= deadline) {
        free(buf);
        return false;
      }
      uint64_t rem_ms = (deadline - now) / 1000000ULL;
      int wait_ms = (rem_ms > (uint64_t)INT_MAX) ? INT_MAX : (int)rem_ms;
      if (wait_ms < 1) wait_ms = 1;
      struct pollfd pfd = {.fd = fd, .events = POLLIN, .revents = 0};
      int pr = poll(&pfd, 1, wait_ms);
      if (pr < 0) {
        if (errno == EINTR) continue;
        free(buf);
        return false;
      }
      if (pr == 0) {
        if (kmtl_monotonic_ns() >= deadline) {
          free(buf);
          return false;
        }
        continue;
      }
    }
    if (done == cap) {
      size_t ncap = (cap > SIZE_MAX / 2u) ? total_len : (cap * 2u);
      if (ncap > total_len) ncap = total_len;
      uint8_t *nb = (uint8_t *)realloc(buf, ncap);
      if (!nb) {
        free(buf);
        return false;
      }
      buf = nb;
      cap = ncap;
    }
    ssize_t r = read(fd, buf + done, cap - done);
    if (r < 0) {
      if (errno == EINTR) continue;
      free(buf);
      return false;
    }
    if (r == 0) {
      free(buf);
      return false;
    }
    done += (size_t)r;
  }
  *out_buf = buf;
  return true;
}

bool kmtl_drain_fd_bytes(int fd, size_t total_len, uint64_t timeout_ms) {
  if (total_len == 0u) return true;
  bool has_deadline = (timeout_ms > 0ULL);
  uint64_t deadline = 0ULL;
  if (has_deadline) {
    uint64_t now = kmtl_monotonic_ns();
    uint64_t add = (timeout_ms > UINT64_MAX / 1000000ULL) ? UINT64_MAX : (timeout_ms * 1000000ULL);
    deadline = (add > UINT64_MAX - now) ? UINT64_MAX : (now + add);
  }
  uint8_t scratch[16384];
  size_t rem = total_len;
  while (rem > 0u) {
    if (has_deadline) {
      uint64_t now = kmtl_monotonic_ns();
      if (now >= deadline) return false;
      uint64_t rem_ms = (deadline - now) / 1000000ULL;
      int wait_ms = (rem_ms > (uint64_t)INT_MAX) ? INT_MAX : (int)rem_ms;
      if (wait_ms < 1) wait_ms = 1;
      struct pollfd pfd = {.fd = fd, .events = POLLIN, .revents = 0};
      int pr = poll(&pfd, 1, wait_ms);
      if (pr < 0) {
        if (errno == EINTR) continue;
        return false;
      }
      if (pr == 0) {
        if (kmtl_monotonic_ns() >= deadline) return false;
        continue;
      }
    }
    size_t want = (rem < sizeof(scratch)) ? rem : sizeof(scratch);
    ssize_t r = read(fd, scratch, want);
    if (r < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (r == 0) return false;
    rem -= (size_t)r;
  }
  return true;
}

bool kmtl_pread_full(int fd, void *buf, size_t n, uint64_t off) {
  uint8_t *p = (uint8_t *)buf;
  size_t done = 0u;
  while (done < n) {
    if (done > (uint64_t)INT64_MAX || off > (uint64_t)INT64_MAX - done) return false;
    ssize_t r = pread(fd, p + done, n - done, (off_t)(off + done));
    if (r < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (r == 0) return false;
    done += (size_t)r;
  }
  return true;
}

bool kmtl_write_full(int fd, const void *buf, size_t n) {
  const uint8_t *p = (const uint8_t *)buf;
  size_t done = 0u;
  while (done < n) {
    ssize_t w = write(fd, p + done, n - done);
    if (w < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (w == 0) return false;
    done += (size_t)w;
  }
  return true;
}

bool kmtl_pwrite_full(int fd, const void *buf, size_t n, uint64_t off) {
  const uint8_t *p = (const uint8_t *)buf;
  size_t done = 0u;
  while (done < n) {
    if (done > (uint64_t)INT64_MAX || off > (uint64_t)INT64_MAX - done) return false;
    ssize_t w = pwrite(fd, p + done, n - done, (off_t)(off + done));
    if (w < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (w == 0) return false;
    done += (size_t)w;
  }
  return true;
}

bool kmtl_ftruncate_retry(int fd, off_t len) {
  int r;
  do {
    r = ftruncate(fd, len);
  } while (r < 0 && errno == EINTR);
  return r == 0;
}

void *kmtl_safe_grow_array(void *ptr,
                           size_t cur_cap,
                           size_t init_cap,
                           size_t elem_sz,
                           size_t *out_ncap,
                           bool zero_tail) {
  if (elem_sz == 0u || !out_ncap) return NULL;
  if (cur_cap > SIZE_MAX / 2u) return NULL;
  size_t ncap = cur_cap ? (cur_cap * 2u) : init_cap;
  if (ncap <= cur_cap || ncap > SIZE_MAX / elem_sz) return NULL;
  void *np = realloc(ptr, ncap * elem_sz);
  if (!np) return NULL;
  if (zero_tail) {
    memset((uint8_t *)np + cur_cap * elem_sz, 0, (ncap - cur_cap) * elem_sz);
  }
  *out_ncap = ncap;
  return np;
}

bool kmtl_recv_frame_header(int fd, void *buf, size_t len, int *out_fd) {
  uint8_t *p = (uint8_t *)buf;
  size_t done = 0u;
  int got_fd = -1;
  bool cmsg_trunc = false;
  while (done < len) {
    struct iovec iov = {.iov_base = p + done, .iov_len = len - done};
    union {
      struct cmsghdr align;
      uint8_t raw[CMSG_SPACE(sizeof(int) * 8u)];
    } cbuf;
    memset(&cbuf, 0, sizeof(cbuf));
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.raw;
    msg.msg_controllen = sizeof(cbuf.raw);
#ifdef MSG_CMSG_CLOEXEC
    ssize_t r = recvmsg(fd, &msg, MSG_CMSG_CLOEXEC);
#else
    ssize_t r = recvmsg(fd, &msg, 0);
#endif
    if (r < 0) {
      if (errno == EINTR) continue;
      if (got_fd >= 0) close(got_fd);
      return false;
    }
    if ((msg.msg_flags & MSG_CTRUNC) != 0) cmsg_trunc = true;
    for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg); cmsg != NULL; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
      if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS) {
        size_t payload =
            (cmsg->cmsg_len >= CMSG_LEN(0)) ? (size_t)(cmsg->cmsg_len - CMSG_LEN(0)) : 0u;
        size_t nfds = payload / sizeof(int);
        const uint8_t *fd_bytes = (const uint8_t *)CMSG_DATA(cmsg);
        for (size_t i = 0u; i < nfds; i++) {
          int f = -1;
          memcpy(&f, fd_bytes + i * sizeof(int), sizeof(int));
          if (f < 0) continue;
#ifndef MSG_CMSG_CLOEXEC
          (void)fcntl(f, F_SETFD, FD_CLOEXEC);
#endif
          if (got_fd < 0 && !cmsg_trunc) {
            got_fd = f;
          } else {
            close(f);
          }
        }
      }
    }
    if (cmsg_trunc && got_fd >= 0) {
      close(got_fd);
      got_fd = -1;
    }
    if (r == 0) {
      if (got_fd >= 0) close(got_fd);
      return false;
    }
    done += (size_t)r;
  }
  if (out_fd) {
    *out_fd = got_fd;
  } else if (got_fd >= 0) {
    close(got_fd);
  }
  return true;
}

bool kmtl_send_resp_frame(int fd,
                          const struct kmtl_resp_hdr *resp,
                          const void *extra,
                          size_t extra_len) {
  if (!resp) return false;
  if (extra_len > 0u && !extra) return false;
  if (!kmtl_write_full(fd, resp, sizeof(*resp))) return false;
  if (extra_len > 0u && !kmtl_write_full(fd, extra, extra_len)) return false;
  return true;
}

bool kmtl_send_req_frame(int fd,
                         uint8_t frame_kind,
                         const struct kmtl_req_hdr *req,
                         const void *in_buf,
                         uint32_t in_len,
                         uint32_t out_cap,
                         int pass_fd) {
  if (!req) return false;
  if (in_len > 0u && !in_buf) return false;

  uint8_t hdr[KMTL_WIRE_REQ_FRAME_HDR_LEN];
  hdr[0] = frame_kind;
  memcpy(hdr + 1u, req, sizeof(*req));
  memcpy(hdr + 1u + sizeof(*req), &in_len, sizeof(in_len));
  memcpy(hdr + 1u + sizeof(*req) + 4u, &out_cap, sizeof(out_cap));

  if (pass_fd >= 0) {
    struct iovec iov = {.iov_base = hdr, .iov_len = sizeof(hdr)};
    union {
      struct cmsghdr align;
      uint8_t raw[CMSG_SPACE(sizeof(int))];
    } cbuf;
    memset(&cbuf, 0, sizeof(cbuf));
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.raw;
    msg.msg_controllen = sizeof(cbuf.raw);
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &pass_fd, sizeof(int));

    size_t sent = 0u;
    while (sent < sizeof(hdr)) {
      ssize_t s;
      if (sent == 0u) {
        s = sendmsg(fd, &msg, 0);
      } else {
        s = write(fd, hdr + sent, sizeof(hdr) - sent);
      }
      if (s < 0) {
        if (errno == EINTR) continue;
        return false;
      }
      if (s == 0) return false;
      sent += (size_t)s;
    }
  } else {
    if (!kmtl_write_full(fd, hdr, sizeof(hdr))) return false;
  }

  if (in_len > 0u && !kmtl_write_full(fd, in_buf, (size_t)in_len)) return false;
  return true;
}

bool kmtl_recv_resp_frame(int fd,
                          struct kmtl_resp_hdr *out_resp,
                          uint8_t **out_extra,
                          size_t max_extra) {
  if (!out_resp) return false;
  if (out_extra) *out_extra = NULL;
  if (!kmtl_read_full(fd, out_resp, sizeof(*out_resp))) return false;
  if (out_resp->extra_len > max_extra) return false;
  if (out_resp->extra_len > 0u) {
    uint8_t *buf = (uint8_t *)malloc(out_resp->extra_len);
    if (!buf) return false;
    if (!kmtl_read_full(fd, buf, out_resp->extra_len)) {
      free(buf);
      return false;
    }
    if (out_extra) {
      *out_extra = buf;
    } else {
      free(buf);
    }
  }
  return true;
}
