/*
 * Copyright (c) 2026 The kido and Hikari Linux contributors
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif

#include "knpu_shm.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#if defined(__linux__)
#include <sys/mman.h>
#endif

uint64_t knpu_align_up_u64(uint64_t val, uint64_t align) {
  if (align <= 1u) {
    return val;
  }
  uint64_t rem = val % align;
  if (rem == 0u) {
    return val;
  }
  uint64_t add = align - rem;
  if (val > UINT64_MAX - add) {
    return 0u;
  }
  return val + add;
}

bool knpu_range_within(uint64_t off, uint64_t len, uint64_t bound) {
  if (len == 0u || off > bound || len > bound - off) {
    return false;
  }
  return true;
}

static bool ensure_cap(knpu_shm_alloc_t *a, size_t need) {
  if (need <= a->cap) {
    return true;
  }
  size_t new_cap = a->cap ? a->cap * 2u : 16u;
  while (new_cap < need) {
    if (new_cap > SIZE_MAX / 2u) {
      return false;
    }
    new_cap *= 2u;
  }
  if (new_cap > SIZE_MAX / sizeof(knpu_free_span_t)) {
    return false;
  }
  knpu_free_span_t *p =
      (knpu_free_span_t *)realloc(a->spans, new_cap * sizeof(*p));
  if (!p) {
    return false;
  }
  a->spans = p;
  a->cap = new_cap;
  return true;
}

bool knpu_shm_init(knpu_shm_alloc_t *a, uint64_t total_size, uint64_t align_bytes) {
  if (!a || total_size == 0u || align_bytes == 0u) {
    return false;
  }
  memset(a, 0, sizeof(*a));
  if (!ensure_cap(a, 16u)) {
    return false;
  }
  a->total_size = total_size;
  a->align_bytes = align_bytes;
  a->spans[0].offset = 0u;
  a->spans[0].length = total_size;
  a->count = 1u;
  return true;
}

void knpu_shm_destroy(knpu_shm_alloc_t *a) {
  if (!a) {
    return;
  }
  free(a->spans);
  memset(a, 0, sizeof(*a));
}

bool knpu_shm_alloc(knpu_shm_alloc_t *a, uint64_t len, uint64_t *out_offset) {
  if (!a || !out_offset || len == 0u) {
    return false;
  }
  uint64_t alen = knpu_align_up_u64(len, a->align_bytes);
  if (alen == 0u) {
    return false;
  }
  for (size_t i = 0; i < a->count; i++) {
    if (a->spans[i].length >= alen) {
      uint64_t off = a->spans[i].offset;
      a->spans[i].offset += alen;
      a->spans[i].length -= alen;
      if (a->spans[i].length == 0u) {
        if (i + 1u < a->count) {
          memmove(&a->spans[i], &a->spans[i + 1u],
                  (a->count - i - 1u) * sizeof(a->spans[0]));
        }
        a->count--;
      }
      *out_offset = off;
      return true;
    }
  }
  return false;
}

bool knpu_shm_reserve(knpu_shm_alloc_t *a, uint64_t offset, uint64_t len) {
  if (!a || len == 0u) {
    return false;
  }
  uint64_t alen = knpu_align_up_u64(len, a->align_bytes);
  if (alen == 0u || !knpu_range_within(offset, alen, a->total_size)) {
    return false;
  }
  uint64_t end = offset + alen;
  for (size_t i = 0; i < a->count; i++) {
    uint64_t s_off = a->spans[i].offset;
    uint64_t s_end = s_off + a->spans[i].length;
    if (offset >= s_off && end <= s_end) {
      uint64_t left_len = offset - s_off;
      uint64_t right_len = s_end - end;
      if (left_len == 0u && right_len == 0u) {
        if (i + 1u < a->count) {
          memmove(&a->spans[i], &a->spans[i + 1u],
                  (a->count - i - 1u) * sizeof(a->spans[0]));
        }
        a->count--;
      } else if (left_len == 0u) {
        a->spans[i].offset = end;
        a->spans[i].length = right_len;
      } else if (right_len == 0u) {
        a->spans[i].length = left_len;
      } else {
        if (!ensure_cap(a, a->count + 1u)) {
          return false;
        }
        memmove(&a->spans[i + 2u], &a->spans[i + 1u],
                (a->count - i - 1u) * sizeof(a->spans[0]));
        a->spans[i].length = left_len;
        a->spans[i + 1u].offset = end;
        a->spans[i + 1u].length = right_len;
        a->count++;
      }
      return true;
    }
  }
  return false;
}

bool knpu_shm_free(knpu_shm_alloc_t *a, uint64_t offset, uint64_t len) {
  if (!a || len == 0u) {
    return false;
  }
  uint64_t alen = knpu_align_up_u64(len, a->align_bytes);
  if (alen == 0u || !knpu_range_within(offset, alen, a->total_size)) {
    return false;
  }
  uint64_t end = offset + alen;
  size_t pos = 0;
  while (pos < a->count && a->spans[pos].offset < offset) {
    pos++;
  }
  if (pos > 0u && a->spans[pos - 1u].offset + a->spans[pos - 1u].length > offset) {
    return false;
  }
  if (pos < a->count && end > a->spans[pos].offset) {
    return false;
  }

  bool merge_prev =
      (pos > 0u && a->spans[pos - 1u].offset + a->spans[pos - 1u].length == offset);
  bool merge_next = (pos < a->count && end == a->spans[pos].offset);

  if (merge_prev && merge_next) {
    a->spans[pos - 1u].length += alen + a->spans[pos].length;
    if (pos + 1u < a->count) {
      memmove(&a->spans[pos], &a->spans[pos + 1u],
              (a->count - pos - 1u) * sizeof(a->spans[0]));
    }
    a->count--;
    return true;
  }
  if (merge_prev) {
    a->spans[pos - 1u].length += alen;
    return true;
  }
  if (merge_next) {
    a->spans[pos].offset = offset;
    a->spans[pos].length += alen;
    return true;
  }
  if (!ensure_cap(a, a->count + 1u)) {
    return false;
  }
  if (pos < a->count) {
    memmove(&a->spans[pos + 1u], &a->spans[pos],
            (a->count - pos) * sizeof(a->spans[0]));
  }
  a->spans[pos].offset = offset;
  a->spans[pos].length = alen;
  a->count++;
  return true;
}

int knpu_create_shm_fd(const char *name, uint64_t size_bytes) {
  if (size_bytes == 0u || size_bytes > (uint64_t)INT64_MAX) {
    return -1;
  }
  int fd = -1;
#if defined(__linux__)
  fd = memfd_create(name ? name : "knpu-shm", MFD_CLOEXEC | MFD_ALLOW_SEALING);
#else
  (void)name;
  const char *tmp = getenv("TMPDIR");
  if (!tmp || !tmp[0]) {
    tmp = "/tmp";
  }
  char tmpl[256];
  int n = snprintf(tmpl, sizeof(tmpl), "%s/knpu-shm-XXXXXX", tmp);
  if (n <= 0 || (size_t)n >= sizeof(tmpl)) {
    return -1;
  }
  fd = mkstemp(tmpl);
  if (fd >= 0) {
    unlink(tmpl);
    (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
  }
#endif
  if (fd < 0) {
    return -1;
  }
  if (ftruncate(fd, (off_t)size_bytes) != 0) {
    close(fd);
    return -1;
  }
#if defined(__linux__) && defined(F_ADD_SEALS) && defined(F_SEAL_SHRINK)
  (void)fcntl(fd, F_ADD_SEALS, F_SEAL_SHRINK);
#endif
  return fd;
}

uint64_t knpu_now_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int send_all_fd(int sock, const void *buf, size_t len, int attach_fd) {
  const uint8_t *p = (const uint8_t *)buf;
  size_t sent = 0;
  bool fd_pending = (attach_fd >= 0);

  while (sent < len) {
    struct iovec iov;
    iov.iov_base = (void *)(p + sent);
    iov.iov_len = len - sent;

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;

    union {
      char buf[CMSG_SPACE(sizeof(int))];
      struct cmsghdr align;
    } cmsg_u;
    if (fd_pending) {
      memset(&cmsg_u, 0, sizeof(cmsg_u));
      msg.msg_control = cmsg_u.buf;
      msg.msg_controllen = sizeof(cmsg_u.buf);
      struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
      cm->cmsg_level = SOL_SOCKET;
      cm->cmsg_type = SCM_RIGHTS;
      cm->cmsg_len = CMSG_LEN(sizeof(int));
      memcpy(CMSG_DATA(cm), &attach_fd, sizeof(int));
    }

    int send_flags = 0;
#ifdef MSG_NOSIGNAL
    send_flags |= MSG_NOSIGNAL;
#endif
    ssize_t n;
    do {
      n = sendmsg(sock, &msg, send_flags);
    } while (n < 0 && errno == EINTR);
    if (n <= 0) {
      return -1;
    }
    sent += (size_t)n;
    fd_pending = false;
  }
  return 0;
}

static int recv_all_fd(int sock, void *buf, size_t len, int *out_fd) {
  uint8_t *p = (uint8_t *)buf;
  size_t got = 0;
  int received_fd = -1;

  while (got < len) {
    struct iovec iov;
    iov.iov_base = p + got;
    iov.iov_len = len - got;

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;

    union {
      char buf[CMSG_SPACE(sizeof(int) * 4u)];
      struct cmsghdr align;
    } cmsg_u;
    memset(&cmsg_u, 0, sizeof(cmsg_u));
    msg.msg_control = cmsg_u.buf;
    msg.msg_controllen = sizeof(cmsg_u.buf);

    int recv_flags = 0;
#ifdef MSG_CMSG_CLOEXEC
    recv_flags |= MSG_CMSG_CLOEXEC;
#endif
    ssize_t n;
    do {
      n = recvmsg(sock, &msg, recv_flags);
    } while (n < 0 && errno == EINTR);
    if (n <= 0) {
      if (received_fd >= 0) {
        close(received_fd);
      }
      return -1;
    }

    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm != NULL;
         cm = CMSG_NXTHDR(&msg, cm)) {
      if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS &&
          cm->cmsg_len >= CMSG_LEN(sizeof(int))) {
        size_t n_fds = (cm->cmsg_len - CMSG_LEN(0)) / sizeof(int);
        const uint8_t *data = (const uint8_t *)CMSG_DATA(cm);
        for (size_t k = 0; k < n_fds; k++) {
          int fd = -1;
          memcpy(&fd, data + k * sizeof(int), sizeof(int));
          if (fd < 0) {
            continue;
          }
#ifndef MSG_CMSG_CLOEXEC
          (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
#endif
          if (received_fd < 0 && out_fd != NULL) {
            received_fd = fd;
          } else {
            close(fd);
          }
        }
      }
    }
    got += (size_t)n;
  }
  if (out_fd) {
    *out_fd = received_fd;
  } else if (received_fd >= 0) {
    close(received_fd);
  }
  return 0;
}

int knpu_ipc_send(int fd, const void *hdr, uint32_t hdr_len,
                  const void *payload, uint32_t payload_len, int attach_fd) {
  struct knpu_ipc_frame frame;
  frame.hdr_len = hdr_len;
  frame.payload_len = payload_len;
  if (send_all_fd(fd, &frame, sizeof(frame), attach_fd) != 0) {
    return -1;
  }
  if (hdr_len > 0u && send_all_fd(fd, hdr, hdr_len, -1) != 0) {
    return -1;
  }
  if (payload_len > 0u && send_all_fd(fd, payload, payload_len, -1) != 0) {
    return -1;
  }
  return 0;
}

int knpu_ipc_recv(int fd, void *hdr_buf, uint32_t hdr_len,
                  void *payload_buf, uint32_t payload_cap,
                  uint32_t *out_payload_len, int *out_fd) {
  struct knpu_ipc_frame frame;
  int got_fd = -1;
  if (recv_all_fd(fd, &frame, sizeof(frame), &got_fd) != 0) {
    return -1;
  }
  if (frame.hdr_len != hdr_len || frame.payload_len > payload_cap) {
    if (got_fd >= 0) {
      close(got_fd);
    }
    return -1;
  }
  if (hdr_len > 0u && recv_all_fd(fd, hdr_buf, hdr_len, NULL) != 0) {
    if (got_fd >= 0) {
      close(got_fd);
    }
    return -1;
  }
  if (frame.payload_len > 0u &&
      recv_all_fd(fd, payload_buf, frame.payload_len, NULL) != 0) {
    if (got_fd >= 0) {
      close(got_fd);
    }
    return -1;
  }
  if (out_payload_len) {
    *out_payload_len = frame.payload_len;
  }
  if (out_fd) {
    *out_fd = got_fd;
  } else if (got_fd >= 0) {
    close(got_fd);
  }
  return 0;
}
