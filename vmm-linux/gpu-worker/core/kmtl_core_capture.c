/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#define _GNU_SOURCE

#include "kmtl_core_capture.h"
#include "kmtl_core_wire.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

bool kmtl_capture_open(kmtl_capture_writer_t *w, const char *path, uint64_t shm_bytes) {
  if (!w) return false;
  memset(w, 0, sizeof(*w));
  w->fd = -1;
  if (!path || path[0] == '\0') return false;

  int fd = open(path, O_WRONLY | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600);
  if (fd < 0) return false;

  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    close(fd);
    return false;
  }
  int fl = fcntl(fd, F_GETFL);
  if (fl >= 0) (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
  if (fchmod(fd, 0600) != 0 || !kmtl_ftruncate_retry(fd, 0)) {
    close(fd);
    return false;
  }

  uint64_t now = kmtl_monotonic_ns();
  kmtl_cap_file_hdr_t hdr = {
      .magic = KMTLCAP_MAGIC,
      .version = KMTLCAP_VERSION,
      .flags = 0u,
      .reserved = 0u,
      .shm_bytes = shm_bytes,
      .start_ns = now,
  };
  if (!kmtl_write_full(fd, &hdr, sizeof(hdr))) {
    close(fd);
    return false;
  }

  w->fd = fd;
  w->start_ns = now;
  w->next_seq = 1ULL;
  w->records_written = 0ULL;
  w->bytes_written = sizeof(hdr);
  w->error = false;
  return true;
}

bool kmtl_capture_open_from_env(kmtl_capture_writer_t *w, uint64_t shm_bytes) {
  if (!w) return false;
  memset(w, 0, sizeof(*w));
  w->fd = -1;
  const char *path = getenv("KIDO_KMTL_CAPTURE");
  if (!path || path[0] == '\0') return false;
  return kmtl_capture_open(w, path, shm_bytes);
}

void kmtl_capture_close(kmtl_capture_writer_t *w) {
  if (!w) return;
  if (w->fd >= 0) {
    close(w->fd);
    w->fd = -1;
  }
}

bool kmtl_capture_write_rpc(kmtl_capture_writer_t *w,
                            uint8_t frame_kind,
                            const struct kmtl_req_hdr *req,
                            const void *in_buf,
                            uint32_t in_len,
                            uint32_t out_cap) {
  if (!kmtl_capture_is_active(w) || !req) return false;
  if (in_len > 0u && !in_buf) return false;
  if ((uint64_t)sizeof(kmtl_cap_rpc_hdr_t) + (uint64_t)in_len > KMTLCAP_MAX_REC_BYTES) {
    w->error = true;
    return false;
  }

  uint64_t now = kmtl_monotonic_ns();
  kmtl_cap_rpc_hdr_t rpch;
  memset(&rpch, 0, sizeof(rpch));
  rpch.frame_kind = frame_kind;
  rpch.out_cap = out_cap;
  rpch.rel_ns = (now >= w->start_ns) ? (now - w->start_ns) : 0ULL;
  rpch.req = *req;

  uint32_t payload_len = (uint32_t)sizeof(rpch) + in_len;
  kmtl_cap_rec_hdr_t rh = {
      .rec_type = KMTLCAP_REC_RPC,
      .payload_len = payload_len,
      .seq = w->next_seq++,
  };
  if (!kmtl_write_full(w->fd, &rh, sizeof(rh)) ||
      !kmtl_write_full(w->fd, &rpch, sizeof(rpch)) ||
      (in_len > 0u && !kmtl_write_full(w->fd, in_buf, (size_t)in_len))) {
    w->error = true;
    return false;
  }
  w->records_written++;
  w->bytes_written += (uint64_t)sizeof(rh) + (uint64_t)payload_len;
  return true;
}

bool kmtl_capture_write_shm(kmtl_capture_writer_t *w,
                            uint64_t shm_offset,
                            const void *data,
                            uint64_t data_len) {
  if (!kmtl_capture_is_active(w)) return false;
  if (data_len == 0ULL) return true;
  if (!data) return false;

  const uint64_t max_chunk = (uint64_t)KMTLCAP_MAX_REC_BYTES - (uint64_t)sizeof(kmtl_cap_shm_write_hdr_t);
  const uint8_t *p = (const uint8_t *)data;
  uint64_t done = 0ULL;
  while (done < data_len) {
    uint64_t chunk = data_len - done;
    if (chunk > max_chunk) chunk = max_chunk;
    kmtl_cap_shm_write_hdr_t sh = {
        .shm_offset = shm_offset + done,
        .data_len = chunk,
    };
    uint32_t payload_len = (uint32_t)(sizeof(sh) + chunk);
    kmtl_cap_rec_hdr_t rh = {
        .rec_type = KMTLCAP_REC_SHM_WRITE,
        .payload_len = payload_len,
        .seq = w->next_seq++,
    };
    if (!kmtl_write_full(w->fd, &rh, sizeof(rh)) ||
        !kmtl_write_full(w->fd, &sh, sizeof(sh)) ||
        !kmtl_write_full(w->fd, p + done, (size_t)chunk)) {
      w->error = true;
      return false;
    }
    w->records_written++;
    w->bytes_written += (uint64_t)sizeof(rh) + (uint64_t)payload_len;
    done += chunk;
  }
  return true;
}

bool kmtl_capture_write_expect_resp(kmtl_capture_writer_t *w,
                                    const struct kmtl_resp_hdr *resp) {
  if (!kmtl_capture_is_active(w) || !resp) return false;
  kmtl_cap_expect_resp_t er = {
      .status = resp->status,
      .extra_len = resp->extra_len,
      .handle = resp->handle,
      .arg0 = resp->arg0,
      .arg1 = resp->arg1,
  };
  kmtl_cap_rec_hdr_t rh = {
      .rec_type = KMTLCAP_REC_EXPECT_RESP,
      .payload_len = (uint32_t)sizeof(er),
      .seq = w->next_seq++,
  };
  if (!kmtl_write_full(w->fd, &rh, sizeof(rh)) ||
      !kmtl_write_full(w->fd, &er, sizeof(er))) {
    w->error = true;
    return false;
  }
  w->records_written++;
  w->bytes_written += (uint64_t)sizeof(rh) + (uint64_t)sizeof(er);
  return true;
}

bool kmtl_capture_reader_open(kmtl_capture_reader_t *r, const char *path) {
  if (!r) return false;
  memset(r, 0, sizeof(*r));
  r->fd = -1;
  if (!path || path[0] == '\0') return false;

  int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) return false;

  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    close(fd);
    return false;
  }

  kmtl_cap_file_hdr_t hdr;
  if (!kmtl_read_full(fd, &hdr, sizeof(hdr))) {
    close(fd);
    return false;
  }
  if (hdr.magic != KMTLCAP_MAGIC || hdr.version != KMTLCAP_VERSION) {
    close(fd);
    return false;
  }

  r->fd = fd;
  r->hdr = hdr;
  return true;
}

bool kmtl_capture_reader_next(kmtl_capture_reader_t *r, kmtl_capture_record_t *out) {
  if (!r || !out || r->fd < 0 || r->eof || r->error) return false;
  memset(out, 0, sizeof(*out));

  kmtl_cap_rec_hdr_t rh;
  uint8_t *rp = (uint8_t *)&rh;
  size_t done = 0u;
  while (done < sizeof(rh)) {
    ssize_t n = read(r->fd, rp + done, sizeof(rh) - done);
    if (n < 0) {
      if (errno == EINTR) continue;
      r->error = true;
      return false;
    }
    if (n == 0) {
      if (done == 0u) {
        r->eof = true;
        return false;
      }
      r->error = true;
      return false;
    }
    done += (size_t)n;
  }

  if (rh.payload_len > KMTLCAP_MAX_REC_BYTES || rh.seq != r->records_read + 1ULL) {
    r->error = true;
    return false;
  }

  out->rec_type = rh.rec_type;
  out->seq = rh.seq;

  if (rh.rec_type == KMTLCAP_REC_RPC) {
    if (rh.payload_len < sizeof(kmtl_cap_rpc_hdr_t)) {
      r->error = true;
      return false;
    }
    if (!kmtl_read_full(r->fd, &out->rpc, sizeof(out->rpc))) {
      r->error = true;
      return false;
    }
    size_t rem = (size_t)rh.payload_len - sizeof(out->rpc);
    if (rem > 0u) {
      out->payload = (uint8_t *)malloc(rem);
      if (!out->payload) {
        r->error = true;
        return false;
      }
      if (!kmtl_read_full(r->fd, out->payload, rem)) {
        free(out->payload);
        out->payload = NULL;
        r->error = true;
        return false;
      }
      out->payload_len = rem;
    }
  } else if (rh.rec_type == KMTLCAP_REC_SHM_WRITE) {
    if (rh.payload_len < sizeof(kmtl_cap_shm_write_hdr_t)) {
      r->error = true;
      return false;
    }
    if (!kmtl_read_full(r->fd, &out->shm_write, sizeof(out->shm_write))) {
      r->error = true;
      return false;
    }
    size_t rem = (size_t)rh.payload_len - sizeof(out->shm_write);
    if (out->shm_write.data_len != (uint64_t)rem) {
      r->error = true;
      return false;
    }
    if (rem > 0u) {
      out->payload = (uint8_t *)malloc(rem);
      if (!out->payload) {
        r->error = true;
        return false;
      }
      if (!kmtl_read_full(r->fd, out->payload, rem)) {
        free(out->payload);
        out->payload = NULL;
        r->error = true;
        return false;
      }
      out->payload_len = rem;
    }
  } else if (rh.rec_type == KMTLCAP_REC_EXPECT_RESP) {
    if (rh.payload_len != sizeof(kmtl_cap_expect_resp_t)) {
      r->error = true;
      return false;
    }
    if (!kmtl_read_full(r->fd, &out->expect_resp, sizeof(out->expect_resp))) {
      r->error = true;
      return false;
    }
  } else {
    r->error = true;
    return false;
  }

  r->records_read++;
  return true;
}

void kmtl_capture_record_free(kmtl_capture_record_t *rec) {
  if (!rec) return;
  free(rec->payload);
  rec->payload = NULL;
  rec->payload_len = 0u;
}

void kmtl_capture_reader_close(kmtl_capture_reader_t *r) {
  if (!r) return;
  if (r->fd >= 0) {
    close(r->fd);
    r->fd = -1;
  }
}
