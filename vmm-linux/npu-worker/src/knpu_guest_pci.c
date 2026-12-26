/*
 * Copyright (c) 2026 The kido and Hikari Linux contributors
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Linux guest userspace VirtIO 1.0 Modern PCI + BAR4 zero-copy client and
 * benchmark harness for VirtioNPU (PCI 1af4:1091, class 0x120000).
 *
 * Runs inside a Linux KVM microVM without requiring an out-of-tree guest kernel
 * module: discovers PCI 1af4:1091 via sysfs, mmaps BAR0 (VirtIO registers) and
 * BAR4 (zero-copy SHM aperture backed by host memfd/udmabuf), translates locked
 * single-page VirtQueue rings via /proc/self/pagemap, and executes real NPU
 * models (.hef or CPU_SIM) + negative security/error checks end-to-end.
 */
#if defined(__linux__)

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "knpu_proto.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* VirtIO 1.0 Modern PCI capability types and common config offsets. */
#define PCI_CAP_ID_VNDR          0x09u
#define VIRTIO_CAP_COMMON_CFG    1u
#define VIRTIO_CAP_NOTIFY_CFG    2u
#define VIRTIO_CAP_ISR_CFG       3u
#define VIRTIO_CAP_DEVICE_CFG    4u

#define VIRTIO_STATUS_ACK        1u
#define VIRTIO_STATUS_DRIVER     2u
#define VIRTIO_STATUS_DRIVER_OK  4u
#define VIRTIO_STATUS_FEAT_OK    8u

#define VRING_DESC_F_NEXT        1u
#define VRING_DESC_F_WRITE       2u

#define VQ_SIZE                  64u

struct vring_desc {
  uint64_t addr;
  uint32_t len;
  uint16_t flags;
  uint16_t next;
};

struct vring_avail {
  uint16_t flags;
  uint16_t idx;
  uint16_t ring[VQ_SIZE];
  uint16_t used_event;
};

struct vring_used_elem {
  uint32_t id;
  uint32_t len;
};

struct vring_used {
  uint16_t flags;
  uint16_t idx;
  struct vring_used_elem ring[VQ_SIZE];
  uint16_t avail_event;
};

typedef struct {
  volatile uint8_t *bar0;
  size_t bar0_len;
  uint8_t *bar4;
  size_t bar4_len;
  uint32_t common_off;
  uint32_t notify_off;
  uint32_t notify_mult;
  uint32_t isr_off;
  uint32_t dev_off;
  uint16_t queue_notify_off;

  uint8_t *vq_page;
  uint64_t vq_gpa;
  struct vring_desc *desc;
  struct vring_avail *avail;
  struct vring_used *used;
  uint16_t last_used;

  uint8_t *req_page;
  uint64_t req_gpa;
  uint8_t *resp_page;
  uint64_t resp_gpa;
  size_t page_size;
} guest_npu_dev_t;

static uint64_t now_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static uint64_t fnv1a_64(const uint8_t *data, size_t len) {
  uint64_t h = 14695981039346656037ULL;
  for (size_t i = 0; i < len; i++) {
    h ^= (uint64_t)data[i];
    h *= 1099511628211ULL;
  }
  return h;
}

static uint64_t combine_hash(uint64_t acc, uint64_t h) {
  return acc ^ (h + 0x9e3779b97f4a7c15ULL + (acc << 6) + (acc >> 2));
}

static void fill_deterministic_input(uint8_t *buf, size_t len, uint32_t seed) {
  uint32_t x = 0x12345678u ^ (seed * 2654435761u);
  for (size_t i = 0; i < len; i++) {
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    buf[i] = (uint8_t)(x & 0xffu);
  }
}

static int cmp_u64(const void *a, const void *b) {
  uint64_t x = *(const uint64_t *)a;
  uint64_t y = *(const uint64_t *)b;
  return (x > y) - (x < y);
}

static inline uint8_t mmio_r8(volatile uint8_t *base, uint32_t off) {
  return *(volatile uint8_t *)(base + off);
}

static inline uint16_t mmio_r16(volatile uint8_t *base, uint32_t off) {
  return *(volatile uint16_t *)(base + off);
}

static inline uint32_t mmio_r32(volatile uint8_t *base, uint32_t off) {
  return *(volatile uint32_t *)(base + off);
}

static inline void mmio_w8(volatile uint8_t *base, uint32_t off, uint8_t v) {
  *(volatile uint8_t *)(base + off) = v;
}

static inline void mmio_w16(volatile uint8_t *base, uint32_t off, uint16_t v) {
  *(volatile uint16_t *)(base + off) = v;
}

static inline void mmio_w32(volatile uint8_t *base, uint32_t off, uint32_t v) {
  *(volatile uint32_t *)(base + off) = v;
}

static inline void mmio_w64(volatile uint8_t *base, uint32_t off, uint64_t v) {
  mmio_w32(base, off, (uint32_t)(v & 0xffffffffu));
  mmio_w32(base, off + 4u, (uint32_t)(v >> 32));
}

static int va_to_gpa(const void *va, size_t page_size, uint64_t *out_gpa) {
  int fd = open("/proc/self/pagemap", O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    perror("open /proc/self/pagemap");
    return -1;
  }
  uint64_t vpn = ((uintptr_t)va) / page_size;
  uint64_t entry = 0u;
  ssize_t n = pread(fd, &entry, sizeof(entry), (off_t)(vpn * sizeof(entry)));
  close(fd);
  if (n != (ssize_t)sizeof(entry)) {
    fprintf(stderr, "pagemap pread failed (n=%zd, errno=%d)\n", n, errno);
    return -1;
  }
  if ((entry & (1ULL << 63)) == 0u) {
    fprintf(stderr, "pagemap page not present (entry=0x%" PRIx64 ")\n", entry);
    return -1;
  }
  uint64_t pfn = entry & ((1ULL << 55) - 1ULL);
  if (pfn == 0u) {
    fprintf(stderr, "pagemap PFN=0 (requires CAP_SYS_ADMIN / root)\n");
    return -1;
  }
  *out_gpa = pfn * page_size + (((uintptr_t)va) % page_size);
  return 0;
}

static uint8_t *alloc_locked_page(size_t page_size, uint64_t *out_gpa) {
  void *p = mmap(NULL, page_size, PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (p == MAP_FAILED) {
    return NULL;
  }
  memset(p, 0, page_size);
  if (mlock(p, page_size) != 0) {
    perror("mlock");
    munmap(p, page_size);
    return NULL;
  }
  if (va_to_gpa(p, page_size, out_gpa) != 0) {
    munmap(p, page_size);
    return NULL;
  }
  return (uint8_t *)p;
}

static bool read_hex_file(const char *path, uint32_t *out) {
  FILE *fp = fopen(path, "r");
  if (!fp) {
    return false;
  }
  unsigned int v = 0;
  bool ok = (fscanf(fp, "%x", &v) == 1);
  fclose(fp);
  if (ok) {
    *out = (uint32_t)v;
  }
  return ok;
}

static int find_virtionpu_pci(char *out_bdf, size_t cap) {
  DIR *d = opendir("/sys/bus/pci/devices");
  if (!d) {
    perror("opendir /sys/bus/pci/devices");
    return -1;
  }
  struct dirent *de;
  while ((de = readdir(d)) != NULL) {
    if (de->d_name[0] == '.') {
      continue;
    }
    if (strlen(de->d_name) >= cap) {
      continue;
    }
    char vp[320], dp[320];
    snprintf(vp, sizeof(vp), "/sys/bus/pci/devices/%.63s/vendor", de->d_name);
    snprintf(dp, sizeof(dp), "/sys/bus/pci/devices/%.63s/device", de->d_name);
    uint32_t vend = 0u, dev = 0u;
    if (read_hex_file(vp, &vend) && read_hex_file(dp, &dev) &&
        vend == KNPU_PCI_VENDOR_ID && dev == KNPU_PCI_DEVICE_ID) {
      snprintf(out_bdf, cap, "%.63s", de->d_name);
      closedir(d);
      return 0;
    }
  }
  closedir(d);
  return -1;
}

static int guest_npu_open(guest_npu_dev_t *g, const char *bdf) {
  memset(g, 0, sizeof(*g));
  long pg = sysconf(_SC_PAGESIZE);
  g->page_size = (pg > 0) ? (size_t)pg : 4096u;

  char path[256];
  snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/enable", bdf);
  int efd = open(path, O_WRONLY | O_CLOEXEC);
  if (efd >= 0) {
    (void)write(efd, "1\n", 2);
    close(efd);
  }

  snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/config", bdf);
  int cfd = open(path, O_RDWR | O_CLOEXEC);
  if (cfd < 0) {
    perror("open pci config");
    return -1;
  }
  uint8_t cfg[256];
  if (pread(cfd, cfg, sizeof(cfg), 0) != (ssize_t)sizeof(cfg)) {
    perror("pread pci config");
    close(cfd);
    return -1;
  }
  /* Enable MEM (bit 1) + BUS_MASTER (bit 2) + INTx disable (bit 10) for poll mode. */
  uint16_t cmd = 0x0406u;
  if (pwrite(cfd, &cmd, sizeof(cmd), 0x04) != (ssize_t)sizeof(cmd)) {
    perror("pwrite pci command");
    close(cfd);
    return -1;
  }
  close(cfd);

  /* Walk PCI capability list to discover VirtIO 1.0 BAR0 regions. */
  uint8_t cap_ptr = cfg[0x34];
  bool got_common = false, got_notify = false, got_dev = false;
  for (int hops = 0; hops < 32 && cap_ptr >= 0x40 && cap_ptr <= 0xec; hops++) {
    uint8_t id = cfg[cap_ptr];
    uint8_t next = cfg[cap_ptr + 1u];
    uint8_t len = cfg[cap_ptr + 2u];
    if (id == PCI_CAP_ID_VNDR && len >= 16u) {
      uint8_t cfg_type = cfg[cap_ptr + 3u];
      uint32_t bar_off = 0u;
      memcpy(&bar_off, &cfg[cap_ptr + 8u], 4u);
      if (cfg_type == VIRTIO_CAP_COMMON_CFG) {
        g->common_off = bar_off;
        got_common = true;
      } else if (cfg_type == VIRTIO_CAP_NOTIFY_CFG && len >= 20u) {
        g->notify_off = bar_off;
        memcpy(&g->notify_mult, &cfg[cap_ptr + 16u], 4u);
        got_notify = true;
      } else if (cfg_type == VIRTIO_CAP_ISR_CFG) {
        g->isr_off = bar_off;
      } else if (cfg_type == VIRTIO_CAP_DEVICE_CFG) {
        g->dev_off = bar_off;
        got_dev = true;
      }
    }
    cap_ptr = next;
  }
  if (!got_common || !got_notify || !got_dev) {
    fprintf(stderr, "missing VirtIO 1.0 PCI capabilities on %s\n", bdf);
    return -1;
  }

  snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/resource0", bdf);
  int r0 = open(path, O_RDWR | O_SYNC | O_CLOEXEC);
  if (r0 < 0) {
    perror("open resource0");
    return -1;
  }
  struct stat st0;
  if (fstat(r0, &st0) != 0 || st0.st_size < 0x4000) {
    close(r0);
    return -1;
  }
  g->bar0_len = (size_t)st0.st_size;
  void *m0 = mmap(NULL, g->bar0_len, PROT_READ | PROT_WRITE, MAP_SHARED, r0, 0);
  close(r0);
  if (m0 == MAP_FAILED) {
    perror("mmap resource0");
    return -1;
  }
  g->bar0 = (volatile uint8_t *)m0;

  /* Prefer write-combining (Normal-NC) mapping on prefetchable 64-bit BAR4 so
   * ARM64 memcpy/fread/atomics never trigger Device-nGnRE alignment SIGBUS. */
  snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/resource4_wc", bdf);
  int r4 = open(path, O_RDWR | O_CLOEXEC);
  if (r4 < 0) {
    snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/resource4", bdf);
    r4 = open(path, O_RDWR | O_CLOEXEC);
  }
  if (r4 < 0) {
    perror("open resource4 (BAR4 SHM)");
    return -1;
  }
  struct stat st4;
  if (fstat(r4, &st4) != 0 || st4.st_size <= 0) {
    close(r4);
    return -1;
  }
  g->bar4_len = (size_t)st4.st_size;
  void *m4 = mmap(NULL, g->bar4_len, PROT_READ | PROT_WRITE, MAP_SHARED, r4, 0);
  close(r4);
  if (m4 == MAP_FAILED) {
    perror("mmap resource4 (BAR4 SHM)");
    return -1;
  }
  g->bar4 = (uint8_t *)m4;

  /* Allocate locked single-page VirtQueue rings + scratch req/resp pages. */
  g->vq_page = alloc_locked_page(g->page_size, &g->vq_gpa);
  g->req_page = alloc_locked_page(g->page_size, &g->req_gpa);
  g->resp_page = alloc_locked_page(g->page_size, &g->resp_gpa);
  if (!g->vq_page || !g->req_page || !g->resp_page) {
    return -1;
  }
  /* Pack desc (0x000, 1024B), avail (0x400, 136B), used (0x800, 520B) in 4 KiB. */
  g->desc = (struct vring_desc *)(g->vq_page + 0x000u);
  g->avail = (struct vring_avail *)(g->vq_page + 0x400u);
  g->used = (struct vring_used *)(g->vq_page + 0x800u);
  g->last_used = 0u;

  /* Standard VirtIO 1.0 Modern initialization sequence. */
  uint32_t c = g->common_off;
  mmio_w8(g->bar0, c + 0x14u, 0u); /* Reset */
  __sync_synchronize();
  mmio_w8(g->bar0, c + 0x14u, VIRTIO_STATUS_ACK);
  mmio_w8(g->bar0, c + 0x14u, VIRTIO_STATUS_ACK | VIRTIO_STATUS_DRIVER);

  /* Negotiate VIRTIO_F_VERSION_1 (bit 32). */
  mmio_w32(g->bar0, c + 0x00u, 1u);
  uint32_t dev_f_hi = mmio_r32(g->bar0, c + 0x04u);
  if ((dev_f_hi & 1u) == 0u) {
    fprintf(stderr, "device did not offer VIRTIO_F_VERSION_1\n");
    return -1;
  }
  mmio_w32(g->bar0, c + 0x08u, 0u);
  mmio_w32(g->bar0, c + 0x0cu, 0u);
  mmio_w32(g->bar0, c + 0x08u, 1u);
  mmio_w32(g->bar0, c + 0x0cu, 1u);
  mmio_w8(g->bar0, c + 0x14u,
          VIRTIO_STATUS_ACK | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEAT_OK);
  if ((mmio_r8(g->bar0, c + 0x14u) & VIRTIO_STATUS_FEAT_OK) == 0u) {
    fprintf(stderr, "FEATURES_OK rejected by device\n");
    return -1;
  }

  /* Configure VQ0. */
  mmio_w16(g->bar0, c + 0x16u, 0u);
  mmio_w16(g->bar0, c + 0x18u, VQ_SIZE);
  g->queue_notify_off = mmio_r16(g->bar0, c + 0x1eu);
  mmio_w64(g->bar0, c + 0x20u, g->vq_gpa + 0x000u);
  mmio_w64(g->bar0, c + 0x28u, g->vq_gpa + 0x400u);
  mmio_w64(g->bar0, c + 0x30u, g->vq_gpa + 0x800u);
  mmio_w16(g->bar0, c + 0x1cu, 1u); /* queue_enable */

  mmio_w8(g->bar0, c + 0x14u,
          VIRTIO_STATUS_ACK | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEAT_OK |
              VIRTIO_STATUS_DRIVER_OK);
  __sync_synchronize();
  return 0;
}

static void guest_npu_close(guest_npu_dev_t *g) {
  if (g->bar0) {
    mmio_w8(g->bar0, g->common_off + 0x14u, 0u); /* Clean VirtIO reset */
    munmap((void *)g->bar0, g->bar0_len);
  }
  if (g->bar4) {
    munmap(g->bar4, g->bar4_len);
  }
  if (g->vq_page) {
    munmap(g->vq_page, g->page_size);
  }
  if (g->req_page) {
    munmap(g->req_page, g->page_size);
  }
  if (g->resp_page) {
    munmap(g->resp_page, g->page_size);
  }
}

static void guest_npu_read_cfg(guest_npu_dev_t *g, struct knpu_dev_cfg *out) {
  uint8_t *dst = (uint8_t *)out;
  for (size_t i = 0; i < sizeof(*out); i++) {
    dst[i] = mmio_r8(g->bar0, g->dev_off + (uint32_t)i);
  }
}

static int guest_npu_rpc_raw(guest_npu_dev_t *g, const void *req_bytes,
                             uint32_t req_len, struct knpu_resp_hdr *resp,
                             void *out_buf, uint32_t out_cap) {
  if (req_len > g->page_size || sizeof(*resp) + out_cap > g->page_size) {
    return -1;
  }
  memcpy(g->req_page, req_bytes, req_len);
  memset(g->resp_page, 0, sizeof(*resp) + out_cap);

  g->desc[0].addr = g->req_gpa;
  g->desc[0].len = req_len;
  g->desc[0].flags = VRING_DESC_F_NEXT;
  g->desc[0].next = 1u;

  g->desc[1].addr = g->resp_gpa;
  g->desc[1].len = (uint32_t)(sizeof(*resp) + out_cap);
  g->desc[1].flags = VRING_DESC_F_WRITE;
  g->desc[1].next = 0u;

  uint16_t aidx = g->avail->idx;
  g->avail->ring[aidx % VQ_SIZE] = 0u;
  __atomic_store_n(&g->avail->idx, (uint16_t)(aidx + 1u), __ATOMIC_RELEASE);
  __sync_synchronize();

  /* Ring VQ0 doorbell. */
  mmio_w16(g->bar0, g->notify_off + (uint32_t)g->queue_notify_off * g->notify_mult,
           0u);

  /* Poll used ring for completion. */
  uint64_t deadline = now_ns() + 30ULL * 1000000000ULL;
  while (__atomic_load_n(&g->used->idx, __ATOMIC_ACQUIRE) == g->last_used) {
    if (now_ns() > deadline) {
      fprintf(stderr, "VirtioNPU VQ0 timeout\n");
      return -1;
    }
  }
  g->last_used++;

  memcpy(resp, g->resp_page, sizeof(*resp));
  if (out_buf && out_cap > 0u && resp->extra_len > 0u) {
    uint32_t copy = (resp->extra_len < out_cap) ? resp->extra_len : out_cap;
    memcpy(out_buf, g->resp_page + sizeof(*resp), copy);
  }
  return 0;
}

static int guest_npu_rpc(guest_npu_dev_t *g, uint32_t cid, uint32_t opcode,
                         uint64_t handle, uint64_t arg0, uint64_t arg1,
                         const void *in_buf, uint32_t in_len,
                         struct knpu_resp_hdr *resp, void *out_buf,
                         uint32_t out_cap) {
  uint8_t buf[4096];
  if (sizeof(struct knpu_req_hdr) + in_len > sizeof(buf)) {
    return -1;
  }
  struct knpu_req_hdr req;
  memset(&req, 0, sizeof(req));
  req.magic = KNPU_MAGIC;
  req.version = KNPU_PROTO_VERSION;
  req.opcode = opcode;
  req.client_id = cid;
  req.handle = handle;
  req.arg0 = arg0;
  req.arg1 = arg1;
  memcpy(buf, &req, sizeof(req));
  if (in_len > 0u && in_buf != NULL) {
    memcpy(buf + sizeof(req), in_buf, in_len);
  }
  return guest_npu_rpc_raw(g, buf, (uint32_t)(sizeof(req) + in_len), resp,
                           out_buf, out_cap);
}

static int run_negative_tests(guest_npu_dev_t *g, uint32_t cid,
                              uint64_t shm_bytes) {
  struct knpu_resp_hdr resp;

  /* 1. Invalid magic -> KNPU_ERR_INVAL */
  struct knpu_req_hdr bad_req;
  memset(&bad_req, 0, sizeof(bad_req));
  bad_req.magic = 0xDEADBEEFu;
  bad_req.version = KNPU_PROTO_VERSION;
  bad_req.opcode = KNPU_OP_QUERY_CAPS;
  if (guest_npu_rpc_raw(g, &bad_req, sizeof(bad_req), &resp, NULL, 0u) != 0 ||
      resp.status != KNPU_ERR_INVAL) {
    fprintf(stderr, "NEG FAIL: bad magic got status=%d\n", resp.status);
    return 1;
  }

  /* 2. Invalid model handle -> KNPU_ERR_HANDLE */
  uint8_t infer_buf[sizeof(struct knpu_infer_req) + 2u * sizeof(uint64_t)];
  memset(infer_buf, 0, sizeof(infer_buf));
  struct knpu_infer_req ireq = {.num_inputs = 1u, .num_outputs = 1u, .batch_size = 1u};
  memcpy(infer_buf, &ireq, sizeof(ireq));
  if (guest_npu_rpc(g, cid, KNPU_OP_INFER, 0xCAFEBABEu, 0u, 0u, infer_buf,
                    sizeof(infer_buf), &resp, NULL, 0u) != 0 ||
      resp.status != KNPU_ERR_HANDLE) {
    fprintf(stderr, "NEG FAIL: bad handle got status=%d\n", resp.status);
    return 1;
  }

  /* 3. OOB SHM offset on LOAD_MODEL -> KNPU_ERR_INVAL */
  struct knpu_load_model_req oob_lreq = {
      .model_fmt = KNPU_FMT_HAILO_HEF,
      .flags = KNPU_LOAD_FROM_SHM,
      .shm_offset = shm_bytes - 16u,
      .byte_size = 4096u,
  };
  if (guest_npu_rpc(g, cid, KNPU_OP_LOAD_MODEL, 0u, 0u, 0u, &oob_lreq,
                    sizeof(oob_lreq), &resp, NULL, 0u) != 0 ||
      resp.status != KNPU_ERR_INVAL) {
    fprintf(stderr, "NEG FAIL: OOB shm offset got status=%d\n", resp.status);
    return 1;
  }

  /* 4. Completion page 0 overlap on LOAD_MODEL -> KNPU_ERR_INVAL */
  struct knpu_load_model_req pg0_lreq = {
      .model_fmt = KNPU_FMT_HAILO_HEF,
      .flags = KNPU_LOAD_FROM_SHM,
      .shm_offset = 0u,
      .byte_size = 64u,
  };
  if (guest_npu_rpc(g, cid, KNPU_OP_LOAD_MODEL, 0u, 0u, 0u, &pg0_lreq,
                    sizeof(pg0_lreq), &resp, NULL, 0u) != 0 ||
      resp.status != KNPU_ERR_INVAL) {
    fprintf(stderr, "NEG FAIL: page0 overlap got status=%d\n", resp.status);
    return 1;
  }

  /* 5. Unsupported model format (ONNX) -> KNPU_ERR_FORMAT */
  uint8_t bad_fmt_buf[sizeof(struct knpu_load_model_req) + 8u];
  struct knpu_load_model_req fmt_lreq = {
      .model_fmt = KNPU_FMT_ONNX,
      .flags = KNPU_LOAD_INLINE,
      .byte_size = 8u,
  };
  memcpy(bad_fmt_buf, &fmt_lreq, sizeof(fmt_lreq));
  memset(bad_fmt_buf + sizeof(fmt_lreq), 0x41, 8u);
  if (guest_npu_rpc(g, cid, KNPU_OP_LOAD_MODEL, 0u, 0u, 0u, bad_fmt_buf,
                    sizeof(bad_fmt_buf), &resp, NULL, 0u) != 0 ||
      resp.status != KNPU_ERR_FORMAT) {
    fprintf(stderr, "NEG FAIL: bad format got status=%d\n", resp.status);
    return 1;
  }

  /* 6. Guest attempting DMABUF flag over VQ0 -> KNPU_ERR_INVAL */
  struct knpu_tensor_desc bad_td = {
      .byte_size = 4096u,
      .dtype = KNPU_DTYPE_UINT8,
      .flags = KNPU_TBUF_DMABUF,
  };
  if (guest_npu_rpc(g, cid, KNPU_OP_ALLOC_TENSOR, 0u, 0u, 0u, &bad_td,
                    sizeof(bad_td), &resp, NULL, 0u) != 0 ||
      resp.status != KNPU_ERR_INVAL) {
    fprintf(stderr, "NEG FAIL: guest dmabuf flag got status=%d\n", resp.status);
    return 1;
  }

  printf("NEGATIVE_TESTS: 6/6 PASS (bad_magic, bad_handle, oob_shm, page0, bad_fmt, guest_dmabuf)\n");
  return 0;
}

static int run_hef_benchmark(guest_npu_dev_t *g, uint32_t cid,
                             const char *model_path, uint32_t warmup,
                             uint32_t iters, uint32_t pipe_depth,
                             bool dma_pin, bool has_expect,
                             uint64_t expect_hash) {
  struct stat st;
  if (stat(model_path, &st) != 0 || st.st_size <= 0) {
    perror("stat model");
    return 1;
  }

  struct knpu_resp_hdr resp;
  struct knpu_tensor_desc mdesc;
  memset(&mdesc, 0, sizeof(mdesc));
  mdesc.byte_size = (uint64_t)st.st_size;
  mdesc.dtype = KNPU_DTYPE_RAW;
  mdesc.layout = KNPU_LAY_LINEAR;
  struct knpu_tensor_desc mdesc_out;
  if (guest_npu_rpc(g, cid, KNPU_OP_ALLOC_TENSOR, 0u, 0u, 0u, &mdesc,
                    sizeof(mdesc), &resp, &mdesc_out, sizeof(mdesc_out)) != 0 ||
      resp.status != KNPU_OK) {
    fprintf(stderr, "ALLOC_TENSOR(model) failed (%d)\n", resp.status);
    return 1;
  }
  uint64_t m_stage_h = resp.handle;

  FILE *fp = fopen(model_path, "rb");
  if (!fp) {
    perror("fopen model");
    return 1;
  }
  size_t nr = fread(g->bar4 + mdesc_out.shm_offset, 1, (size_t)st.st_size, fp);
  fclose(fp);
  if (nr != (size_t)st.st_size) {
    fprintf(stderr, "short model read\n");
    return 1;
  }

  uint64_t load_t0 = now_ns();
  struct knpu_load_model_req lreq = {
      .model_fmt = KNPU_FMT_HAILO_HEF,
      .flags = KNPU_LOAD_FROM_SHM,
      .shm_offset = mdesc_out.shm_offset,
      .byte_size = (uint64_t)st.st_size,
  };
  struct knpu_model_info minfo;
  if (guest_npu_rpc(g, cid, KNPU_OP_LOAD_MODEL, 0u, 0u, 0u, &lreq, sizeof(lreq),
                    &resp, &minfo, sizeof(minfo)) != 0 ||
      resp.status != KNPU_OK) {
    fprintf(stderr, "LOAD_MODEL failed (%d)\n", resp.status);
    return 1;
  }
  uint64_t model_h = resp.handle;
  double load_ms = (double)(now_ns() - load_t0) / 1e6;
  (void)guest_npu_rpc(g, cid, KNPU_OP_FREE_TENSOR, m_stage_h, 0u, 0u, NULL, 0u,
                      &resp, NULL, 0u);

  printf("MODEL: \"%s\" bytes=%llu in=%u out=%u ctx=%u load_ms=%.3f\n",
         minfo.name, (unsigned long long)minfo.model_bytes, minfo.num_inputs,
         minfo.num_outputs, minfo.num_contexts, load_ms);

  struct knpu_tensor_spec specs[KNPU_MAX_MODEL_IO * 2u];
  uint32_t want_specs = minfo.num_inputs + minfo.num_outputs;
  uint32_t spec_bytes = want_specs * (uint32_t)sizeof(struct knpu_tensor_spec);
  if (want_specs == 0u || want_specs > KNPU_MAX_MODEL_IO * 2u ||
      spec_bytes > sizeof(specs)) {
    fprintf(stderr, "invalid IO spec count %u\n", want_specs);
    return 1;
  }
  if (guest_npu_rpc(g, cid, KNPU_OP_GET_MODEL_IO, model_h, 0u, 0u, NULL, 0u,
                    &resp, specs, spec_bytes) != 0 ||
      resp.status != KNPU_OK) {
    fprintf(stderr, "GET_MODEL_IO failed (%d)\n", resp.status);
    return 1;
  }
  uint32_t nspecs = (uint32_t)resp.arg0;

  /* Allocate ring of pipe_depth input/output tensor sets in BAR4 SHM. */
  if (pipe_depth == 0u) {
    pipe_depth = 1u;
  }
  if (pipe_depth > 8u) {
    pipe_depth = 8u;
  }
  uint64_t in_h[8][KNPU_MAX_MODEL_IO];
  uint64_t out_h[8][KNPU_MAX_MODEL_IO];
  struct knpu_tensor_desc out_d[8][KNPU_MAX_MODEL_IO];
  uint32_t nin = 0u, nout = 0u;

  for (uint32_t slot = 0; slot < pipe_depth; slot++) {
    nin = 0u;
    nout = 0u;
    for (uint32_t s = 0; s < nspecs; s++) {
      struct knpu_tensor_desc td;
      memset(&td, 0, sizeof(td));
      td.byte_size = specs[s].byte_size;
      td.dtype = specs[s].dtype;
      td.layout = specs[s].layout;
      td.rank = specs[s].rank;
      memcpy(td.dims, specs[s].dims, sizeof(td.dims));
      td.flags = (specs[s].direction == KNPU_DIR_INPUT) ? KNPU_TBUF_DIR_H2D
                                                        : KNPU_TBUF_DIR_D2H;
      if (dma_pin) {
        td.flags |= KNPU_TBUF_DMA_PIN;
      }
      struct knpu_tensor_desc td_out;
      if (guest_npu_rpc(g, cid, KNPU_OP_ALLOC_TENSOR, 0u, 0u, 0u, &td,
                        sizeof(td), &resp, &td_out, sizeof(td_out)) != 0 ||
          resp.status != KNPU_OK) {
        fprintf(stderr, "ALLOC_TENSOR failed (%d)\n", resp.status);
        return 1;
      }
      if (specs[s].direction == KNPU_DIR_INPUT) {
        in_h[slot][nin] = resp.handle;
        fill_deterministic_input(g->bar4 + td_out.shm_offset,
                                 (size_t)td_out.byte_size, 42u + nin);
        nin++;
      } else {
        out_h[slot][nout] = resp.handle;
        out_d[slot][nout] = td_out;
        memset(g->bar4 + td_out.shm_offset, 0, (size_t)td_out.byte_size);
        nout++;
      }
    }
  }

  /* 1. Sync benchmark (1-frame RTT + exact RPC overhead + bit-exact hash). */
  uint8_t ibuf[sizeof(struct knpu_infer_req) +
               KNPU_MAX_MODEL_IO * 2u * sizeof(uint64_t)];
  struct knpu_infer_req ireq = {
      .flags = KNPU_INFER_SYNC,
      .num_inputs = nin,
      .num_outputs = nout,
      .batch_size = 1u,
  };
  uint32_t ibuf_len = (uint32_t)(sizeof(ireq) + (nin + nout) * sizeof(uint64_t));
  memcpy(ibuf, &ireq, sizeof(ireq));
  memcpy(ibuf + sizeof(ireq), in_h[0], nin * sizeof(uint64_t));
  memcpy(ibuf + sizeof(ireq) + nin * sizeof(uint64_t), out_h[0],
         nout * sizeof(uint64_t));

  struct knpu_infer_resp iresp;
  for (uint32_t w = 0; w < warmup; w++) {
    if (guest_npu_rpc(g, cid, KNPU_OP_INFER, model_h, 0u, 0u, ibuf, ibuf_len,
                      &resp, &iresp, sizeof(iresp)) != 0 ||
        resp.status != KNPU_OK) {
      fprintf(stderr, "warmup sync INFER failed (%d)\n", resp.status);
      return 1;
    }
  }

  uint64_t *rtts = (uint64_t *)calloc(iters, sizeof(uint64_t));
  uint64_t *devs = (uint64_t *)calloc(iters, sizeof(uint64_t));
  uint64_t sum_rtt = 0u, sum_dev = 0u;
  for (uint32_t it = 0; it < iters; it++) {
    uint64_t t0 = now_ns();
    if (guest_npu_rpc(g, cid, KNPU_OP_INFER, model_h, 0u, 0u, ibuf, ibuf_len,
                      &resp, &iresp, sizeof(iresp)) != 0 ||
        resp.status != KNPU_OK) {
      fprintf(stderr, "sync INFER[%u] failed (%d)\n", it, resp.status);
      free(rtts);
      free(devs);
      return 1;
    }
    uint64_t dt = now_ns() - t0;
    rtts[it] = dt;
    devs[it] = iresp.device_ns;
    sum_rtt += dt;
    sum_dev += iresp.device_ns;
  }

  /* Compute combined output hash (matches bare-metal libhailort reference). */
  uint64_t out_hash = 0u;
  uint64_t total_out_bytes = 0u;
  for (uint32_t j = 0; j < nout; j++) {
    const uint8_t *p = g->bar4 + out_d[0][j].shm_offset;
    size_t sz = (size_t)out_d[0][j].byte_size;
    total_out_bytes += sz;
    out_hash = combine_hash(out_hash, fnv1a_64(p, sz));
  }

  qsort(rtts, iters, sizeof(uint64_t), cmp_u64);
  double avg_rtt_ms = ((double)sum_rtt / (double)iters) / 1e6;
  double p50_rtt_ms = (double)rtts[iters / 2u] / 1e6;
  double p99_rtt_ms = (double)rtts[(iters * 99u) / 100u] / 1e6;
  double avg_dev_ms = ((double)sum_dev / (double)iters) / 1e6;
  double ovh_us = ((double)(sum_rtt - sum_dev) / (double)iters) / 1e3;
  double sync_fps = 1000.0 / avg_rtt_ms;

  printf("SYNC_BENCH: iters=%u dma_pin=%d avg_rtt=%.3fms p50=%.3fms p99=%.3fms "
         "dev=%.3fms overhead=%.1fus fps=%.2f out_bytes=%llu hash=0x%016" PRIx64 "\n",
         iters, dma_pin ? 1 : 0, avg_rtt_ms, p50_rtt_ms, p99_rtt_ms, avg_dev_ms,
         ovh_us, sync_fps, (unsigned long long)total_out_bytes, out_hash);
  free(rtts);
  free(devs);

  if (has_expect && out_hash != expect_hash) {
    fprintf(stderr, "HASH MISMATCH: got 0x%016" PRIx64 " expected 0x%016" PRIx64 "\n",
            out_hash, expect_hash);
    return 1;
  }

  /* 2. Pipelined async benchmark using lockless BAR4 completion page polling. */
  if (pipe_depth > 1u) {
    struct knpu_comp_slot *comp = (struct knpu_comp_slot *)g->bar4;
    uint32_t async_frames = iters * 4u;
    if (async_frames < 60u) {
      async_frames = 60u;
    }
    uint64_t slot_seq[8];
    memset(slot_seq, 0, sizeof(slot_seq));

    uint64_t t0 = now_ns();
    uint64_t last_seq = 0u;
    for (uint32_t f = 0; f < async_frames; f++) {
      uint32_t s = f % pipe_depth;
      if (slot_seq[s] > 0u) {
        /* Wait on lockless BAR4 completion slot before reusing tensor slot s. */
        while (__atomic_load_n(&comp->completed_seq, __ATOMIC_ACQUIRE) <
               slot_seq[s]) {
        }
      }
      ireq.flags = KNPU_INFER_ASYNC;
      memcpy(ibuf, &ireq, sizeof(ireq));
      memcpy(ibuf + sizeof(ireq), in_h[s], nin * sizeof(uint64_t));
      memcpy(ibuf + sizeof(ireq) + nin * sizeof(uint64_t), out_h[s],
             nout * sizeof(uint64_t));
      if (guest_npu_rpc(g, cid, KNPU_OP_INFER, model_h, 0u, 0u, ibuf, ibuf_len,
                        &resp, &iresp, sizeof(iresp)) != 0 ||
          resp.status != KNPU_OK) {
        fprintf(stderr, "async INFER[%u] failed (%d)\n", f, resp.status);
        return 1;
      }
      slot_seq[s] = iresp.fence_seq;
      last_seq = iresp.fence_seq;
    }
    while (__atomic_load_n(&comp->completed_seq, __ATOMIC_ACQUIRE) < last_seq) {
    }
    uint64_t dt = now_ns() - t0;
    double async_fps = (double)async_frames / ((double)dt / 1e9);

    /* Verify hash of final pipelined frame matches bit-exact! */
    uint32_t last_s = (async_frames - 1u) % pipe_depth;
    uint64_t a_hash = 0u;
    for (uint32_t j = 0; j < nout; j++) {
      const uint8_t *p = g->bar4 + out_d[last_s][j].shm_offset;
      size_t sz = (size_t)out_d[last_s][j].byte_size;
      a_hash = combine_hash(a_hash, fnv1a_64(p, sz));
    }
    printf("ASYNC_PIPE_BENCH: frames=%u depth=%u elapsed=%.3fms fps=%.2f "
           "hash=0x%016" PRIx64 " bit_exact=%s\n",
           async_frames, pipe_depth, (double)dt / 1e6, async_fps, a_hash,
           (a_hash == out_hash) ? "PASS" : "FAIL");
    if (a_hash != out_hash) {
      return 1;
    }
  }

  for (uint32_t slot = 0; slot < pipe_depth; slot++) {
    for (uint32_t i = 0; i < nin; i++) {
      (void)guest_npu_rpc(g, cid, KNPU_OP_FREE_TENSOR, in_h[slot][i], 0u, 0u,
                          NULL, 0u, &resp, NULL, 0u);
    }
    for (uint32_t j = 0; j < nout; j++) {
      (void)guest_npu_rpc(g, cid, KNPU_OP_FREE_TENSOR, out_h[slot][j], 0u, 0u,
                          NULL, 0u, &resp, NULL, 0u);
    }
  }
  (void)guest_npu_rpc(g, cid, KNPU_OP_UNLOAD_MODEL, model_h, 0u, 0u, NULL, 0u,
                      &resp, NULL, 0u);
  return 0;
}

int main(int argc, char **argv) {
  const char *pci_bdf = NULL;
  const char *model_path = NULL;
  uint32_t warmup = 3u;
  uint32_t iters = 20u;
  uint32_t pipe_depth = 8u;
  bool dma_pin = true;
  bool run_neg = false;
  bool has_expect = false;
  uint64_t expect_hash = 0u;

  for (int i = 1; i < argc; i++) {
    if (strcmp(argv[i], "--pci") == 0 && i + 1 < argc) {
      pci_bdf = argv[++i];
    } else if (strcmp(argv[i], "--model") == 0 && i + 1 < argc) {
      model_path = argv[++i];
    } else if (strcmp(argv[i], "--warmup") == 0 && i + 1 < argc) {
      warmup = (uint32_t)strtoul(argv[++i], NULL, 10);
    } else if (strcmp(argv[i], "--iters") == 0 && i + 1 < argc) {
      iters = (uint32_t)strtoul(argv[++i], NULL, 10);
    } else if (strcmp(argv[i], "--depth") == 0 && i + 1 < argc) {
      pipe_depth = (uint32_t)strtoul(argv[++i], NULL, 10);
    } else if (strcmp(argv[i], "--no-dma-pin") == 0) {
      dma_pin = false;
    } else if (strcmp(argv[i], "--negative-tests") == 0) {
      run_neg = true;
    } else if (strcmp(argv[i], "--expect-hash") == 0 && i + 1 < argc) {
      expect_hash = strtoull(argv[++i], NULL, 0);
      has_expect = true;
    } else {
      fprintf(stderr,
              "Usage: %s [--pci BDF] [--model PATH.hef] [--warmup N] [--iters N] "
              "[--depth N] [--no-dma-pin] [--negative-tests] [--expect-hash 0x...]\n",
              argv[0]);
      return 2;
    }
  }

  char found_bdf[64];
  if (!pci_bdf) {
    if (find_virtionpu_pci(found_bdf, sizeof(found_bdf)) != 0) {
      fprintf(stderr, "VirtioNPU PCI device 1af4:1091 not found\n");
      return 1;
    }
    pci_bdf = found_bdf;
  }

  guest_npu_dev_t dev;
  if (guest_npu_open(&dev, pci_bdf) != 0) {
    fprintf(stderr, "Failed to initialize VirtioNPU PCI device %s\n", pci_bdf);
    return 1;
  }

  struct knpu_dev_cfg cfg;
  guest_npu_read_cfg(&dev, &cfg);
  printf("PCI_DEV: bdf=%s magic=0x%08x ver=%u family=%u host_page=%uB "
         "bar4=%zuMiB feat=0x%llx fmts=0x%llx peak=%uGOPS\n",
         pci_bdf, cfg.magic, cfg.version, cfg.backend_family, cfg.host_page_size,
         dev.bar4_len / (1024u * 1024u), (unsigned long long)cfg.features,
         (unsigned long long)cfg.model_fmt_mask, cfg.peak_gops_int8);
  if (cfg.magic != KNPU_MAGIC || cfg.version != KNPU_PROTO_VERSION) {
    fprintf(stderr, "Invalid VirtioNPU config magic/version\n");
    guest_npu_close(&dev);
    return 1;
  }

  struct knpu_resp_hdr resp;
  if (guest_npu_rpc(&dev, 0u, KNPU_OP_CLIENT_OPEN, 0u, 0u, 0u, NULL, 0u, &resp,
                    NULL, 0u) != 0 ||
      resp.status != KNPU_OK) {
    fprintf(stderr, "CLIENT_OPEN failed (%d)\n", resp.status);
    guest_npu_close(&dev);
    return 1;
  }
  uint32_t cid = (uint32_t)resp.handle;
  uint64_t shm_bytes = resp.arg0;

  struct knpu_caps caps;
  if (guest_npu_rpc(&dev, cid, KNPU_OP_QUERY_CAPS, 0u, 0u, 0u, NULL, 0u, &resp,
                    &caps, sizeof(caps)) != 0 ||
      resp.status != KNPU_OK) {
    fprintf(stderr, "QUERY_CAPS failed (%d)\n", resp.status);
    guest_npu_close(&dev);
    return 1;
  }
  printf("CAPS: name=\"%s\" vendor=%s arch=%s fw=%s clock=%uMHz peak=%uGOPS\n",
         caps.name, caps.vendor, caps.arch, caps.fw_version,
         caps.core_clock_mhz, caps.peak_gops_int8);

  struct knpu_telemetry telem;
  if (guest_npu_rpc(&dev, cid, KNPU_OP_TELEMETRY, 0u, 0u, 0u, NULL, 0u, &resp,
                    &telem, sizeof(telem)) == 0 &&
      resp.status == KNPU_OK) {
    printf("TELEM: valid=0x%x temp0=%.2fC temp1=%.2fC clock=%uMHz\n",
           telem.valid_flags, (double)telem.temp0_mc / 1000.0,
           (double)telem.temp1_mc / 1000.0, telem.clock_mhz);
  }

  int rc = 0;
  if (run_neg) {
    rc |= run_negative_tests(&dev, cid, shm_bytes);
  }
  if (model_path && rc == 0) {
    rc |= run_hef_benchmark(&dev, cid, model_path, warmup, iters, pipe_depth,
                            dma_pin, has_expect, expect_hash);
  }

  (void)guest_npu_rpc(&dev, cid, KNPU_OP_CLIENT_CLOSE, 0u, 0u, 0u, NULL, 0u,
                      &resp, NULL, 0u);
  guest_npu_close(&dev);
  return rc;
}

#else /* !__linux__ */
#include <stdio.h>
int main(void) {
  fprintf(stderr, "knpu-guest-pci requires Linux guest sysfs/pagemap\n");
  return 1;
}
#endif
