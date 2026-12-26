/*
 * Copyright (c) 2026 The kido and Hikari Linux contributors
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * VirtioNPU host worker daemon supporting both standalone UDS (--socket PATH)
 * and VMM-spawned socketpair (--fd N) modes with zero-copy BAR4 memfd SHM,
 * Linux udmabuf DMA pinning, lockless completion page, and pipelined async
 * inference queues.
 */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif

#include "knpu_backend.h"
#include "knpu_proto.h"
#include "knpu_shm.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#if defined(__linux__)
#include <linux/types.h>
struct knpu_udmabuf_create {
  __u32 memfd;
  __u32 flags;
  __u64 offset;
  __u64 size;
};
#define KNPU_UDMABUF_FLAGS_CLOEXEC 0x01u
#define KNPU_UDMABUF_CREATE _IOW('u', 0x42, struct knpu_udmabuf_create)
#endif

#define KNPU_MAX_ASYNC_Q    64u
#define KNPU_MAX_SHM_MIB    16384u
#define KNPU_REQ_BUF_CAP    (2u * 1024u * 1024u)
#define KNPU_RESP_BUF_CAP   (64u * 1024u)
#define KNPU_VALID_TBUF_FL  (KNPU_TBUF_DMABUF | KNPU_TBUF_DIR_H2D | \
                             KNPU_TBUF_DIR_D2H | KNPU_TBUF_DMA_PIN)
#define KNPU_VALID_LOAD_FL  (KNPU_LOAD_FROM_SHM | KNPU_LOAD_INLINE)
#define KNPU_VALID_INFER_FL (KNPU_INFER_ASYNC)

typedef struct {
  bool in_use;
  uint64_t handle;
  struct knpu_tensor_desc desc;
  int dmabuf_fd;
  int udmabuf_fd;
  uint64_t udmabuf_size;
  bool dma_pinned;
} worker_tensor_t;

typedef struct {
  bool in_use;
  uint64_t handle;
  void *backend_model;
  struct knpu_model_info info;
  struct knpu_tensor_spec specs[KNPU_MAX_MODEL_IO * 2u];
  uint32_t spec_count;
} worker_model_t;

typedef struct {
  uint64_t fence_seq;
  void *backend_model;
  knpu_buf_view_t inputs[KNPU_MAX_MODEL_IO];
  knpu_buf_view_t outputs[KNPU_MAX_MODEL_IO];
  uint32_t num_inputs;
  uint32_t num_outputs;
} async_job_t;

typedef struct {
  uint64_t fence_seq;
  uint64_t submit_ns;
  int32_t submit_rc;
  void *backend_model;
  knpu_buf_view_t outputs[KNPU_MAX_MODEL_IO];
  uint32_t num_outputs;
} reap_job_t;

typedef struct {
  uint32_t client_id;
  knpu_backend_t *backend;
  bool vmm_attached_shm;
  bool shm_ready;
  int shm_fd;
  int udmabuf_dev;
  uint8_t *shm_base;
  uint64_t shm_bytes;
  uint32_t page_size;
  knpu_shm_alloc_t shm_alloc;
  struct knpu_comp_slot *comp_slot;

  uint64_t next_handle;
  uint64_t next_seq;
  worker_tensor_t tensors[KNPU_MAX_TENSORS];
  worker_model_t models[KNPU_MAX_MODELS];

  pthread_mutex_t q_mu;
  pthread_cond_t q_cv;
  pthread_cond_t reap_cv;
  pthread_cond_t done_cv;
  pthread_t submit_thr;
  pthread_t reap_thr;
  bool sync_objs_init;
  bool async_started;
  bool pipelined;
  uint32_t pipe_depth;
  bool async_stop;
  bool reap_stop;

  async_job_t q[KNPU_MAX_ASYNC_Q];
  uint32_t q_head;
  uint32_t q_tail;
  uint32_t q_count;

  reap_job_t rq[KNPU_MAX_ASYNC_Q];
  uint32_t rq_head;
  uint32_t rq_tail;
  uint32_t rq_count;
  uint32_t hw_inflight;
  void *pipe_active_model;

  uint64_t completed_seq;
  uint64_t last_dev_ns;
  int32_t last_err;
} worker_client_t;

static volatile sig_atomic_t g_stop = 0;

static void on_signal(int sig) {
  (void)sig;
  g_stop = 1;
}

static worker_tensor_t *find_tensor(worker_client_t *c, uint64_t h) {
  if (h == 0u) {
    return NULL;
  }
  for (uint32_t i = 0; i < KNPU_MAX_TENSORS; i++) {
    if (c->tensors[i].in_use && c->tensors[i].handle == h) {
      return &c->tensors[i];
    }
  }
  return NULL;
}

static worker_model_t *find_model(worker_client_t *c, uint64_t h) {
  if (h == 0u) {
    return NULL;
  }
  for (uint32_t i = 0; i < KNPU_MAX_MODELS; i++) {
    if (c->models[i].in_use && c->models[i].handle == h) {
      return &c->models[i];
    }
  }
  return NULL;
}

static void knpu_dcache_clean_range(const void *ptr, size_t len) {
#if defined(__aarch64__) && defined(__linux__)
  if (!ptr || len == 0u) {
    return;
  }
  uint64_t ctr = 0u;
  __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
  size_t line = 4u << ((ctr >> 16) & 0xfu);
  if (line < 16u || line > 256u) {
    line = 64u;
  }
  uintptr_t start = ((uintptr_t)ptr) & ~(line - 1u);
  uintptr_t end = (uintptr_t)ptr + len;
  for (uintptr_t p = start; p < end; p += line) {
    __asm__ volatile("dc cvac, %0" :: "r"(p) : "memory");
  }
  __asm__ volatile("dsb sy" ::: "memory");
#else
  (void)ptr;
  (void)len;
#endif
}

static void knpu_dcache_clean_inv_range(const void *ptr, size_t len) {
#if defined(__aarch64__) && defined(__linux__)
  if (!ptr || len == 0u) {
    return;
  }
  uint64_t ctr = 0u;
  __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
  size_t line = 4u << ((ctr >> 16) & 0xfu);
  if (line < 16u || line > 256u) {
    line = 64u;
  }
  uintptr_t start = ((uintptr_t)ptr) & ~(line - 1u);
  uintptr_t end = (uintptr_t)ptr + len;
  for (uintptr_t p = start; p < end; p += line) {
    __asm__ volatile("dc civac, %0" :: "r"(p) : "memory");
  }
  __asm__ volatile("dsb sy" ::: "memory");
#else
  (void)ptr;
  (void)len;
#endif
}

static void publish_completion(worker_client_t *c, uint64_t seq, int32_t err,
                               uint64_t start_ns, uint64_t end_ns) {
  if (!c->comp_slot) {
    return;
  }
  c->comp_slot->device_start_ns = start_ns;
  c->comp_slot->device_end_ns = end_ns;
  if (err != KNPU_OK) {
    c->comp_slot->last_error = err;
    c->comp_slot->error_seq = seq;
  }
  __atomic_store_n(&c->comp_slot->completed_seq, seq, __ATOMIC_RELEASE);
  if (c->vmm_attached_shm) {
    knpu_dcache_clean_range(c->comp_slot, sizeof(*c->comp_slot));
  }
}

static void *async_reap_main(void *arg) {
  worker_client_t *c = (worker_client_t *)arg;
  for (;;) {
    pthread_mutex_lock(&c->q_mu);
    while (c->rq_count == 0u && !c->reap_stop) {
      pthread_cond_wait(&c->reap_cv, &c->q_mu);
    }
    if (c->reap_stop && c->rq_count == 0u) {
      pthread_mutex_unlock(&c->q_mu);
      break;
    }
    reap_job_t rj = c->rq[c->rq_head];
    c->rq_head = (c->rq_head + 1u) % KNPU_MAX_ASYNC_Q;
    c->rq_count--;
    pthread_mutex_unlock(&c->q_mu);

    uint64_t dev_ns = 0u;
    int32_t rc = rj.submit_rc;
    if (rc == KNPU_OK) {
      rc = c->backend->ops->infer_reap(c->backend, rj.backend_model,
                                       rj.submit_ns, rj.outputs, rj.num_outputs,
                                       &dev_ns);
      if (rc == KNPU_OK && c->vmm_attached_shm) {
        for (uint32_t j = 0; j < rj.num_outputs; j++) {
          knpu_dcache_clean_range(rj.outputs[j].ptr, (size_t)rj.outputs[j].byte_size);
        }
      }
    }
    uint64_t end_ns = rj.submit_ns + dev_ns;

    pthread_mutex_lock(&c->q_mu);
    if (c->hw_inflight > 0u) {
      c->hw_inflight--;
    }
    c->completed_seq = rj.fence_seq;
    c->last_dev_ns = dev_ns;
    c->last_err = rc;
    publish_completion(c, rj.fence_seq, rc, rj.submit_ns, end_ns);
    pthread_cond_broadcast(&c->q_cv);
    pthread_cond_broadcast(&c->done_cv);
    pthread_mutex_unlock(&c->q_mu);
  }
  return NULL;
}

static void *async_submit_main(void *arg) {
  worker_client_t *c = (worker_client_t *)arg;
  for (;;) {
    pthread_mutex_lock(&c->q_mu);
    while (c->q_count == 0u && !c->async_stop) {
      pthread_cond_wait(&c->q_cv, &c->q_mu);
    }
    if (c->async_stop && c->q_count == 0u) {
      pthread_mutex_unlock(&c->q_mu);
      break;
    }
    if (c->pipelined) {
      /*
       * Bound hardware queue depth and serialize model switches so the reap
       * thread drains all in-flight frames before a network group changes.
       */
      while (!c->async_stop &&
             (c->hw_inflight >= c->pipe_depth ||
              (c->hw_inflight > 0u &&
               c->pipe_active_model != c->q[c->q_head].backend_model))) {
        pthread_cond_wait(&c->q_cv, &c->q_mu);
      }
      if (c->async_stop && c->q_count == 0u) {
        pthread_mutex_unlock(&c->q_mu);
        break;
      }
      async_job_t job = c->q[c->q_head];
      c->q_head = (c->q_head + 1u) % KNPU_MAX_ASYNC_Q;
      c->q_count--;
      c->pipe_active_model = job.backend_model;
      c->hw_inflight++;
      pthread_mutex_unlock(&c->q_mu);

      uint64_t submit_ns = knpu_now_ns();
      if (c->vmm_attached_shm) {
        for (uint32_t i = 0; i < job.num_inputs; i++) {
          knpu_dcache_clean_inv_range(job.inputs[i].ptr,
                                      (size_t)job.inputs[i].byte_size);
        }
      }
      int32_t rc = c->backend->ops->infer_submit(
          c->backend, job.backend_model, job.inputs, job.num_inputs,
          job.outputs, job.num_outputs, &submit_ns);

      reap_job_t rj;
      memset(&rj, 0, sizeof(rj));
      rj.fence_seq = job.fence_seq;
      rj.submit_ns = submit_ns;
      rj.submit_rc = rc;
      rj.backend_model = job.backend_model;
      rj.num_outputs = job.num_outputs;
      if (job.num_outputs > 0u) {
        memcpy(rj.outputs, job.outputs,
               (size_t)job.num_outputs * sizeof(rj.outputs[0]));
      }

      pthread_mutex_lock(&c->q_mu);
      c->rq[c->rq_tail] = rj;
      c->rq_tail = (c->rq_tail + 1u) % KNPU_MAX_ASYNC_Q;
      c->rq_count++;
      pthread_cond_signal(&c->reap_cv);
      pthread_mutex_unlock(&c->q_mu);
    } else {
      async_job_t job = c->q[c->q_head];
      c->q_head = (c->q_head + 1u) % KNPU_MAX_ASYNC_Q;
      c->q_count--;
      c->hw_inflight++;
      pthread_mutex_unlock(&c->q_mu);

      uint64_t start_ns = knpu_now_ns();
      uint64_t dev_ns = 0u;
      if (c->vmm_attached_shm) {
        for (uint32_t i = 0; i < job.num_inputs; i++) {
          knpu_dcache_clean_inv_range(job.inputs[i].ptr,
                                      (size_t)job.inputs[i].byte_size);
        }
      }
      int32_t rc = c->backend->ops->infer(c->backend, job.backend_model,
                                          job.inputs, job.num_inputs,
                                          job.outputs, job.num_outputs,
                                          &dev_ns);
      if (rc == KNPU_OK && c->vmm_attached_shm) {
        for (uint32_t j = 0; j < job.num_outputs; j++) {
          knpu_dcache_clean_range(job.outputs[j].ptr,
                                  (size_t)job.outputs[j].byte_size);
        }
      }
      uint64_t end_ns = start_ns + dev_ns;

      pthread_mutex_lock(&c->q_mu);
      if (c->hw_inflight > 0u) {
        c->hw_inflight--;
      }
      c->completed_seq = job.fence_seq;
      c->last_dev_ns = dev_ns;
      c->last_err = rc;
      publish_completion(c, job.fence_seq, rc, start_ns, end_ns);
      pthread_cond_broadcast(&c->done_cv);
      pthread_mutex_unlock(&c->q_mu);
    }
  }
  return NULL;
}

static void drain_async(worker_client_t *c) {
  if (!c->async_started) {
    return;
  }
  pthread_mutex_lock(&c->q_mu);
  while (c->q_count > 0u || c->rq_count > 0u || c->hw_inflight > 0u ||
         c->completed_seq < c->next_seq) {
    pthread_cond_wait(&c->done_cv, &c->q_mu);
  }
  pthread_mutex_unlock(&c->q_mu);
}

static int try_create_udmabuf(worker_client_t *c, uint64_t offset,
                              uint64_t size) {
#if defined(__linux__)
  if (c->udmabuf_dev < 0 || c->shm_fd < 0 || size == 0u) {
    return -1;
  }
  if ((offset % c->page_size) != 0u || (size % c->page_size) != 0u) {
    return -1;
  }
  if (!knpu_range_within(offset, size, c->shm_bytes)) {
    return -1;
  }
  struct knpu_udmabuf_create create;
  memset(&create, 0, sizeof(create));
  create.memfd = (__u32)c->shm_fd;
  create.flags = KNPU_UDMABUF_FLAGS_CLOEXEC;
  create.offset = offset;
  create.size = size;
  int fd = ioctl(c->udmabuf_dev, KNPU_UDMABUF_CREATE, &create);
  return (fd >= 0) ? fd : -1;
#else
  (void)c;
  (void)offset;
  (void)size;
  return -1;
#endif
}

static void unpin_and_release_tensor(worker_client_t *c, worker_tensor_t *t) {
  if (!t->in_use) {
    return;
  }
  if (t->dma_pinned) {
    int pin_fd = (t->dmabuf_fd >= 0) ? t->dmabuf_fd : t->udmabuf_fd;
    uint64_t pin_sz = (t->dmabuf_fd >= 0) ? t->desc.byte_size : t->udmabuf_size;
    knpu_buf_view_t v = {
        .ptr = (t->dmabuf_fd < 0 && c->shm_base != NULL)
                   ? (c->shm_base + t->desc.shm_offset)
                   : NULL,
        .byte_size = t->desc.byte_size,
        .dmabuf_fd = pin_fd,
        .dmabuf_size = pin_sz,
        .flags = t->desc.flags,
    };
    c->backend->ops->dma_unpin(c->backend, &v);
    t->dma_pinned = false;
  }
  if (t->udmabuf_fd >= 0) {
    close(t->udmabuf_fd);
    t->udmabuf_fd = -1;
    t->udmabuf_size = 0u;
  }
  if (t->dmabuf_fd >= 0) {
    close(t->dmabuf_fd);
    t->dmabuf_fd = -1;
  } else if (c->shm_alloc.spans != NULL) {
    (void)knpu_shm_free(&c->shm_alloc, t->desc.shm_offset, t->desc.byte_size);
  }
  t->in_use = false;
}

static void client_reset_resources(worker_client_t *c) {
  drain_async(c);
  for (uint32_t i = 0; i < KNPU_MAX_MODELS; i++) {
    if (c->models[i].in_use) {
      c->backend->ops->unload_model(c->backend, c->models[i].backend_model);
      c->models[i].in_use = false;
    }
  }
  for (uint32_t i = 0; i < KNPU_MAX_TENSORS; i++) {
    unpin_and_release_tensor(c, &c->tensors[i]);
  }
  if (c->shm_ready) {
    knpu_shm_destroy(&c->shm_alloc);
    (void)knpu_shm_init(&c->shm_alloc, c->shm_bytes, c->page_size);
    (void)knpu_shm_reserve(&c->shm_alloc, 0u, c->page_size);
    if (c->comp_slot) {
      uint32_t next_gen = c->comp_slot->generation + 1u;
      if (next_gen == 0u) {
        next_gen = 1u;
      }
      memset(c->comp_slot, 0, sizeof(*c->comp_slot));
      c->comp_slot->generation = next_gen;
    }
  }
  pthread_mutex_lock(&c->q_mu);
  c->next_seq = 0u;
  c->completed_seq = 0u;
  c->last_dev_ns = 0u;
  c->last_err = KNPU_OK;
  c->pipe_active_model = NULL;
  pthread_mutex_unlock(&c->q_mu);
  c->next_handle = 1u;
}

static int32_t client_start_threads(worker_client_t *c) {
  if (c->async_started) {
    return KNPU_OK;
  }
  if (!c->sync_objs_init) {
    pthread_mutex_init(&c->q_mu, NULL);
    pthread_cond_init(&c->q_cv, NULL);
    pthread_cond_init(&c->reap_cv, NULL);
    pthread_cond_init(&c->done_cv, NULL);
    c->sync_objs_init = true;
  }
  c->async_stop = false;
  c->reap_stop = false;
  c->pipelined = (c->backend->ops->infer_submit != NULL &&
                  c->backend->ops->infer_reap != NULL);
  uint32_t depth = c->backend->ops->pipe_depth;
  if (depth == 0u) {
    depth = 1u;
  }
  if (depth > KNPU_MAX_ASYNC_Q) {
    depth = KNPU_MAX_ASYNC_Q;
  }
  c->pipe_depth = depth;

  if (c->pipelined) {
    if (pthread_create(&c->reap_thr, NULL, async_reap_main, c) != 0) {
      c->pipelined = false;
    }
  }
  if (pthread_create(&c->submit_thr, NULL, async_submit_main, c) == 0) {
    c->async_started = true;
  } else if (c->pipelined) {
    pthread_mutex_lock(&c->q_mu);
    c->reap_stop = true;
    pthread_cond_broadcast(&c->reap_cv);
    pthread_mutex_unlock(&c->q_mu);
    pthread_join(c->reap_thr, NULL);
    c->pipelined = false;
  }
  return KNPU_OK;
}

static int32_t client_init_shm(worker_client_t *c, uint32_t client_id,
                               knpu_backend_t *backend, uint64_t shm_bytes,
                               int attached_fd) {
  memset(c, 0, sizeof(*c));
  c->client_id = client_id;
  c->backend = backend;
  c->shm_fd = -1;
  c->udmabuf_dev = -1;
  c->next_handle = 1u;

  long pg = sysconf(_SC_PAGESIZE);
  c->page_size = (pg > 0) ? (uint32_t)pg : 4096u;
  uint64_t min_shm = (uint64_t)c->page_size * 4u;
  uint64_t max_shm = (uint64_t)KNPU_MAX_SHM_MIB * 1024ULL * 1024ULL;
  if (shm_bytes < min_shm) {
    shm_bytes = min_shm;
  }
  if (shm_bytes > max_shm) {
    return KNPU_ERR_INVAL;
  }
  shm_bytes = knpu_align_up_u64(shm_bytes, c->page_size);
  if (shm_bytes == 0u || shm_bytes > max_shm) {
    return KNPU_ERR_INVAL;
  }

  if (attached_fd >= 0) {
    struct stat st;
    if (fstat(attached_fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
        (uint64_t)st.st_size < shm_bytes) {
      return KNPU_ERR_INVAL;
    }
    c->shm_fd = attached_fd;
    c->vmm_attached_shm = true;
  } else {
    c->shm_fd = knpu_create_shm_fd("knpu-shm", shm_bytes);
    if (c->shm_fd < 0) {
      return KNPU_ERR_NOMEM;
    }
  }
  c->shm_bytes = shm_bytes;

  void *base = mmap(NULL, (size_t)shm_bytes, PROT_READ | PROT_WRITE, MAP_SHARED,
                    c->shm_fd, 0);
  if (base == MAP_FAILED) {
    if (!c->vmm_attached_shm) {
      close(c->shm_fd);
    }
    c->shm_fd = -1;
    return KNPU_ERR_NOMEM;
  }
  c->shm_base = (uint8_t *)base;
  memset(c->shm_base, 0, c->page_size);

  if (!knpu_shm_init(&c->shm_alloc, shm_bytes, c->page_size) ||
      !knpu_shm_reserve(&c->shm_alloc, 0u, c->page_size)) {
    munmap(c->shm_base, (size_t)shm_bytes);
    if (!c->vmm_attached_shm) {
      close(c->shm_fd);
    }
    c->shm_base = NULL;
    c->shm_fd = -1;
    knpu_shm_destroy(&c->shm_alloc);
    return KNPU_ERR_NOMEM;
  }

#if defined(__linux__)
  c->udmabuf_dev = open("/dev/udmabuf", O_RDWR | O_CLOEXEC);
#endif

  c->comp_slot = (struct knpu_comp_slot *)c->shm_base;
  c->comp_slot->generation = 1u;
  c->shm_ready = true;
  (void)client_start_threads(c);
  return KNPU_OK;
}

static void client_destroy(worker_client_t *c) {
  if (!c || !c->shm_ready) {
    return;
  }
  if (c->async_started) {
    pthread_mutex_lock(&c->q_mu);
    c->async_stop = true;
    pthread_cond_broadcast(&c->q_cv);
    pthread_mutex_unlock(&c->q_mu);
    pthread_join(c->submit_thr, NULL);
    if (c->pipelined) {
      pthread_mutex_lock(&c->q_mu);
      c->reap_stop = true;
      pthread_cond_broadcast(&c->reap_cv);
      pthread_mutex_unlock(&c->q_mu);
      pthread_join(c->reap_thr, NULL);
      c->pipelined = false;
    }
    c->async_started = false;
  }
  for (uint32_t i = 0; i < KNPU_MAX_MODELS; i++) {
    if (c->models[i].in_use) {
      c->backend->ops->unload_model(c->backend, c->models[i].backend_model);
      c->models[i].in_use = false;
    }
  }
  for (uint32_t i = 0; i < KNPU_MAX_TENSORS; i++) {
    unpin_and_release_tensor(c, &c->tensors[i]);
  }
  if (c->sync_objs_init) {
    pthread_mutex_destroy(&c->q_mu);
    pthread_cond_destroy(&c->q_cv);
    pthread_cond_destroy(&c->reap_cv);
    pthread_cond_destroy(&c->done_cv);
    c->sync_objs_init = false;
  }
  knpu_shm_destroy(&c->shm_alloc);
  if (c->udmabuf_dev >= 0) {
    close(c->udmabuf_dev);
    c->udmabuf_dev = -1;
  }
  if (c->shm_base) {
    munmap(c->shm_base, (size_t)c->shm_bytes);
    c->shm_base = NULL;
  }
  if (c->shm_fd >= 0) {
    close(c->shm_fd);
    c->shm_fd = -1;
  }
  c->shm_ready = false;
}

static int32_t fill_buf_view(worker_client_t *c, uint64_t handle,
                             knpu_buf_view_t *out) {
  worker_tensor_t *t = find_tensor(c, handle);
  if (!t) {
    return KNPU_ERR_HANDLE;
  }
  out->byte_size = t->desc.byte_size;
  out->flags = t->desc.flags;
  if (t->dmabuf_fd >= 0) {
    out->dmabuf_fd = t->dmabuf_fd;
    out->dmabuf_size = t->desc.byte_size;
    out->ptr = NULL;
  } else {
    /* Enforce that tensor bytes never overlap completion page 0 or exceed SHM. */
    if (t->desc.shm_offset < c->page_size ||
        !knpu_range_within(t->desc.shm_offset, t->desc.byte_size,
                           c->shm_bytes)) {
      return KNPU_ERR_INVAL;
    }
    out->dmabuf_fd = t->udmabuf_fd;
    out->dmabuf_size = t->udmabuf_size;
    out->ptr = c->shm_base + t->desc.shm_offset;
  }
  return KNPU_OK;
}

static void handle_client(int conn_fd, knpu_backend_t *backend,
                          uint64_t shm_bytes, uint32_t client_id) {
  uint8_t *req_buf = (uint8_t *)malloc(KNPU_REQ_BUF_CAP);
  uint8_t *resp_buf = (uint8_t *)malloc(KNPU_RESP_BUF_CAP);
  worker_client_t *c = (worker_client_t *)calloc(1, sizeof(*c));
  if (!req_buf || !resp_buf || !c) {
    free(req_buf);
    free(resp_buf);
    free(c);
    return;
  }
  bool client_open = false;

  while (!g_stop) {
    struct knpu_req_hdr req;
    uint32_t in_len = 0u;
    int in_fd = -1;
    if (knpu_ipc_recv(conn_fd, &req, (uint32_t)sizeof(req), req_buf,
                      KNPU_REQ_BUF_CAP, &in_len, &in_fd) != 0) {
      break;
    }

    struct knpu_resp_hdr resp;
    memset(&resp, 0, sizeof(resp));
    uint32_t out_len = 0u;
    int out_fd = -1;

    if (req.magic != KNPU_MAGIC || req.version != KNPU_PROTO_VERSION) {
      resp.status = KNPU_ERR_INVAL;
      if (in_fd >= 0) {
        close(in_fd);
      }
      (void)knpu_ipc_send(conn_fd, &resp, (uint32_t)sizeof(resp), NULL, 0u, -1);
      continue;
    }

    if (!client_open && req.opcode != KNPU_OP_CLIENT_OPEN &&
        req.opcode != KNPU_OP_QUERY_CAPS && req.opcode != KNPU_OP_TELEMETRY) {
      resp.status = KNPU_ERR_PERM;
      if (in_fd >= 0) {
        close(in_fd);
      }
      (void)knpu_ipc_send(conn_fd, &resp, (uint32_t)sizeof(resp), NULL, 0u, -1);
      continue;
    }

    switch (req.opcode) {
      case KNPU_OP_CLIENT_OPEN: {
        bool attach_shm = (req.arg1 & KNPU_OPEN_ATTACH_SHM) != 0u;
        if (attach_shm) {
          if (c->shm_ready || in_fd < 0) {
            resp.status = KNPU_ERR_INVAL;
            break;
          }
          uint64_t want_shm = (req.arg0 > 0u) ? req.arg0 : shm_bytes;
          int adopt_fd = in_fd;
          in_fd = -1;
          resp.status = client_init_shm(c, client_id, backend, want_shm,
                                        adopt_fd);
          if (resp.status != KNPU_OK) {
            close(adopt_fd);
          } else {
            client_open = true;
            resp.handle = client_id;
            resp.arg0 = c->shm_bytes;
            resp.arg1 = c->page_size;
          }
          break;
        }

        if (c->vmm_attached_shm && c->shm_ready) {
          /* Guest process (re-)opening on persistent VMM BAR4 SHM. */
          client_reset_resources(c);
          client_open = true;
          resp.status = KNPU_OK;
          resp.handle = client_id;
          resp.arg0 = c->shm_bytes;
          resp.arg1 = c->page_size;
          break;
        }

        if (client_open) {
          resp.status = KNPU_ERR_BUSY;
          break;
        }
        uint64_t want_shm = (req.arg0 > 0u) ? req.arg0 : shm_bytes;
        resp.status = client_init_shm(c, client_id, backend, want_shm, -1);
        if (resp.status == KNPU_OK) {
          client_open = true;
          resp.handle = client_id;
          resp.arg0 = c->shm_bytes;
          resp.arg1 = c->page_size;
          out_fd = c->shm_fd;
        }
        break;
      }

      case KNPU_OP_CLIENT_CLOSE: {
        if (c->vmm_attached_shm && c->shm_ready) {
          client_reset_resources(c);
          client_open = false;
          resp.status = KNPU_OK;
        } else {
          if (client_open) {
            client_destroy(c);
            client_open = false;
          }
          resp.status = KNPU_OK;
        }
        break;
      }

      case KNPU_OP_QUERY_CAPS: {
        struct knpu_caps caps;
        uint64_t sb = c->shm_ready ? c->shm_bytes : shm_bytes;
        resp.status = backend->ops->query_caps(backend, sb, &caps);
        if (resp.status == KNPU_OK) {
          memcpy(resp_buf, &caps, sizeof(caps));
          out_len = (uint32_t)sizeof(caps);
        }
        break;
      }

      case KNPU_OP_GET_COMP_PAGE: {
        resp.status = KNPU_OK;
        resp.arg0 = 0u; /* offset 0 in SHM */
        resp.arg1 = 0u; /* slot index 0 */
        break;
      }

      case KNPU_OP_ALLOC_TENSOR: {
        if (in_len != sizeof(struct knpu_tensor_desc)) {
          resp.status = KNPU_ERR_INVAL;
          break;
        }
        struct knpu_tensor_desc desc;
        memcpy(&desc, req_buf, sizeof(desc));
        if (desc.byte_size == 0u || desc.byte_size > c->shm_bytes ||
            desc.rank > KNPU_MAX_TENSOR_DIMS ||
            (desc.flags & ~KNPU_VALID_TBUF_FL) != 0u) {
          resp.status = KNPU_ERR_INVAL;
          break;
        }
        worker_tensor_t *slot = NULL;
        for (uint32_t i = 0; i < KNPU_MAX_TENSORS; i++) {
          if (!c->tensors[i].in_use) {
            slot = &c->tensors[i];
            break;
          }
        }
        if (!slot) {
          resp.status = KNPU_ERR_NOSPC;
          break;
        }
        memset(slot, 0, sizeof(*slot));
        slot->dmabuf_fd = -1;
        slot->udmabuf_fd = -1;

        if ((desc.flags & KNPU_TBUF_DMABUF) != 0u) {
          if (in_fd < 0) {
            resp.status = KNPU_ERR_INVAL;
            break;
          }
          slot->dmabuf_fd = in_fd;
          in_fd = -1;
          desc.shm_offset = KNPU_SHM_OFFSET_NONE;
        } else {
          uint64_t off = 0u;
          if (!knpu_shm_alloc(&c->shm_alloc, desc.byte_size, &off)) {
            resp.status = KNPU_ERR_NOMEM;
            break;
          }
          desc.shm_offset = off;
        }

        if ((desc.flags & (KNPU_TBUF_DMABUF | KNPU_TBUF_DMA_PIN)) != 0u) {
          int pin_fd = slot->dmabuf_fd;
          uint64_t pin_sz = desc.byte_size;
          if (pin_fd < 0) {
            uint64_t aligned = knpu_align_up_u64(desc.byte_size, c->page_size);
            if (aligned > 0u) {
              int ufd = try_create_udmabuf(c, desc.shm_offset, aligned);
              if (ufd >= 0) {
                slot->udmabuf_fd = ufd;
                slot->udmabuf_size = aligned;
                pin_fd = ufd;
                pin_sz = aligned;
              }
            }
          }
          knpu_buf_view_t v = {
              .ptr = (slot->dmabuf_fd < 0) ? (c->shm_base + desc.shm_offset)
                                           : NULL,
              .byte_size = desc.byte_size,
              .dmabuf_fd = pin_fd,
              .dmabuf_size = pin_sz,
              .flags = desc.flags,
          };
          int32_t pin_rc = backend->ops->dma_pin(backend, &v);
          if (pin_rc != KNPU_OK) {
            if (slot->udmabuf_fd >= 0) {
              close(slot->udmabuf_fd);
              slot->udmabuf_fd = -1;
            }
            if (slot->dmabuf_fd >= 0) {
              close(slot->dmabuf_fd);
              slot->dmabuf_fd = -1;
            } else {
              (void)knpu_shm_free(&c->shm_alloc, desc.shm_offset,
                                  desc.byte_size);
            }
            resp.status = pin_rc;
            break;
          }
          slot->dma_pinned = true;
        }

        slot->in_use = true;
        slot->handle = c->next_handle++;
        slot->desc = desc;
        resp.status = KNPU_OK;
        resp.handle = slot->handle;
        resp.arg0 = desc.shm_offset;
        memcpy(resp_buf, &desc, sizeof(desc));
        out_len = (uint32_t)sizeof(desc);
        break;
      }

      case KNPU_OP_FREE_TENSOR: {
        drain_async(c);
        worker_tensor_t *t = find_tensor(c, req.handle);
        if (!t) {
          resp.status = KNPU_ERR_HANDLE;
          break;
        }
        unpin_and_release_tensor(c, t);
        resp.status = KNPU_OK;
        break;
      }

      case KNPU_OP_LOAD_MODEL: {
        if (in_len < sizeof(struct knpu_load_model_req)) {
          resp.status = KNPU_ERR_INVAL;
          break;
        }
        struct knpu_load_model_req lreq;
        memcpy(&lreq, req_buf, sizeof(lreq));
        if ((lreq.flags & ~KNPU_VALID_LOAD_FL) != 0u || lreq.byte_size == 0u ||
            lreq.byte_size > KNPU_MAX_IN_PAYLOAD) {
          resp.status = KNPU_ERR_INVAL;
          break;
        }
        bool from_shm = (lreq.flags & KNPU_LOAD_FROM_SHM) != 0u;
        bool is_inline = (lreq.flags & KNPU_LOAD_INLINE) != 0u;
        if (from_shm && is_inline) {
          resp.status = KNPU_ERR_INVAL;
          break;
        }

        const void *mdata = NULL;
        size_t msize = (size_t)lreq.byte_size;

        if (from_shm) {
          if (lreq.shm_offset < c->page_size ||
              !knpu_range_within(lreq.shm_offset, lreq.byte_size,
                                 c->shm_bytes)) {
            resp.status = KNPU_ERR_INVAL;
            break;
          }
          mdata = c->shm_base + lreq.shm_offset;
          if (c->vmm_attached_shm) {
            knpu_dcache_clean_inv_range(mdata, msize);
          }
        } else {
          if (lreq.byte_size > (uint64_t)(KNPU_REQ_BUF_CAP - sizeof(lreq)) ||
              (uint64_t)in_len != (uint64_t)sizeof(lreq) + lreq.byte_size) {
            resp.status = KNPU_ERR_INVAL;
            break;
          }
          mdata = req_buf + sizeof(lreq);
        }

        drain_async(c);
        worker_model_t *mslot = NULL;
        for (uint32_t i = 0; i < KNPU_MAX_MODELS; i++) {
          if (!c->models[i].in_use) {
            mslot = &c->models[i];
            break;
          }
        }
        if (!mslot) {
          resp.status = KNPU_ERR_NOSPC;
          break;
        }
        memset(mslot, 0, sizeof(*mslot));
        uint32_t spec_cap = KNPU_MAX_MODEL_IO * 2u;
        resp.status = backend->ops->load_model(
            backend, lreq.model_fmt, mdata, msize, &mslot->backend_model,
            &mslot->info, mslot->specs, &spec_cap);
        if (resp.status == KNPU_OK) {
          mslot->in_use = true;
          mslot->handle = c->next_handle++;
          mslot->spec_count = spec_cap;
          resp.handle = mslot->handle;
          memcpy(resp_buf, &mslot->info, sizeof(mslot->info));
          out_len = (uint32_t)sizeof(mslot->info);
        }
        break;
      }

      case KNPU_OP_UNLOAD_MODEL: {
        drain_async(c);
        worker_model_t *m = find_model(c, req.handle);
        if (!m) {
          resp.status = KNPU_ERR_HANDLE;
          break;
        }
        backend->ops->unload_model(backend, m->backend_model);
        m->in_use = false;
        resp.status = KNPU_OK;
        break;
      }

      case KNPU_OP_GET_MODEL_IO: {
        worker_model_t *m = find_model(c, req.handle);
        if (!m) {
          resp.status = KNPU_ERR_HANDLE;
          break;
        }
        uint64_t bytes64 =
            (uint64_t)m->spec_count * (uint64_t)sizeof(struct knpu_tensor_spec);
        if (bytes64 > KNPU_RESP_BUF_CAP) {
          resp.status = KNPU_ERR_NOSPC;
          break;
        }
        memcpy(resp_buf, m->specs, (size_t)bytes64);
        resp.status = KNPU_OK;
        resp.arg0 = m->spec_count;
        out_len = (uint32_t)bytes64;
        break;
      }

      case KNPU_OP_INFER: {
        uint64_t host_t0 = knpu_now_ns();
        worker_model_t *m = find_model(c, req.handle);
        if (!m) {
          resp.status = KNPU_ERR_HANDLE;
          break;
        }
        if (in_len < sizeof(struct knpu_infer_req)) {
          resp.status = KNPU_ERR_INVAL;
          break;
        }
        struct knpu_infer_req ireq;
        memcpy(&ireq, req_buf, sizeof(ireq));
        if ((ireq.flags & ~KNPU_VALID_INFER_FL) != 0u ||
            ireq.num_inputs > KNPU_MAX_MODEL_IO ||
            ireq.num_outputs > KNPU_MAX_MODEL_IO) {
          resp.status = KNPU_ERR_INVAL;
          break;
        }
        uint32_t total_io = ireq.num_inputs + ireq.num_outputs;
        if ((uint64_t)in_len !=
            (uint64_t)sizeof(ireq) + (uint64_t)total_io * sizeof(uint64_t)) {
          resp.status = KNPU_ERR_INVAL;
          break;
        }

        async_job_t job;
        memset(&job, 0, sizeof(job));
        job.backend_model = m->backend_model;
        job.num_inputs = ireq.num_inputs;
        job.num_outputs = ireq.num_outputs;

        const uint8_t *hptr = req_buf + sizeof(ireq);
        int32_t bind_rc = KNPU_OK;
        for (uint32_t i = 0; i < ireq.num_inputs; i++) {
          uint64_t th = 0u;
          memcpy(&th, hptr + (size_t)i * sizeof(uint64_t), sizeof(th));
          bind_rc = fill_buf_view(c, th, &job.inputs[i]);
          if (bind_rc != KNPU_OK) {
            break;
          }
        }
        for (uint32_t j = 0; j < ireq.num_outputs && bind_rc == KNPU_OK; j++) {
          uint64_t th = 0u;
          memcpy(&th, hptr + (size_t)(ireq.num_inputs + j) * sizeof(uint64_t),
                 sizeof(th));
          bind_rc = fill_buf_view(c, th, &job.outputs[j]);
        }
        if (bind_rc != KNPU_OK) {
          resp.status = bind_rc;
          break;
        }

        if ((ireq.flags & KNPU_INFER_ASYNC) != 0u && c->async_started) {
          pthread_mutex_lock(&c->q_mu);
          if (c->q_count >= KNPU_MAX_ASYNC_Q) {
            pthread_mutex_unlock(&c->q_mu);
            resp.status = KNPU_ERR_BUSY;
            break;
          }
          job.fence_seq = ++c->next_seq;
          __atomic_store_n(&c->comp_slot->submitted_seq, job.fence_seq,
                           __ATOMIC_RELEASE);
          c->q[c->q_tail] = job;
          c->q_tail = (c->q_tail + 1u) % KNPU_MAX_ASYNC_Q;
          c->q_count++;
          pthread_cond_signal(&c->q_cv);
          pthread_mutex_unlock(&c->q_mu);

          struct knpu_infer_resp iresp;
          memset(&iresp, 0, sizeof(iresp));
          iresp.fence_seq = job.fence_seq;
          iresp.host_ns = knpu_now_ns() - host_t0;
          resp.status = KNPU_OK;
          memcpy(resp_buf, &iresp, sizeof(iresp));
          out_len = (uint32_t)sizeof(iresp);
        } else {
          drain_async(c);
          uint64_t seq = ++c->next_seq;
          __atomic_store_n(&c->comp_slot->submitted_seq, seq, __ATOMIC_RELEASE);
          uint64_t start_ns = knpu_now_ns();
          uint64_t dev_ns = 0u;
          if (c->vmm_attached_shm) {
            for (uint32_t i = 0; i < job.num_inputs; i++) {
              knpu_dcache_clean_inv_range(job.inputs[i].ptr,
                                          (size_t)job.inputs[i].byte_size);
            }
          }
          int32_t rc = backend->ops->infer(
              backend, job.backend_model, job.inputs, job.num_inputs,
              job.outputs, job.num_outputs, &dev_ns);
          if (rc == KNPU_OK && c->vmm_attached_shm) {
            for (uint32_t j = 0; j < job.num_outputs; j++) {
              knpu_dcache_clean_range(job.outputs[j].ptr,
                                      (size_t)job.outputs[j].byte_size);
            }
          }
          pthread_mutex_lock(&c->q_mu);
          c->completed_seq = seq;
          c->last_dev_ns = dev_ns;
          c->last_err = rc;
          publish_completion(c, seq, rc, start_ns, start_ns + dev_ns);
          pthread_cond_broadcast(&c->done_cv);
          pthread_mutex_unlock(&c->q_mu);

          struct knpu_infer_resp iresp;
          memset(&iresp, 0, sizeof(iresp));
          iresp.fence_seq = seq;
          iresp.device_ns = dev_ns;
          iresp.host_ns = knpu_now_ns() - host_t0;
          resp.status = rc;
          if (rc == KNPU_OK) {
            memcpy(resp_buf, &iresp, sizeof(iresp));
            out_len = (uint32_t)sizeof(iresp);
          }
        }
        break;
      }

      case KNPU_OP_WAIT_FENCE: {
        uint64_t target_seq = req.arg0;
        uint64_t timeout_ms = req.arg1;
        pthread_mutex_lock(&c->q_mu);
        int wait_rc = 0;
        if (timeout_ms > 0u) {
          struct timespec ts;
          clock_gettime(CLOCK_REALTIME, &ts);
          uint64_t add_sec = timeout_ms / 1000u;
          if (add_sec > 3600u) {
            add_sec = 3600u;
          }
          ts.tv_sec += (time_t)add_sec;
          ts.tv_nsec += (long)((timeout_ms % 1000u) * 1000000u);
          if (ts.tv_nsec >= 1000000000L) {
            ts.tv_sec += 1;
            ts.tv_nsec -= 1000000000L;
          }
          while (c->completed_seq < target_seq && wait_rc == 0) {
            wait_rc = pthread_cond_timedwait(&c->done_cv, &c->q_mu, &ts);
          }
        } else {
          while (c->completed_seq < target_seq) {
            pthread_cond_wait(&c->done_cv, &c->q_mu);
          }
        }
        uint64_t done_seq = c->completed_seq;
        uint64_t last_dev_ns = c->last_dev_ns;
        int32_t last_err = c->last_err;
        pthread_mutex_unlock(&c->q_mu);

        if (done_seq < target_seq) {
          resp.status = KNPU_ERR_TIMEOUT;
        } else {
          struct knpu_infer_resp iresp;
          memset(&iresp, 0, sizeof(iresp));
          iresp.fence_seq = done_seq;
          iresp.device_ns = last_dev_ns;
          resp.status = last_err;
          memcpy(resp_buf, &iresp, sizeof(iresp));
          out_len = (uint32_t)sizeof(iresp);
        }
        break;
      }

      case KNPU_OP_TELEMETRY: {
        struct knpu_telemetry telem;
        resp.status = backend->ops->telemetry(backend, &telem);
        if (resp.status == KNPU_OK) {
          memcpy(resp_buf, &telem, sizeof(telem));
          out_len = (uint32_t)sizeof(telem);
        }
        break;
      }

      default:
        resp.status = KNPU_ERR_UNSUPP;
        break;
    }

    if (in_fd >= 0) {
      close(in_fd);
    }
    resp.extra_len = out_len;
    if (knpu_ipc_send(conn_fd, &resp, (uint32_t)sizeof(resp), resp_buf, out_len,
                      out_fd) != 0) {
      break;
    }
    if (req.opcode == KNPU_OP_CLIENT_CLOSE && !c->vmm_attached_shm) {
      break;
    }
  }

  if (c->shm_ready) {
    client_destroy(c);
  }
  free(c);
  free(req_buf);
  free(resp_buf);
}

static int run_probe(const char *backend_name, uint64_t shm_bytes) {
  knpu_backend_t *b = NULL;
  int32_t rc = KNPU_ERR_UNSUPP;
  if (strcmp(backend_name, "hailort") == 0) {
    rc = knpu_backend_hailort_create(&b);
  } else if (strcmp(backend_name, "sim") == 0) {
    rc = knpu_backend_sim_create(&b);
  } else {
    rc = knpu_backend_hailort_create(&b);
    if (rc != KNPU_OK) {
      rc = knpu_backend_sim_create(&b);
    }
  }
  if (rc != KNPU_OK || !b) {
    printf("{\"available\":false,\"backend\":\"%s\",\"error\":%d}\n",
           backend_name, rc);
    return 1;
  }
  struct knpu_caps caps;
  struct knpu_telemetry telem;
  (void)b->ops->query_caps(b, shm_bytes, &caps);
  (void)b->ops->telemetry(b, &telem);
  printf("{\"available\":true,\"backend\":\"%s\",\"name\":\"%s\","
         "\"vendor\":\"%s\",\"arch\":\"%s\",\"fw_version\":\"%s\","
         "\"peak_gops_int8\":%u,\"clock_mhz\":%u,\"page_size\":%u,"
         "\"features\":\"0x%llx\",\"model_fmt_mask\":\"0x%llx\","
         "\"temp0_mc\":%d,\"temp1_mc\":%d,\"telem_flags\":\"0x%x\"}\n",
         b->ops->backend_name, caps.name, caps.vendor, caps.arch,
         caps.fw_version, caps.peak_gops_int8, caps.core_clock_mhz,
         caps.host_page_size, (unsigned long long)caps.features,
         (unsigned long long)caps.model_fmt_mask, telem.temp0_mc,
         telem.temp1_mc, telem.valid_flags);
  b->ops->destroy(b);
  return 0;
}

int main(int argc, char **argv) {
  const char *sock_path = "/tmp/knpu.sock";
  const char *backend_name = "auto";
  int passed_fd = -1;
  uint64_t shm_mb = 128u;
  bool probe = false;
  bool once = false;

  for (int i = 1; i < argc; i++) {
    if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
      sock_path = argv[++i];
    } else if (strcmp(argv[i], "--fd") == 0 && i + 1 < argc) {
      char *end = NULL;
      long v = strtol(argv[++i], &end, 10);
      if (!end || *end != '\0' || v < 0 || v > 1024 * 1024) {
        fprintf(stderr, "knpu-worker: invalid --fd value\n");
        return 2;
      }
      passed_fd = (int)v;
    } else if (strcmp(argv[i], "--backend") == 0 && i + 1 < argc) {
      backend_name = argv[++i];
    } else if (strcmp(argv[i], "--shm-mb") == 0 && i + 1 < argc) {
      char *end = NULL;
      unsigned long long v = strtoull(argv[++i], &end, 10);
      if (!end || *end != '\0' || v == 0u || v > KNPU_MAX_SHM_MIB) {
        fprintf(stderr, "knpu-worker: invalid --shm-mb (1..%u)\n",
                KNPU_MAX_SHM_MIB);
        return 2;
      }
      shm_mb = (uint64_t)v;
    } else if (strcmp(argv[i], "--probe") == 0) {
      probe = true;
    } else if (strcmp(argv[i], "--once") == 0) {
      once = true;
    } else {
      fprintf(stderr,
              "Usage: %s [--fd N | --socket PATH] [--backend auto|hailort|sim] "
              "[--shm-mb N] [--probe] [--once]\n",
              argv[0]);
      return 2;
    }
  }

  uint64_t shm_bytes = shm_mb * 1024ULL * 1024ULL;
  if (probe) {
    return run_probe(backend_name, shm_bytes);
  }

  knpu_backend_t *backend = NULL;
  int32_t rc = KNPU_ERR_UNSUPP;
  if (strcmp(backend_name, "hailort") == 0) {
    rc = knpu_backend_hailort_create(&backend);
  } else if (strcmp(backend_name, "sim") == 0) {
    rc = knpu_backend_sim_create(&backend);
  } else {
    rc = knpu_backend_hailort_create(&backend);
    if (rc != KNPU_OK) {
      rc = knpu_backend_sim_create(&backend);
    }
  }
  if (rc != KNPU_OK || !backend) {
    fprintf(stderr, "knpu-worker: failed to open backend '%s' (rc=%d)\n",
            backend_name, rc);
    return 1;
  }

  signal(SIGINT, on_signal);
  signal(SIGTERM, on_signal);
  signal(SIGPIPE, SIG_IGN);

  if (passed_fd >= 0) {
    (void)fcntl(passed_fd, F_SETFD, FD_CLOEXEC);
    fprintf(stderr, "knpu-worker: attached on fd=%d (backend=%s)\n", passed_fd,
            backend->ops->backend_name);
    fflush(stderr);
    handle_client(passed_fd, backend, shm_bytes, 1u);
    close(passed_fd);
    backend->ops->destroy(backend);
    return 0;
  }

  int srv = -1;
#ifdef SOCK_CLOEXEC
  srv = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
#else
  srv = socket(AF_UNIX, SOCK_STREAM, 0);
  if (srv >= 0) {
    (void)fcntl(srv, F_SETFD, FD_CLOEXEC);
  }
#endif
  if (srv < 0) {
    perror("socket");
    backend->ops->destroy(backend);
    return 1;
  }

  struct sockaddr_un addr;
  memset(&addr, 0, sizeof(addr));
  addr.sun_family = AF_UNIX;
  if (!sock_path || strlen(sock_path) >= sizeof(addr.sun_path)) {
    fprintf(stderr, "knpu-worker: socket path invalid or too long\n");
    close(srv);
    backend->ops->destroy(backend);
    return 1;
  }
  memcpy(addr.sun_path, sock_path, strlen(sock_path) + 1u);
  unlink(sock_path);

  if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
      listen(srv, 8) != 0) {
    perror("bind/listen");
    close(srv);
    backend->ops->destroy(backend);
    return 1;
  }

  fprintf(stderr, "knpu-worker: ready on %s (backend=%s, shm=%llu MiB)\n",
          sock_path, backend->ops->backend_name, (unsigned long long)shm_mb);
  fflush(stderr);

  uint32_t next_cid = 1u;
  while (!g_stop) {
#if defined(__linux__)
    int conn = accept4(srv, NULL, NULL, SOCK_CLOEXEC);
#else
    int conn = accept(srv, NULL, NULL);
    if (conn >= 0) {
      (void)fcntl(conn, F_SETFD, FD_CLOEXEC);
    }
#endif
    if (conn < 0) {
      if (errno == EINTR) {
        continue;
      }
      break;
    }
    handle_client(conn, backend, shm_bytes, next_cid++);
    close(conn);
    if (once) {
      break;
    }
  }

  close(srv);
  unlink(sock_path);
  backend->ops->destroy(backend);
  return 0;
}
