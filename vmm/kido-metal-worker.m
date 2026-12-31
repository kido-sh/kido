/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Native macOS Apple Silicon Metal UDS worker process (kido-metal-worker).
 * Speaks the kmtl_proto.h UDS + shared BAR4 + KDMB headless display mailbox +
 * KMST v1 checkpoint/restore protocol used by vmm-linux (kido-vmm-hvf).
 */
#import "metal.h"
#import "metal_checkpoint.h"
#import "metal_display.h"
#import "metal_graphics.h"
#import "metal_iosurface.h"
#import "metal_raytracing.h"

#include "../vmm-linux/gpu-worker/core/kmtl_core_display.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <os/lock.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

enum {
  KMTL_FRAME_GUEST_RPC = 0u,
  KMTL_FRAME_VMM_RESET = 1u,
  KMTL_FRAME_GUEST_RPC_PREFLUSHED = 2u,
  KMTL_FRAME_CHECKPOINT = 3u,
  KMTL_FRAME_RESTORE = 4u,
  KMTL_FRAME_CHECKPOINT_FD = 5u,
  KMTL_FRAME_RESTORE_FD = 6u,
  KMTL_FRAME_GUEST_RPC_FD = 7u,
  KMTL_FRAME_VMM_QUIESCE = 8u,
};

#define KMTL_WORKER_MAX_SHM_BYTES (64ULL << 30)
#define KMTL_WORKER_MIN_SHM_BYTES (64ULL << 20)
#define KMTL_WORKER_DARWIN_PAGE   16384u
#define KMTL_WORKER_CAP_TIMEOUT_MS 3600000ULL

static bool g_verbose_log = false;

void kido_vmm_logf(const char *fmt, ...) {
  if (!g_verbose_log) return;
  va_list ap;
  va_start(ap, fmt);
  fprintf(stderr, "kido-metal-worker: ");
  vfprintf(stderr, fmt, ap);
  fprintf(stderr, "\n");
  va_end(ap);
}

#if defined(__MAC_27_0)

static bool write_full(int fd, const void *buf, size_t n) {
  const uint8_t *p = (const uint8_t *)buf;
  size_t done = 0;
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

static bool read_full(int fd, void *buf, size_t n) {
  uint8_t *p = (uint8_t *)buf;
  size_t done = 0;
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

static bool recv_frame_header(int fd, void *buf, size_t len, int *out_fd) {
  uint8_t *p = (uint8_t *)buf;
  size_t done = 0;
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
    msg.msg_controllen = (socklen_t)sizeof(cbuf.raw);
    ssize_t r = recvmsg(fd, &msg, 0);
    if (r < 0) {
      if (errno == EINTR) continue;
      if (got_fd >= 0) close(got_fd);
      return false;
    }
    if ((msg.msg_flags & MSG_CTRUNC) != 0) cmsg_trunc = true;
    for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg); cmsg != NULL; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
      if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS) {
        size_t payload = (cmsg->cmsg_len >= CMSG_LEN(0)) ? (size_t)(cmsg->cmsg_len - CMSG_LEN(0)) : 0u;
        size_t nfds = payload / sizeof(int);
        const uint8_t *fd_bytes = (const uint8_t *)CMSG_DATA(cmsg);
        for (size_t i = 0; i < nfds; i++) {
          int f = -1;
          memcpy(&f, fd_bytes + i * sizeof(int), sizeof(int));
          if (f < 0) continue;
          (void)fcntl(f, F_SETFD, FD_CLOEXEC);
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

static bool send_resp(int fd, struct kmtl_resp_hdr resp, const void *extra, uint32_t extra_len, uint32_t out_cap) {
  if (extra_len > out_cap) extra_len = out_cap;
  if (extra_len > KMTL_MAX_OUT_PAYLOAD) extra_len = KMTL_MAX_OUT_PAYLOAD;
  resp.extra_len = extra ? extra_len : 0u;
  if (!write_full(fd, &resp, sizeof(resp))) return false;
  if (resp.extra_len > 0 && !write_full(fd, extra, resp.extra_len)) return false;
  return true;
}

static bool send_vmm_blob_resp(int fd, struct kmtl_resp_hdr resp, const void *extra, uint32_t extra_len,
                               uint32_t out_cap) {
  uint32_t max_len = (out_cap > 0u && out_cap < KMTL_MAX_IN_PAYLOAD) ? out_cap : KMTL_MAX_IN_PAYLOAD;
  if (extra_len > max_len) {
    struct kmtl_resp_hdr err = {0};
    err.status = KMTL_ERR_NOMEM;
    return write_full(fd, &err, sizeof(err));
  }
  resp.extra_len = extra ? extra_len : 0u;
  if (!write_full(fd, &resp, sizeof(resp))) return false;
  if (resp.extra_len > 0 && !write_full(fd, extra, resp.extra_len)) return false;
  return true;
}

static bool send_err(int fd, int32_t status, const char *msg, uint32_t out_cap) {
  struct kmtl_resp_hdr resp;
  memset(&resp, 0, sizeof(resp));
  resp.status = status;
  uint32_t len = msg ? (uint32_t)strlen(msg) : 0u;
  return send_resp(fd, resp, msg, len, out_cap);
}

static int create_unlinked_temp_fd(void) {
  const char *tmp = getenv("TMPDIR");
  if (!tmp || tmp[0] == '\0') tmp = "/tmp";
  char tmpl[PATH_MAX];
  int n = snprintf(tmpl, sizeof(tmpl), "%s/kido-metal-ckpt-XXXXXX", tmp);
  if (n < 0 || (size_t)n >= sizeof(tmpl)) return -1;
  int fd = mkstemp(tmpl);
  if (fd < 0) return -1;
  unlink(tmpl);
  (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
  return fd;
}

/* VirtIO queue element adapter bridging one UDS RPC frame into KidoMetalDevice. */
API_AVAILABLE(macos(27.0))
@interface KidoWorkerElem : NSObject {
@public
  const uint8_t *_reqPtr;
  NSUInteger _reqLen;
  NSUInteger _readPos;
  NSMutableData *_writeData;
  NSUInteger _writeCap;
  dispatch_semaphore_t _doneSem;
}
- (instancetype)initWithReqHdr:(const struct kmtl_req_hdr *)hdr
                       payload:(const uint8_t *_Nullable)payload
                    payloadLen:(uint32_t)payloadLen
                      writeCap:(NSUInteger)writeCap;
@end

@implementation KidoWorkerElem {
  NSMutableData *_readBuf;
}

- (instancetype)initWithReqHdr:(const struct kmtl_req_hdr *)hdr
                       payload:(const uint8_t *_Nullable)payload
                    payloadLen:(uint32_t)payloadLen
                      writeCap:(NSUInteger)writeCap {
  self = [super init];
  if (self) {
    NSUInteger total = sizeof(*hdr) + (NSUInteger)payloadLen;
    _readBuf = [NSMutableData dataWithLength:total];
    uint8_t *dst = (uint8_t *)_readBuf.mutableBytes;
    memcpy(dst, hdr, sizeof(*hdr));
    if (payload && payloadLen > 0) {
      memcpy(dst + sizeof(*hdr), payload, payloadLen);
    }
    _reqPtr = (const uint8_t *)_readBuf.bytes;
    _reqLen = total;
    _readPos = 0;
    _writeCap = writeCap;
    _writeData = [NSMutableData dataWithCapacity:MIN(writeCap, (NSUInteger)4096)];
    _doneSem = dispatch_semaphore_create(0);
  }
  return self;
}

- (NSUInteger)readBuffersAvailableByteCount {
  return (_readPos <= _reqLen) ? (_reqLen - _readPos) : 0;
}

- (BOOL)readBytesIntoBuffer:(void *)buf exactLength:(NSUInteger)length error:(NSError **)errOut {
  if (length > [self readBuffersAvailableByteCount]) {
    if (errOut) {
      *errOut = [NSError errorWithDomain:@"sh.kido.metal.worker"
                                    code:EINVAL
                                userInfo:@{NSLocalizedDescriptionKey : @"truncated request"}];
    }
    return NO;
  }
  if (length > 0) {
    memcpy(buf, _reqPtr + _readPos, length);
    _readPos += length;
  }
  return YES;
}

- (nullable NSData *)readBytesWithExactLength:(NSUInteger)length error:(NSError **)errOut {
  if (length > [self readBuffersAvailableByteCount]) {
    if (errOut) {
      *errOut = [NSError errorWithDomain:@"sh.kido.metal.worker"
                                    code:EINVAL
                                userInfo:@{NSLocalizedDescriptionKey : @"truncated request"}];
    }
    return nil;
  }
  NSData *sub = [NSData dataWithBytes:_reqPtr + _readPos length:length];
  _readPos += length;
  return sub;
}

- (NSUInteger)writeBuffersAvailableByteCount {
  return (_writeData.length <= _writeCap) ? (_writeCap - _writeData.length) : 0;
}

- (BOOL)writeBuffer:(const void *)buf exactLength:(NSUInteger)length error:(NSError **)errOut {
  if (length > [self writeBuffersAvailableByteCount]) {
    if (errOut) {
      *errOut = [NSError errorWithDomain:@"sh.kido.metal.worker"
                                    code:ENOSPC
                                userInfo:@{NSLocalizedDescriptionKey : @"response buffer full"}];
    }
    return NO;
  }
  if (length > 0) {
    [_writeData appendBytes:buf length:length];
  }
  return YES;
}

- (void)returnToQueue {
  dispatch_semaphore_signal(_doneSem);
}

@end

static bool parse_u64_arg(const char *s, uint64_t *out) {
  if (!s || s[0] < '0' || s[0] > '9') return false;
  errno = 0;
  char *end = NULL;
  unsigned long long v = strtoull(s, &end, 10);
  if (errno != 0 || !end || *end != '\0') return false;
  *out = (uint64_t)v;
  return true;
}

static bool parse_u32_arg(const char *s, uint32_t *out) {
  uint64_t v = 0;
  if (!parse_u64_arg(s, &v) || v > UINT32_MAX) return false;
  *out = (uint32_t)v;
  return true;
}

static bool parse_fd_arg(const char *s, int *out) {
  if (!s || s[0] < '0' || s[0] > '9') return false;
  errno = 0;
  char *end = NULL;
  long v = strtol(s, &end, 10);
  if (errno != 0 || !end || *end != '\0' || v < 0 || v > INT_MAX) return false;
  *out = (int)v;
  return true;
}

static bool parse_display_size(const char *s, uint32_t *out_w, uint32_t *out_h) {
  if (!s) return false;
  const char *x = strchr(s, 'x');
  if (!x) x = strchr(s, 'X');
  if (!x || x == s || x[1] == '\0') return false;
  char wb[32];
  size_t wlen = (size_t)(x - s);
  if (wlen >= sizeof(wb)) return false;
  memcpy(wb, s, wlen);
  wb[wlen] = '\0';
  uint32_t w = 0, h = 0;
  if (!parse_u32_arg(wb, &w) || !parse_u32_arg(x + 1, &h)) return false;
  if (w < 64u || h < 64u || w > 8192u || h > 8192u) return false;
  *out_w = w;
  *out_h = h;
  return true;
}

static bool match_flag_val(int argc, char **argv, int *idx, const char *flag, const char **out_val) {
  const char *arg = argv[*idx];
  size_t flen = strlen(flag);
  if (strcmp(arg, flag) == 0) {
    if (*idx + 1 >= argc) return false;
    *out_val = argv[++(*idx)];
    return true;
  }
  if (strncmp(arg, flag, flen) == 0 && arg[flen] == '=') {
    *out_val = arg + flen + 1;
    return true;
  }
  return false;
}

static NSString *resolve_default_cache_dir(void) {
  const char *explicit_dir = getenv("KIDO_METAL_CACHE_DIR");
  if (explicit_dir && explicit_dir[0] != '\0') {
    return @(explicit_dir);
  }
  const char *xdg = getenv("XDG_CACHE_HOME");
  if (xdg && xdg[0] != '\0') {
    return [[@(xdg) stringByAppendingPathComponent:@"kido"] stringByAppendingPathComponent:@"metal"];
  }
  const char *home = getenv("HOME");
  if (home && home[0] != '\0') {
    return [[[@(home) stringByAppendingPathComponent:@".cache"]
        stringByAppendingPathComponent:@"kido"] stringByAppendingPathComponent:@"metal"];
  }
  return nil;
}

API_AVAILABLE(macos(27.0))
@interface KidoWorkerDisplayMailbox : NSObject {
  os_unfair_lock _lock;
  kido_vk_display_t _mb;
  BOOL _initialized;
  BOOL _closed;
}
- (BOOL)openWithWidth:(uint32_t)w height:(uint32_t)h frameFD:(int)frameFD notifyFD:(int)notifyFD;
- (BOOL)shouldReadbackAtNs:(uint64_t)nowNs syncNeeded:(BOOL *)syncNeededOut;
- (void)publishWidth:(uint32_t)w
              height:(uint32_t)h
      mtlPixelFormat:(uint32_t)pf
         bytesPerRow:(uint32_t)bpr
              pixels:(const uint8_t *)pixels
             dataLen:(size_t)dataLen
         timestampUs:(uint64_t)tsUs;
- (void)close;
@end

API_AVAILABLE(macos(27.0))
@implementation KidoWorkerDisplayMailbox

- (instancetype)init {
  self = [super init];
  if (self) {
    _lock = OS_UNFAIR_LOCK_INIT;
    memset(&_mb, 0, sizeof(_mb));
    _mb.frame_fd = -1;
    _mb.notify_fd = -1;
  }
  return self;
}

- (BOOL)openWithWidth:(uint32_t)w height:(uint32_t)h frameFD:(int)frameFD notifyFD:(int)notifyFD {
  os_unfair_lock_lock(&_lock);
  if (_initialized || _closed) {
    os_unfair_lock_unlock(&_lock);
    return NO;
  }
  bool ok = kido_vk_display_init(&_mb, w, h, frameFD, notifyFD);
  if (ok) _initialized = YES;
  os_unfair_lock_unlock(&_lock);
  return ok ? YES : NO;
}

- (BOOL)shouldReadbackAtNs:(uint64_t)nowNs syncNeeded:(BOOL *)syncNeededOut {
  os_unfair_lock_lock(&_lock);
  if (!_initialized || _closed) {
    os_unfair_lock_unlock(&_lock);
    if (syncNeededOut) *syncNeededOut = NO;
    return NO;
  }
  bool sync_needed = false;
  bool ok = kido_vk_display_should_readback(&_mb, nowNs, false, &sync_needed);
  os_unfair_lock_unlock(&_lock);
  if (syncNeededOut) *syncNeededOut = sync_needed ? YES : NO;
  return ok ? YES : NO;
}

- (void)publishWidth:(uint32_t)w
              height:(uint32_t)h
      mtlPixelFormat:(uint32_t)pf
         bytesPerRow:(uint32_t)bpr
              pixels:(const uint8_t *)pixels
             dataLen:(size_t)dataLen
         timestampUs:(uint64_t)tsUs {
  os_unfair_lock_lock(&_lock);
  if (_initialized && !_closed) {
    (void)kido_vk_display_publish(&_mb, w, h, pf, bpr, pixels, dataLen, tsUs);
  }
  os_unfair_lock_unlock(&_lock);
}

- (void)close {
  os_unfair_lock_lock(&_lock);
  _closed = YES;
  if (_initialized) {
    kido_vk_display_destroy(&_mb);
    _initialized = NO;
  }
  os_unfair_lock_unlock(&_lock);
}

- (void)dealloc {
  [self close];
}

@end

API_AVAILABLE(macos(27.0))
static void attach_mailbox_to_display(KidoMetalDisplay *disp,
                                      KidoWorkerDisplayMailbox *mailbox) {
  if (!disp || !mailbox) return;
  disp.shouldReadbackFrame = ^BOOL(uint64_t nowNs, BOOL *syncNeededOut) {
    return [mailbox shouldReadbackAtNs:nowNs syncNeeded:syncNeededOut];
  };
  disp.onReadbackPixels = ^(uint32_t width,
                            uint32_t height,
                            uint32_t mtlPixelFormat,
                            uint32_t bytesPerRow,
                            const uint8_t *pixels,
                            size_t dataLen,
                            uint64_t timestampUs) {
    [mailbox publishWidth:width
                   height:height
           mtlPixelFormat:mtlPixelFormat
              bytesPerRow:bytesPerRow
                   pixels:pixels
                  dataLen:dataLen
              timestampUs:timestampUs];
  };
}

API_AVAILABLE(macos(27.0))
static bool dispatch_guest_rpc(KidoMetalDevice *dev,
                               int sock_fd,
                               const struct kmtl_req_hdr *req,
                               const uint8_t *in_buf,
                               uint32_t in_len,
                               uint32_t out_cap) {
  @autoreleasepool {
    uint32_t clamped_cap = (out_cap > KMTL_MAX_OUT_PAYLOAD) ? KMTL_MAX_OUT_PAYLOAD : out_cap;
    KidoWorkerElem *elem = [[KidoWorkerElem alloc] initWithReqHdr:req
                                                          payload:in_buf
                                                       payloadLen:in_len
                                                         writeCap:sizeof(struct kmtl_resp_hdr) + clamped_cap];
    dispatch_async(dev.deviceQueue, ^{
      [dev handleElement:(VZVirtioQueueElement *)elem];
    });
    dispatch_semaphore_wait(elem->_doneSem, DISPATCH_TIME_FOREVER);

    if (elem->_writeData.length < sizeof(struct kmtl_resp_hdr)) {
      return send_err(sock_fd, KMTL_ERR_IO, "worker produced empty response", clamped_cap);
    }
    struct kmtl_resp_hdr resp = {0};
    memcpy(&resp, elem->_writeData.bytes, sizeof(resp));
    const uint8_t *extra = (elem->_writeData.length > sizeof(resp))
                               ? ((const uint8_t *)elem->_writeData.bytes + sizeof(resp))
                               : NULL;
    uint32_t extra_len = (uint32_t)(elem->_writeData.length - sizeof(resp));
    if (g_verbose_log && resp.status != KMTL_OK) {
      int msg_len = (extra_len > 200u) ? 200 : (int)extra_len;
      kido_vmm_logf("RPC error op=%u cid=%u handle=%llu status=%d msg=%.*s",
                    req->opcode, req->client_id, (unsigned long long)req->handle,
                    resp.status, msg_len, extra ? (const char *)extra : "");
    }
    return send_resp(sock_fd, resp, extra, extra_len, clamped_cap);
  }
}

API_AVAILABLE(macos(27.0))
static bool handle_frame(KidoMetalDevice *dev,
                         int sock_fd,
                         uint8_t frame_kind,
                         const struct kmtl_req_hdr *req,
                         const uint8_t *in_buf,
                         uint32_t in_len,
                         uint32_t out_cap,
                         int *passed_fd) {
  if (frame_kind == KMTL_FRAME_VMM_RESET) {
    NSError *err = nil;
    if (![dev resetForWorkerWithError:&err]) {
      return send_err(sock_fd, KMTL_ERR_GPU, err.localizedDescription.UTF8String ?: "GPU reset failed", out_cap);
    }
    struct kmtl_resp_hdr resp = {0};
    return send_resp(sock_fd, resp, NULL, 0, out_cap);
  }

  if (frame_kind == KMTL_FRAME_VMM_QUIESCE) {
    struct kmtl_resp_hdr resp = {0};
    return send_resp(sock_fd, resp, NULL, 0, out_cap);
  }

  if (frame_kind == KMTL_FRAME_CHECKPOINT_FD) {
    if (!passed_fd || *passed_fd < 0) {
      return send_err(sock_fd, KMTL_ERR_INVAL, "missing checkpoint fd", out_cap);
    }
    int ckpt_fd = *passed_fd;
    uint64_t drain_ms = req->handle;
    uint32_t slot_id = (uint32_t)req->arg0;
    uint32_t slot_gen = (uint32_t)(req->arg1 >> 32);
    if (slot_gen == 0u) slot_gen = 1u;
    NSError *err = nil;
    kmst_stats_t stats = {0};
    if (![dev checkpointForWorkerFD:ckpt_fd
                             slotId:slot_id
                            slotGen:slot_gen
                     drainTimeoutMs:drain_ms
                              stats:&stats
                              error:&err]) {
      int32_t code = (err.code == EBUSY) ? KMTL_ERR_BUSY : KMTL_ERR_IO;
      return send_err(sock_fd, code, err.localizedDescription.UTF8String ?: "checkpoint failed", out_cap);
    }
    struct kmtl_resp_hdr resp = {0};
    resp.arg0 = stats.state_bytes;
    return send_resp(sock_fd, resp, NULL, 0, out_cap);
  }

  if (frame_kind == KMTL_FRAME_CHECKPOINT) {
    int tmp_fd = create_unlinked_temp_fd();
    if (tmp_fd < 0) {
      return send_err(sock_fd, KMTL_ERR_IO, "failed to create temp checkpoint fd", out_cap);
    }
    uint64_t drain_ms = req->handle;
    uint32_t slot_id = (uint32_t)req->arg0;
    uint32_t slot_gen = (uint32_t)(req->arg1 >> 32);
    if (slot_gen == 0u) slot_gen = 1u;
    NSError *err = nil;
    kmst_stats_t stats = {0};
    if (![dev checkpointForWorkerFD:tmp_fd
                             slotId:slot_id
                            slotGen:slot_gen
                     drainTimeoutMs:drain_ms
                              stats:&stats
                              error:&err]) {
      close(tmp_fd);
      int32_t code = (err.code == EBUSY) ? KMTL_ERR_BUSY : KMTL_ERR_IO;
      return send_err(sock_fd, code, err.localizedDescription.UTF8String ?: "checkpoint failed", out_cap);
    }
    struct stat st;
    if (fstat(tmp_fd, &st) != 0 || st.st_size < 0 || (uint64_t)st.st_size > KMTL_MAX_IN_PAYLOAD) {
      close(tmp_fd);
      return send_err(sock_fd, KMTL_ERR_NOMEM, "checkpoint exceeds legacy blob limit", out_cap);
    }
    size_t sz = (size_t)st.st_size;
    uint8_t *blob = (uint8_t *)malloc(sz ? sz : 1u);
    if (!blob) {
      close(tmp_fd);
      return send_err(sock_fd, KMTL_ERR_NOMEM, "out of memory reading checkpoint", out_cap);
    }
    bool rd_ok = (lseek(tmp_fd, 0, SEEK_SET) == 0) && (sz == 0 || read_full(tmp_fd, blob, sz));
    close(tmp_fd);
    if (!rd_ok) {
      free(blob);
      return send_err(sock_fd, KMTL_ERR_IO, "read temp checkpoint failed", out_cap);
    }
    struct kmtl_resp_hdr resp = {0};
    bool ok = send_vmm_blob_resp(sock_fd, resp, blob, (uint32_t)sz, out_cap);
    free(blob);
    return ok;
  }

  if (frame_kind == KMTL_FRAME_RESTORE_FD) {
    if (!passed_fd || *passed_fd < 0) {
      return send_err(sock_fd, KMTL_ERR_INVAL, "missing restore fd", out_cap);
    }
    uint32_t slot_id = (uint32_t)req->arg0;
    NSError *err = nil;
    kmst_stats_t stats = {0};
    if (![dev restoreForWorkerFD:*passed_fd slotId:slot_id stats:&stats error:&err]) {
      return send_err(sock_fd, KMTL_ERR_IO, err.localizedDescription.UTF8String ?: "restore failed", out_cap);
    }
    struct kmtl_resp_hdr resp = {0};
    resp.arg0 = stats.lib_cache_hits;
    resp.arg1 = stats.pso_cache_hits;
    return send_resp(sock_fd, resp, NULL, 0, out_cap);
  }

  if (frame_kind == KMTL_FRAME_RESTORE) {
    int tmp_fd = create_unlinked_temp_fd();
    if (tmp_fd < 0) {
      return send_err(sock_fd, KMTL_ERR_IO, "failed to create temp restore fd", out_cap);
    }
    if (in_len > 0 && !write_full(tmp_fd, in_buf, in_len)) {
      close(tmp_fd);
      return send_err(sock_fd, KMTL_ERR_IO, "failed to write temp restore blob", out_cap);
    }
    uint32_t slot_id = (uint32_t)req->arg0;
    NSError *err = nil;
    kmst_stats_t stats = {0};
    BOOL ok = [dev restoreForWorkerFD:tmp_fd slotId:slot_id stats:&stats error:&err];
    close(tmp_fd);
    if (!ok) {
      return send_err(sock_fd, KMTL_ERR_IO, err.localizedDescription.UTF8String ?: "restore failed", out_cap);
    }
    struct kmtl_resp_hdr resp = {0};
    resp.arg0 = stats.lib_cache_hits;
    resp.arg1 = stats.pso_cache_hits;
    return send_resp(sock_fd, resp, NULL, 0, out_cap);
  }

  if (frame_kind != KMTL_FRAME_GUEST_RPC && frame_kind != KMTL_FRAME_GUEST_RPC_PREFLUSHED) {
    return send_err(sock_fd, KMTL_ERR_INVAL, "unknown frame kind", out_cap);
  }
  if (req->magic != KMTL_MAGIC || req->version != KMTL_PROTO_VERSION) {
    return send_err(sock_fd, KMTL_ERR_INVAL, "bad magic or protocol version", out_cap);
  }
  return dispatch_guest_rpc(dev, sock_fd, req, in_buf, in_len, out_cap);
}

static int run_probe(void) {
  @autoreleasepool {
    id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
    return dev != nil ? 0 : 1;
  }
}

API_AVAILABLE(macos(27.0))
static bool selftest_rpc(KidoMetalDevice *dev,
                         uint32_t opcode,
                         uint32_t client_id,
                         uint64_t handle,
                         uint64_t arg0,
                         uint64_t arg1,
                         const void *payload,
                         uint32_t payload_len,
                         struct kmtl_resp_hdr *resp_out,
                         NSMutableData **extra_out) {
  struct kmtl_req_hdr req = {0};
  req.magic = KMTL_MAGIC;
  req.version = KMTL_PROTO_VERSION;
  req.opcode = opcode;
  req.client_id = client_id;
  req.handle = handle;
  req.arg0 = arg0;
  req.arg1 = arg1;
  KidoWorkerElem *elem = [[KidoWorkerElem alloc] initWithReqHdr:&req
                                                        payload:(const uint8_t *)payload
                                                     payloadLen:payload_len
                                                       writeCap:sizeof(struct kmtl_resp_hdr) + 65536u];
  dispatch_async(dev.deviceQueue, ^{
    [dev handleElement:(VZVirtioQueueElement *)elem];
  });
  dispatch_semaphore_wait(elem->_doneSem, DISPATCH_TIME_FOREVER);
  if (elem->_writeData.length < sizeof(struct kmtl_resp_hdr)) return false;
  memcpy(resp_out, elem->_writeData.bytes, sizeof(*resp_out));
  if (extra_out) {
    if (elem->_writeData.length > sizeof(*resp_out)) {
      *extra_out = [NSMutableData dataWithBytes:(const uint8_t *)elem->_writeData.bytes + sizeof(*resp_out)
                                         length:elem->_writeData.length - sizeof(*resp_out)];
    } else {
      *extra_out = [NSMutableData data];
    }
  }
  return true;
}

API_AVAILABLE(macos(27.0))
static int run_selftest_v27(void) {
  @autoreleasepool {
    id<MTLDevice> gpu = MTLCreateSystemDefaultDevice();
    if (!gpu) {
      fprintf(stderr, "selftest: no Metal GPU available\n");
      return 1;
    }

    const uint64_t shm_bytes = KMTL_WORKER_MIN_SHM_BYTES;
    char shm_name[32];
    snprintf(shm_name, sizeof(shm_name), "/kmw-st-%d", (int)getpid());
    int shm_fd = shm_open(shm_name, O_RDWR | O_CREAT | O_EXCL, 0600);
    if (shm_fd < 0) {
      perror("selftest shm_open");
      return 1;
    }
    shm_unlink(shm_name);
    if (ftruncate(shm_fd, (off_t)shm_bytes) != 0) {
      perror("selftest ftruncate");
      close(shm_fd);
      return 1;
    }
    void *shm_base = mmap(NULL, (size_t)shm_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    if (shm_base == MAP_FAILED) {
      perror("selftest mmap");
      close(shm_fd);
      return 1;
    }

    /* Set up KDMB headless display mailbox + notify pipe. */
    const uint32_t slot_bytes = 256u * 1024u;
    const size_t mb_size =
        KIDO_DISP_MAILBOX_HDR_LEN + KIDO_DISP_MAILBOX_SLOTS * (KIDO_DISP_SLOT_HDR_LEN + slot_bytes);
    int mb_fd = create_unlinked_temp_fd();
    assert(mb_fd >= 0 && ftruncate(mb_fd, (off_t)mb_size) == 0);
    uint8_t *mb_map = (uint8_t *)mmap(NULL, mb_size, PROT_READ | PROT_WRITE, MAP_SHARED, mb_fd, 0);
    assert(mb_map != MAP_FAILED);
    kido_disp_mailbox_hdr_t *mh = (kido_disp_mailbox_hdr_t *)mb_map;
    mh->magic = KIDO_DISP_MAILBOX_MAGIC;
    mh->version = KIDO_DISP_MAILBOX_VERSION;
    mh->max_slot_bytes = slot_bytes;
    mh->default_width = 64u;
    mh->default_height = 64u;
    mh->flags = KIDO_DISP_MB_FLAG_DEMAND_AWARE;
    mh->slot_offsets[0] = KIDO_DISP_MAILBOX_HDR_LEN;
    mh->slot_offsets[1] = KIDO_DISP_MAILBOX_HDR_LEN + KIDO_DISP_SLOT_HDR_LEN + slot_bytes;
    atomic_store(&mh->video_viewers, 1u);

    int npipe[2] = {-1, -1};
    assert(pipe(npipe) == 0);
    KidoWorkerDisplayMailbox *disp_mb = [[KidoWorkerDisplayMailbox alloc] init];
    assert([disp_mb openWithWidth:64u height:64u frameFD:dup(mb_fd) notifyFD:npipe[1]]);

    NSError *err = nil;
    KidoMetalDisplay *disp = [[KidoMetalDisplay alloc] initHeadlessWithDevice:gpu
                                                                        width:64u
                                                                       height:64u
                                                                  capturePath:nil
                                                                        error:&err];
    assert(disp != nil);
    uint32_t sfBefore = 0;
    [disp getGeometryOutWidth:NULL height:NULL windowWidth:NULL windowHeight:NULL scaleMilli:NULL stateFlags:&sfBefore];
    assert((sfBefore & KMTL_SURFACE_STATE_HIDDEN) != 0);
    attach_mailbox_to_display(disp, disp_mb);
    uint32_t sfAfter = 0;
    [disp getGeometryOutWidth:NULL height:NULL windowWidth:NULL windowHeight:NULL scaleMilli:NULL stateFlags:&sfAfter];
    assert((sfAfter & KMTL_SURFACE_STATE_HIDDEN) == 0);

    kmtl_gpu_profile_t zero_prof = {0};
    KidoMetalDevice *dev = [[KidoMetalDevice alloc] initWithMemoryLimitBytes:shm_bytes
                                                                     dormant:NO
                                                                     profile:zero_prof
                                                                     display:disp
                                                                   tracePath:nil
                                                                       error:&err];
    assert(dev != nil);
    assert(dev.quotas.max_active_compiles > 0u);
    dev.externalShmBase = shm_base;

    struct kmtl_resp_hdr resp = {0};
    NSMutableData *extra = nil;
    assert(selftest_rpc(dev, KMTL_OP_GET_DEVICE_INFO, 0, 0, 0, 0, NULL, 0, &resp, &extra));
    assert(resp.status == KMTL_OK && extra.length == sizeof(struct kmtl_device_info));
    struct kmtl_device_info dinfo = {0};
    memcpy(&dinfo, extra.bytes, sizeof(dinfo));
    assert((dinfo.flags & KMTL_FEAT_NATIVE_METALLIB) != 0);
    assert((dinfo.flags & KMTL_FEAT_GRAPHICS) != 0);
    assert((dinfo.flags & KMTL_FEAT_DISPLAY) != 0);
    assert((dinfo.flags & KMTL_FEAT_COMPLETION_PAGE) != 0);
    assert((dinfo.flags & KMTL_FEAT_DMA_COHERENT) != 0);

    assert(selftest_rpc(dev, KMTL_OP_CLIENT_OPEN, 7, 0, 0, 0, NULL, 0, &resp, NULL));
    assert(resp.status == KMTL_OK);

    assert(selftest_rpc(dev, KMTL_OP_GET_COMPLETION_PAGE, 7, 0, 0, 0, NULL, 0, &resp, NULL));
    assert(resp.status == KMTL_OK && resp.handle > 0);

    /* Create shared BAR4 buffer + compute shader + dispatch. */
    assert(selftest_rpc(dev, KMTL_OP_CREATE_BUFFER, 7, 0, 4096, 0, NULL, 0, &resp, NULL));
    assert(resp.status == KMTL_OK);
    uint64_t buf_h = resp.handle;
    uint64_t buf_off = resp.arg0;
    uint32_t *buf_words = (uint32_t *)((uint8_t *)shm_base + buf_off);
    for (uint32_t i = 0; i < 64u; i++) buf_words[i] = i + 10u;

    const char *msl =
        "#include <metal_stdlib>\n"
        "using namespace metal;\n"
        "kernel void inc(device uint *b [[buffer(0)]], uint id [[thread_position_in_grid]]) {\n"
        "  b[id] += 100u;\n"
        "}\n";
    struct kmtl_compile_opts co = {0};
    co.fast_math = 1;
    co.source_len = (uint32_t)strlen(msl);
    NSMutableData *lib_in = [NSMutableData dataWithBytes:&co length:sizeof(co)];
    [lib_in appendBytes:msl length:co.source_len];
    assert(selftest_rpc(dev, KMTL_OP_CREATE_LIBRARY_SOURCE, 7, 0, 0, 0, lib_in.bytes, (uint32_t)lib_in.length, &resp, NULL));
    assert(resp.status == KMTL_OK);
    uint64_t lib_h = resp.handle;

    struct kmtl_function_req fr = {0};
    fr.name_len = 3;
    NSMutableData *fn_in = [NSMutableData dataWithBytes:&fr length:sizeof(fr)];
    [fn_in appendBytes:"inc" length:3];
    while ((fn_in.length & 7u) != 0u) {
      uint8_t zero_pad = 0;
      [fn_in appendBytes:&zero_pad length:1];
    }
    assert(selftest_rpc(dev, KMTL_OP_CREATE_FUNCTION, 7, lib_h, 0, 0, fn_in.bytes, (uint32_t)fn_in.length, &resp, NULL));
    assert(resp.status == KMTL_OK);
    uint64_t fn_h = resp.handle;

    assert(selftest_rpc(dev, KMTL_OP_CREATE_COMPUTE_PIPELINE, 7, fn_h, 0, 0, NULL, 0, &resp, NULL));
    assert(resp.status == KMTL_OK);
    uint64_t pso_h = resp.handle;

    assert(selftest_rpc(dev, KMTL_OP_CREATE_QUEUE, 7, 0, 0, 0, NULL, 0, &resp, NULL));
    assert(resp.status == KMTL_OK);
    uint64_t q_h = resp.handle;

    NSMutableData *cmds = [NSMutableData data];
    struct kmtl_cmd_hdr c_begin = {.op = KMTL_CMD_BEGIN_COMPUTE, .size = sizeof(struct kmtl_cmd_hdr)};
    struct kmtl_cmd_set_pipeline c_pso = {.hdr = {.op = KMTL_CMD_SET_PIPELINE, .size = sizeof(c_pso)}, .pso_handle = pso_h};
    struct kmtl_cmd_set_buffer c_buf = {.hdr = {.op = KMTL_CMD_SET_BUFFER, .size = sizeof(c_buf)}, .index = 0, .buf_handle = buf_h, .offset = 0};
    struct kmtl_cmd_dispatch c_disp = {
        .hdr = {.op = KMTL_CMD_DISPATCH_THREADS, .size = sizeof(c_disp)},
        .gx = 64, .gy = 1, .gz = 1, .tx = 64, .ty = 1, .tz = 1,
    };
    struct kmtl_cmd_hdr c_end = {.op = KMTL_CMD_END_ENCODER, .size = sizeof(struct kmtl_cmd_hdr)};
    [cmds appendBytes:&c_begin length:sizeof(c_begin)];
    [cmds appendBytes:&c_pso length:sizeof(c_pso)];
    [cmds appendBytes:&c_buf length:sizeof(c_buf)];
    [cmds appendBytes:&c_disp length:sizeof(c_disp)];
    [cmds appendBytes:&c_end length:sizeof(c_end)];

    assert(selftest_rpc(dev, KMTL_OP_COMMIT_COMMAND_BUFFER, 7, q_h, KMTL_COMMIT_WAIT_COMPLETED, 0,
                        cmds.bytes, (uint32_t)cmds.length, &resp, NULL));
    assert(resp.status == KMTL_OK);
    assert(buf_words[0] == 110u && buf_words[63] == 173u);

    /* Create swapchain surface + present drawable -> verify KDMB mailbox frame published! */
    struct kmtl_surface_desc sd = {0};
    sd.width = 64;
    sd.height = 64;
    sd.pixel_format = (uint32_t)MTLPixelFormatBGRA8Unorm;
    sd.drawable_count = 2;
    assert(selftest_rpc(dev, KMTL_OP_CREATE_SURFACE, 7, 0, 0, 0, &sd, sizeof(sd), &resp, NULL));
    assert(resp.status == KMTL_OK);
    uint64_t surf_h = resp.handle;

    assert(selftest_rpc(dev, KMTL_OP_ACQUIRE_DRAWABLE, 7, surf_h, 0, 0, NULL, 0, &resp, &extra));
    assert(resp.status == KMTL_OK && extra.length == sizeof(struct kmtl_drawable_info));
    struct kmtl_drawable_info di = {0};
    memcpy(&di, extra.bytes, sizeof(di));

    struct kmtl_present_req pr = {0};
    pr.drawable_id = di.drawable_id;
    assert(selftest_rpc(dev, KMTL_OP_PRESENT_DRAWABLE, 7, surf_h, 0, 0, &pr, sizeof(pr), &resp, NULL));
    assert(resp.status == KMTL_OK);
    assert(atomic_load(&mh->latest_seq) >= 1u);
    uint8_t nbyte = 0;
    assert(read(npipe[0], &nbyte, 1) == 1);

    /* Checkpoint via FD -> Reset -> Restore via FD -> Re-dispatch on restored handles! */
    int ckpt_fd = create_unlinked_temp_fd();
    assert(ckpt_fd >= 0);
    kmst_stats_t cstats = {0};
    assert([dev checkpointForWorkerFD:ckpt_fd slotId:0 slotGen:1 drainTimeoutMs:5000 stats:&cstats error:&err]);
    assert(cstats.state_bytes > sizeof(kmst_header_t));
    assert([dev resetForWorkerWithError:&err]);
    kmst_stats_t rstats = {0};
    assert([dev restoreForWorkerFD:ckpt_fd slotId:0 stats:&rstats error:&err]);
    close(ckpt_fd);

    /* Re-run compute dispatch using the restored queue/PSO/buffer handles! */
    assert(selftest_rpc(dev, KMTL_OP_COMMIT_COMMAND_BUFFER, 7, q_h, KMTL_COMMIT_WAIT_COMPLETED, 0,
                        cmds.bytes, (uint32_t)cmds.length, &resp, NULL));
    assert(resp.status == KMTL_OK);
    assert(buf_words[0] == 210u && buf_words[63] == 273u);

    [dev shutdown];
    disp.shouldReadbackFrame = nil;
    disp.onReadbackPixels = nil;
    [disp_mb close];
    /* Late completion callbacks arriving after mailbox close must be safe no-ops. */
    uint8_t dummyPx[256] = {0};
    [disp_mb publishWidth:64u height:1u mtlPixelFormat:80u bytesPerRow:256u
                   pixels:dummyPx dataLen:sizeof(dummyPx) timestampUs:1u];
    close(npipe[0]);
    munmap(mb_map, mb_size);
    close(mb_fd);
    munmap(shm_base, (size_t)shm_bytes);
    close(shm_fd);

    printf("kido-metal-worker selftest PASS: compute + KDMB mailbox + KMST checkpoint/restore (state=%llu B, restore=%.2f ms)\n",
           (unsigned long long)cstats.state_bytes,
           (double)rstats.restore_ns / 1e6);
    return 0;
  }
}

static int run_selftest(void) {
  if (@available(macOS 27.0, *)) {
    return run_selftest_v27();
  }
  fprintf(stderr, "kido-metal-worker selftest requires macOS 27.0+\n");
  return 1;
}

static void print_usage(void) {
  fprintf(stderr,
          "usage: kido-metal-worker --sock-fd FD --shm-fd FD --shm-bytes N [options] | --probe | --selftest\n");
}

int main(int argc, char **argv) {
  signal(SIGPIPE, SIG_IGN);
  const char *v = getenv("KIDO_METAL_WORKER_VERBOSE");
  if (v && v[0] != '\0' && strcmp(v, "0") != 0) g_verbose_log = true;

  int sock_fd = -1;
  int shm_fd = -1;
  uint64_t shm_bytes = 0;
  bool headless_display = false;
  uint32_t display_w = KMTL_DISP_DEF_W;
  uint32_t display_h = KMTL_DISP_DEF_H;
  int display_frame_fd = -1;
  int display_notify_fd = -1;
  uint64_t drain_timeout_ms = KMTL_DEF_DRAIN_MS;
  uint32_t max_rpc_bytes = KMTL_MAX_IN_PAYLOAD;
  kmtl_quotas_t quotas = {0};
  const char *cache_dir_arg = NULL;

  for (int i = 1; i < argc; i++) {
    const char *val = NULL;
    uint32_t u32 = 0;
    uint64_t u64 = 0;
    if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
      print_usage();
      return 0;
    }
    if (strcmp(argv[i], "--probe") == 0) return run_probe();
    if (strcmp(argv[i], "--selftest") == 0) return run_selftest();
    if (match_flag_val(argc, argv, &i, "--sock-fd", &val)) {
      if (!parse_fd_arg(val, &sock_fd)) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--shm-fd", &val)) {
      if (!parse_fd_arg(val, &shm_fd)) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--shm-bytes", &val)) {
      if (!parse_u64_arg(val, &shm_bytes)) { print_usage(); return 2; }
    } else if (strcmp(argv[i], "--headless-display") == 0) {
      headless_display = true;
    } else if (match_flag_val(argc, argv, &i, "--display-size", &val)) {
      if (!parse_display_size(val, &display_w, &display_h)) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--display-frame-fd", &val)) {
      if (display_frame_fd >= 0 || !parse_fd_arg(val, &display_frame_fd)) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--display-notify-fd", &val)) {
      if (display_notify_fd >= 0 || !parse_fd_arg(val, &display_notify_fd)) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--cache-dir", &val)) {
      cache_dir_arg = val;
    } else if (match_flag_val(argc, argv, &i, "--gpu-drain-timeout", &val)) {
      if (!parse_u64_arg(val, &drain_timeout_ms) || drain_timeout_ms > KMTL_WORKER_CAP_TIMEOUT_MS) {
        print_usage();
        return 2;
      }
    } else if (match_flag_val(argc, argv, &i, "--gpu-fence-timeout", &val) ||
               match_flag_val(argc, argv, &i, "--gpu-compile-timeout", &val)) {
      if (!parse_u64_arg(val, &u64)) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-inflight-cmds", &val)) {
      if (!parse_u32_arg(val, &quotas.max_inflight_global)) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-clients", &val)) {
      if (!parse_u32_arg(val, &quotas.max_clients)) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-buffers-per-client", &val)) {
      if (!parse_u32_arg(val, &quotas.max_buffers_client)) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-libs-per-client", &val)) {
      if (!parse_u32_arg(val, &quotas.max_libs_client)) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-fns-per-client", &val)) {
      if (!parse_u32_arg(val, &quotas.max_fns_client)) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-psos-per-client", &val)) {
      if (!parse_u32_arg(val, &quotas.max_psos_client)) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-queues-per-client", &val)) {
      if (!parse_u32_arg(val, &quotas.max_queues_client)) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-textures-per-client", &val)) {
      if (!parse_u32_arg(val, &quotas.max_tex_client)) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-samplers-per-client", &val)) {
      if (!parse_u32_arg(val, &quotas.max_samplers_client)) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-ds-per-client", &val)) {
      if (!parse_u32_arg(val, &quotas.max_ds_client)) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-rpsos-per-client", &val)) {
      if (!parse_u32_arg(val, &quotas.max_rpsos_client)) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-rpc-bytes", &val)) {
      if (!parse_u32_arg(val, &max_rpc_bytes) || max_rpc_bytes == 0u || max_rpc_bytes > KMTL_MAX_IN_PAYLOAD) {
        print_usage();
        return 2;
      }
    } else if (match_flag_val(argc, argv, &i, "--max-shm-bytes", &val) ||
               match_flag_val(argc, argv, &i, "--max-vram-bytes", &val) ||
               match_flag_val(argc, argv, &i, "--max-chunk-workgroups", &val)) {
      if (!parse_u64_arg(val, &u64)) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-pso-specs", &val) ||
               match_flag_val(argc, argv, &i, "--max-chunk-dispatches", &val)) {
      if (!parse_u32_arg(val, &u32)) { print_usage(); return 2; }
    } else {
      print_usage();
      return 2;
    }
  }

  if (sock_fd < 0 || shm_fd < 0 || shm_bytes < KMTL_WORKER_MIN_SHM_BYTES ||
      shm_bytes > KMTL_WORKER_MAX_SHM_BYTES || (shm_bytes & (KMTL_WORKER_DARWIN_PAGE - 1u)) != 0u) {
    print_usage();
    return 2;
  }

  (void)fcntl(sock_fd, F_SETFD, FD_CLOEXEC);
  (void)fcntl(shm_fd, F_SETFD, FD_CLOEXEC);

  struct stat shm_st;
  if (fstat(shm_fd, &shm_st) != 0 || shm_st.st_size < 0 || (uint64_t)shm_st.st_size < shm_bytes) {
    fprintf(stderr, "kido-metal-worker: shm fd size mismatch\n");
    return 1;
  }

  void *shm_base = mmap(NULL, (size_t)shm_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
  if (shm_base == MAP_FAILED) {
    fprintf(stderr, "kido-metal-worker: mmap shm failed: %s\n", strerror(errno));
    return 1;
  }

  @autoreleasepool {
    if (@available(macOS 27.0, *)) {
      id<MTLDevice> gpu = MTLCreateSystemDefaultDevice();
      if (!gpu) {
        fprintf(stderr, "kido-metal-worker: no Metal GPU device available\n");
        munmap(shm_base, (size_t)shm_bytes);
        return 1;
      }

      KidoWorkerDisplayMailbox *disp_mb = nil;
      KidoMetalDisplay *disp = nil;
      NSError *err = nil;

      if (headless_display) {
        disp_mb = [[KidoWorkerDisplayMailbox alloc] init];
        if (![disp_mb openWithWidth:display_w height:display_h frameFD:display_frame_fd notifyFD:display_notify_fd]) {
          fprintf(stderr, "kido-metal-worker: headless display mailbox init failed\n");
          [disp_mb close];
          munmap(shm_base, (size_t)shm_bytes);
          return 2;
        }
        disp = [[KidoMetalDisplay alloc] initHeadlessWithDevice:gpu
                                                          width:display_w
                                                         height:display_h
                                                    capturePath:nil
                                                          error:&err];
        if (!disp) {
          fprintf(stderr, "kido-metal-worker: KidoMetalDisplay init failed: %s\n",
                  err.localizedDescription.UTF8String ?: "unknown");
          [disp_mb close];
          munmap(shm_base, (size_t)shm_bytes);
          return 1;
        }
        attach_mailbox_to_display(disp, disp_mb);
      } else {
        if (display_frame_fd >= 0) close(display_frame_fd);
        if (display_notify_fd >= 0) close(display_notify_fd);
      }

      kmtl_gpu_profile_t zero_prof = {0};
      KidoMetalDevice *dev = [[KidoMetalDevice alloc] initWithMemoryLimitBytes:shm_bytes
                                                                       dormant:NO
                                                                       profile:zero_prof
                                                                       display:disp
                                                                     tracePath:nil
                                                                         error:&err];
      if (!dev) {
        fprintf(stderr, "kido-metal-worker: KidoMetalDevice init failed: %s\n",
                err.localizedDescription.UTF8String ?: "unknown");
        [disp shutdown];
        disp.shouldReadbackFrame = nil;
        disp.onReadbackPixels = nil;
        [disp_mb close];
        munmap(shm_base, (size_t)shm_bytes);
        return 1;
      }

      dev.externalShmBase = shm_base;
      dev.gpuDrainTimeoutMs = drain_timeout_ms;
      kmtl_quotas_t merged_quotas = dev.quotas;
      if (quotas.max_clients > 0) merged_quotas.max_clients = quotas.max_clients;
      if (quotas.max_inflight_global > 0) merged_quotas.max_inflight_global = quotas.max_inflight_global;
      if (quotas.max_buffers_client > 0) merged_quotas.max_buffers_client = quotas.max_buffers_client;
      if (quotas.max_libs_client > 0) merged_quotas.max_libs_client = quotas.max_libs_client;
      if (quotas.max_fns_client > 0) merged_quotas.max_fns_client = quotas.max_fns_client;
      if (quotas.max_psos_client > 0) merged_quotas.max_psos_client = quotas.max_psos_client;
      if (quotas.max_queues_client > 0) merged_quotas.max_queues_client = quotas.max_queues_client;
      if (quotas.max_tex_client > 0) merged_quotas.max_tex_client = quotas.max_tex_client;
      if (quotas.max_samplers_client > 0) merged_quotas.max_samplers_client = quotas.max_samplers_client;
      if (quotas.max_ds_client > 0) merged_quotas.max_ds_client = quotas.max_ds_client;
      if (quotas.max_rpsos_client > 0) merged_quotas.max_rpsos_client = quotas.max_rpsos_client;
      dev.quotas = merged_quotas;

      NSString *cache_dir = cache_dir_arg ? @(cache_dir_arg) : resolve_default_cache_dir();
      if (cache_dir.length > 0) {
        [dev setCacheDirectory:cache_dir];
      }

      for (;;) {
        uint8_t frame_hdr[1 + sizeof(struct kmtl_req_hdr) + 8];
        int passed_fd = -1;
        if (!recv_frame_header(sock_fd, frame_hdr, sizeof(frame_hdr), &passed_fd)) break;
        uint8_t frame_kind = frame_hdr[0];
        if (frame_kind != KMTL_FRAME_CHECKPOINT_FD && frame_kind != KMTL_FRAME_RESTORE_FD && passed_fd >= 0) {
          close(passed_fd);
          passed_fd = -1;
        }
        struct kmtl_req_hdr req;
        uint32_t in_len = 0, out_cap = 0;
        memcpy(&req, frame_hdr + 1, sizeof(req));
        memcpy(&in_len, frame_hdr + 1 + sizeof(req), 4);
        memcpy(&out_cap, frame_hdr + 1 + sizeof(req) + 4, 4);
        if (in_len > max_rpc_bytes) {
          if (passed_fd >= 0) close(passed_fd);
          fprintf(stderr, "kido-metal-worker: oversized in_len %u (limit %u)\n", in_len, max_rpc_bytes);
          break;
        }
        uint8_t *in_buf = NULL;
        if (in_len > 0) {
          in_buf = (uint8_t *)malloc(in_len);
          if (!in_buf || !read_full(sock_fd, in_buf, in_len)) {
            free(in_buf);
            if (passed_fd >= 0) close(passed_fd);
            break;
          }
        }
        bool ok = handle_frame(dev, sock_fd, frame_kind, &req, in_buf, in_len, out_cap, &passed_fd);
        free(in_buf);
        if (passed_fd >= 0) close(passed_fd);
        if (!ok) break;
      }

      [dev shutdown];
      if (disp) {
        disp.shouldReadbackFrame = nil;
        disp.onReadbackPixels = nil;
      }
      [disp_mb close];
    } else {
      fprintf(stderr, "kido-metal-worker requires macOS 27.0+\n");
      munmap(shm_base, (size_t)shm_bytes);
      close(shm_fd);
      close(sock_fd);
      return 1;
    }
  }

  munmap(shm_base, (size_t)shm_bytes);
  close(shm_fd);
  close(sock_fd);
  return 0;
}

#else
int main(void) {
  fprintf(stderr, "kido-metal-worker requires macOS 27 SDK\n");
  return 1;
}
#endif
