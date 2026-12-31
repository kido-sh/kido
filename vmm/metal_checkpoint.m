/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#import "metal_checkpoint.h"

#if defined(__MAC_27_0)

#import "metal_display.h"
#import "metal_graphics.h"
#import "metal_iosurface.h"

#include <CommonCrypto/CommonDigest.h>
#include <errno.h>
#include <fcntl.h>
#include <mach/mach_time.h>
#include <os/lock.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

enum {
  KMST_BLIT_ROW_ALIGN = 256u,
  KMST_MAX_SECTIONS   = 256u,
  KMST_MAX_STR_LEN    = 65536u,
  KMST_MAX_ERRORS     = 64u,
  KMST_STREAM_BUF_SZ  = (256u << 10),
  KMST_STAGING_CHUNK  = (16u << 20),
  KMST_BATCH_STG_MAX  = (64u << 20),
  KMST_IO_CHUNK       = (256u << 20),
  KMST_MAX_META_BLOB  = KMTL_MAX_IN_PAYLOAD,
};

static uint64_t kmst_now_ns(void) {
  return clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
}

static uint64_t kmst_align_up(uint64_t v, uint64_t align) {
  if (align <= 1) return v;
  uint64_t rem = v % align;
  if (rem == 0) return v;
  if (v > UINT64_MAX - (align - rem)) return 0;
  return v + (align - rem);
}

static NSError *kmst_err(NSInteger code, NSString *msg) {
  return [NSError errorWithDomain:@"sh.kido.metal.ckpt"
                             code:code
                         userInfo:@{NSLocalizedDescriptionKey : msg ?: @"metal checkpoint error"}];
}

static bool kmst_is_all_zero(const uint8_t *buf, size_t len) {
  const uint64_t *p64 = (const uint64_t *)buf;
  size_t n64 = len / sizeof(uint64_t);
  for (size_t i = 0; i < n64; i++) {
    if (p64[i] != 0) return false;
  }
  for (size_t i = n64 * sizeof(uint64_t); i < len; i++) {
    if (buf[i] != 0) return false;
  }
  return true;
}

static bool kmst_pwrite_all(int fd, const void *buf, size_t len, off_t off) {
  if (off < 0 || (uint64_t)off > (uint64_t)INT64_MAX - (uint64_t)len) {
    errno = EOVERFLOW;
    return false;
  }
  const uint8_t *p = (const uint8_t *)buf;
  size_t done = 0;
  while (done < len) {
    size_t rem = len - done;
    size_t step = rem > (size_t)KMST_IO_CHUNK ? (size_t)KMST_IO_CHUNK : rem;
    ssize_t w = pwrite(fd, p + done, step, off + (off_t)done);
    if (w < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (w == 0) {
      errno = EIO;
      return false;
    }
    done += (size_t)w;
  }
  return true;
}

static bool kmst_write_all(int fd, const void *buf, size_t len) {
  const uint8_t *p = (const uint8_t *)buf;
  size_t done = 0;
  while (done < len) {
    size_t rem = len - done;
    size_t step = rem > (size_t)KMST_IO_CHUNK ? (size_t)KMST_IO_CHUNK : rem;
    ssize_t w = write(fd, p + done, step);
    if (w < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (w == 0) {
      errno = EIO;
      return false;
    }
    done += (size_t)w;
  }
  return true;
}

void kmst_sha256_tagged(uint32_t tag, const void *_Nullable data, size_t len, uint8_t *_Nonnull out_hash) {
  CC_SHA256_CTX ctx;
  CC_SHA256_Init(&ctx);
  CC_SHA256_Update(&ctx, &tag, sizeof(tag));
  if (data && len > 0) {
    const uint8_t *p = (const uint8_t *)data;
    size_t rem = len;
    while (rem > 0) {
      CC_LONG chunk = (rem > (size_t)UINT32_MAX) ? UINT32_MAX : (CC_LONG)rem;
      CC_SHA256_Update(&ctx, p, chunk);
      p += chunk;
      rem -= chunk;
    }
  }
  CC_SHA256_Final(out_hash, &ctx);
}

bool kmst_peek_header(const char *path, kmst_header_t *out_hdr) {
  if (!path || !out_hdr) return false;
  int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
  if (fd < 0) return false;
  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    close(fd);
    return false;
  }
  kmst_header_t hdr = {0};
  ssize_t n = read(fd, &hdr, sizeof(hdr));
  close(fd);
  if (n != (ssize_t)sizeof(hdr)) return false;
  if (hdr.magic != KMST_MAGIC || hdr.version != KMST_VERSION) return false;
  *out_hdr = hdr;
  return true;
}

/* --- Streaming Buffered Binary Writer / Reader --- */

typedef struct {
  int fd;
  uint64_t pos;
  uint8_t *buf;
  size_t used;
  size_t cap;
  int err;
} kmst_writer_t;

typedef struct {
  uint64_t hdr_off;
  uint64_t data_off;
  uint32_t type;
} kmst_sec_mark_t;

static bool kw_init(kmst_writer_t *w, int fd) {
  memset(w, 0, sizeof(*w));
  w->fd = fd;
  w->cap = KMST_STREAM_BUF_SZ;
  w->buf = (uint8_t *)malloc(w->cap);
  if (!w->buf) {
    w->err = ENOMEM;
    return false;
  }
  return true;
}

static void kw_destroy(kmst_writer_t *w) {
  free(w->buf);
  w->buf = NULL;
  w->used = 0;
  w->cap = 0;
}

static bool kw_flush(kmst_writer_t *w) {
  if (w->err != 0) return false;
  if (w->used == 0) return true;
  if (!kmst_write_all(w->fd, w->buf, w->used)) {
    w->err = errno ? errno : EIO;
    return false;
  }
  w->used = 0;
  return true;
}

static bool kw_bytes(kmst_writer_t *w, const void *src, size_t len) {
  if (w->err != 0) return false;
  if (len == 0) return true;
  if (len <= w->cap - w->used) {
    memcpy(w->buf + w->used, src, len);
    w->used += len;
    w->pos += (uint64_t)len;
    return true;
  }
  if (!kw_flush(w)) return false;
  if (len >= w->cap) {
    if (!kmst_write_all(w->fd, src, len)) {
      w->err = errno ? errno : EIO;
      return false;
    }
    w->pos += (uint64_t)len;
    return true;
  }
  memcpy(w->buf, src, len);
  w->used = len;
  w->pos += (uint64_t)len;
  return true;
}

static bool kw_zeros(kmst_writer_t *w, uint64_t len) {
  static const uint8_t zbuf[16384] = {0};
  while (len > 0) {
    size_t chunk = len > sizeof(zbuf) ? sizeof(zbuf) : (size_t)len;
    if (!kw_bytes(w, zbuf, chunk)) return false;
    len -= (uint64_t)chunk;
  }
  return true;
}

static inline bool kw_u8(kmst_writer_t *w, uint8_t v) { return kw_bytes(w, &v, sizeof(v)); }
static inline bool kw_u32(kmst_writer_t *w, uint32_t v) { return kw_bytes(w, &v, sizeof(v)); }
static inline bool kw_u64(kmst_writer_t *w, uint64_t v) { return kw_bytes(w, &v, sizeof(v)); }

static bool kw_str(kmst_writer_t *w, NSString *_Nullable s) {
  if (s.length == 0) {
    return kw_u32(w, 0);
  }
  NSData *d = [s dataUsingEncoding:NSUTF8StringEncoding];
  uint32_t len = (uint32_t)MIN(d.length, (NSUInteger)KMST_MAX_STR_LEN);
  return kw_u32(w, len) && kw_bytes(w, d.bytes, len);
}

static bool kw_begin_sec(kmst_writer_t *w, uint32_t type, kmst_sec_mark_t *mark) {
  mark->hdr_off = w->pos;
  mark->type = type;
  kmst_sec_hdr_t placeholder = {0};
  if (!kw_bytes(w, &placeholder, sizeof(placeholder))) return false;
  mark->data_off = w->pos;
  return true;
}

static bool kw_end_sec(kmst_writer_t *w, const kmst_sec_mark_t *mark, uint32_t count, uint32_t *secCount) {
  if (!kw_flush(w)) return false;
  kmst_sec_hdr_t sh = {
    .type = mark->type,
    .count = count,
    .payload_bytes = w->pos - mark->data_off,
  };
  if (!kmst_pwrite_all(w->fd, &sh, sizeof(sh), (off_t)mark->hdr_off)) {
    w->err = errno ? errno : EIO;
    return false;
  }
  (*secCount)++;
  return true;
}

typedef struct {
  const uint8_t *base;
  size_t len;
  size_t pos;
} kmst_reader_t;

static inline bool kr_bytes(kmst_reader_t *r, void *dst, size_t n) {
  if (n > r->len - r->pos) return false;
  if (n > 0) memcpy(dst, r->base + r->pos, n);
  r->pos += n;
  return true;
}
static inline bool kr_u8(kmst_reader_t *r, uint8_t *out) { return kr_bytes(r, out, sizeof(*out)); }
static inline bool kr_u32(kmst_reader_t *r, uint32_t *out) { return kr_bytes(r, out, sizeof(*out)); }
static inline bool kr_u64(kmst_reader_t *r, uint64_t *out) { return kr_bytes(r, out, sizeof(*out)); }

static bool kr_str(kmst_reader_t *r, NSString *_Nullable *_Nonnull out) {
  uint32_t len = 0;
  if (!kr_u32(r, &len) || len > KMST_MAX_STR_LEN || len > r->len - r->pos) return false;
  if (len == 0) {
    *out = nil;
    return true;
  }
  NSString *s = [[NSString alloc] initWithBytes:r->base + r->pos length:len encoding:NSUTF8StringEncoding];
  r->pos += len;
  if (!s) return false;
  *out = s;
  return true;
}

static bool kr_data(kmst_reader_t *r, uint64_t len, NSData *_Nullable *_Nonnull out) {
  if (len > KMST_MAX_META_BLOB || len > r->len - r->pos) return false;
  *out = [NSData dataWithBytes:r->base + r->pos length:(NSUInteger)len];
  r->pos += (size_t)len;
  return true;
}

/* --- Descriptor Journal Objects --- */

@implementation KidoMetalLibJournal
- (instancetype)initWithKind:(uint32_t)kind payload:(NSData *)payload {
  self = [super init];
  if (self) {
    _kind = kind;
    _payload = [payload copy];
    kmst_sha256_tagged(kind, _payload.bytes, _payload.length, _sha256);
  }
  return self;
}
@end

@implementation KidoMetalFnJournal
- (instancetype)initWithLibJournal:(KidoMetalLibJournal *)libJournal
                           payload:(NSData *)payload
                              name:(NSString *)name {
  self = [super init];
  if (self) {
    _libJournal = libJournal;
    _payload = [payload copy];
    _name = [name copy] ?: @"";
    CC_SHA256_CTX ctx;
    uint32_t tag = 0x10u;
    CC_SHA256_Init(&ctx);
    CC_SHA256_Update(&ctx, &tag, sizeof(tag));
    CC_SHA256_Update(&ctx, libJournal->_sha256, KMST_SHA256_LEN);
    if (_payload.length > 0) {
      CC_SHA256_Update(&ctx, _payload.bytes, (CC_LONG)_payload.length);
    }
    CC_SHA256_Final(_sha256, &ctx);
  }
  return self;
}
@end

@implementation KidoMetalComputePSOJournal
- (instancetype)initWithFnJournal:(KidoMetalFnJournal *)fnJournal
                            maxTG:(uint64_t)maxTG
                            flags:(uint64_t)flags {
  self = [super init];
  if (self) {
    _fnJournal = fnJournal;
    _maxTG = maxTG;
    _flags = flags;
    CC_SHA256_CTX ctx;
    uint32_t tag = 0x20u;
    CC_SHA256_Init(&ctx);
    CC_SHA256_Update(&ctx, &tag, sizeof(tag));
    CC_SHA256_Update(&ctx, fnJournal->_sha256, KMST_SHA256_LEN);
    CC_SHA256_Update(&ctx, &maxTG, sizeof(maxTG));
    CC_SHA256_Update(&ctx, &flags, sizeof(flags));
    CC_SHA256_Final(_sha256, &ctx);
  }
  return self;
}
@end

@implementation KidoMetalRenderPSOJournal
- (instancetype)initWithVtxFn:(KidoMetalFnJournal *)vtxFn
                       fragFn:(nullable KidoMetalFnJournal *)fragFn
                      payload:(NSData *)payload {
  self = [super init];
  if (self) {
    _vtxFnJournal = vtxFn;
    _fragFnJournal = fragFn;
    _payload = [payload copy];
    CC_SHA256_CTX ctx;
    uint32_t tag = 0x30u;
    uint8_t zeroHash[KMST_SHA256_LEN] = {0};
    CC_SHA256_Init(&ctx);
    CC_SHA256_Update(&ctx, &tag, sizeof(tag));
    CC_SHA256_Update(&ctx, vtxFn->_sha256, KMST_SHA256_LEN);
    CC_SHA256_Update(&ctx, fragFn ? fragFn->_sha256 : zeroHash, KMST_SHA256_LEN);
    /* Exclude leading 16 bytes (client-local vertex/fragment handle IDs) from content hash. */
    if (_payload.length > 16) {
      const uint8_t *p = (const uint8_t *)_payload.bytes + 16;
      CC_SHA256_Update(&ctx, p, (CC_LONG)(_payload.length - 16));
    }
    CC_SHA256_Final(_sha256, &ctx);
  }
  return self;
}
@end

@implementation KidoMetalTexJournal
@end

@implementation KidoMetalEventEntry
@end

/* --- Content-Addressed Library & Pipeline Cache --- */

static NSData *cacheKeyForDevice(id<MTLDevice> dev, const uint8_t sha256[KMST_SHA256_LEN]) {
  struct {
    uint64_t reg_id;
    uint8_t hash[KMST_SHA256_LEN];
  } k;
  k.reg_id = dev.registryID;
  memcpy(k.hash, sha256, KMST_SHA256_LEN);
  return [NSData dataWithBytes:&k length:sizeof(k)];
}

API_AVAILABLE(macos(27.0))
static id<MTLLibrary> _Nullable compileLibrarySync(id<MTLDevice> dev,
                                                   KidoMetalLibJournal *j,
                                                   NSError **errorOut) {
  if (j.kind == KMST_LIB_DATA) {
    if (j.payload.length == 0) {
      if (errorOut) *errorOut = kmst_err(1, @"empty metallib payload");
      return nil;
    }
    @try {
      dispatch_data_t dd = dispatch_data_create(j.payload.bytes, j.payload.length, NULL,
                                                DISPATCH_DATA_DESTRUCTOR_DEFAULT);
      return [dev newLibraryWithData:dd error:errorOut];
    } @catch (NSException *ex) {
      if (errorOut) *errorOut = kmst_err(2, ex.reason ?: @"newLibraryWithData threw exception");
      return nil;
    }
  }
  if (j.kind != KMST_LIB_SOURCE || j.payload.length < sizeof(struct kmtl_compile_opts)) {
    if (errorOut) *errorOut = kmst_err(3, @"malformed library source journal");
    return nil;
  }
  const uint8_t *bytes = (const uint8_t *)j.payload.bytes;
  struct kmtl_compile_opts co;
  memcpy(&co, bytes, sizeof(co));
  size_t pos = sizeof(co);
  if (co.source_len > j.payload.length - pos || co.num_macros > 1024 ||
      !kmtl_valid_language_version(co.language_version)) {
    if (errorOut) *errorOut = kmst_err(4, @"invalid compile options in journal");
    return nil;
  }
  NSString *src = [[NSString alloc] initWithBytes:bytes + pos length:co.source_len encoding:NSUTF8StringEncoding];
  if (!src) {
    if (errorOut) *errorOut = kmst_err(5, @"invalid UTF-8 shader source in journal");
    return nil;
  }
  pos += co.source_len;

  MTLCompileOptions *opts = [MTLCompileOptions new];
  if (@available(macOS 15.0, *)) {
    opts.mathMode = co.fast_math ? MTLMathModeFast : MTLMathModeSafe;
  }
  if (co.language_version != 0) {
    opts.languageVersion = (MTLLanguageVersion)co.language_version;
  }
  if (co.num_macros > 0) {
    NSMutableDictionary<NSString *, NSObject *> *macros = [NSMutableDictionary dictionaryWithCapacity:co.num_macros];
    for (uint32_t i = 0; i < co.num_macros; i++) {
      if (pos + sizeof(struct kmtl_macro_hdr) > j.payload.length) return nil;
      struct kmtl_macro_hdr mh;
      memcpy(&mh, bytes + pos, sizeof(mh));
      pos += sizeof(mh);
      if (mh.key_len == 0 || mh.key_len > j.payload.length - pos) return nil;
      NSString *k = [[NSString alloc] initWithBytes:bytes + pos length:mh.key_len encoding:NSUTF8StringEncoding];
      pos += mh.key_len;
      if (mh.val_len > j.payload.length - pos) return nil;
      NSString *v = [[NSString alloc] initWithBytes:bytes + pos length:mh.val_len encoding:NSUTF8StringEncoding];
      pos += mh.val_len;
      if (!k || !v) return nil;
      macros[k] = v;
    }
    opts.preprocessorMacros = macros;
  }
  @try {
    return [dev newLibraryWithSource:src options:opts error:errorOut];
  } @catch (NSException *ex) {
    if (errorOut) *errorOut = kmst_err(6, ex.reason ?: @"newLibraryWithSource threw exception");
    return nil;
  }
}

API_AVAILABLE(macos(27.0))
static id<MTLFunction> _Nullable createFunctionSync(id<MTLLibrary> lib,
                                                    KidoMetalFnJournal *j,
                                                    NSError **errorOut) {
  if (!lib || j.payload.length < sizeof(struct kmtl_function_req)) {
    if (errorOut) *errorOut = kmst_err(10, @"malformed function journal");
    return nil;
  }
  const uint8_t *bytes = (const uint8_t *)j.payload.bytes;
  struct kmtl_function_req fr;
  memcpy(&fr, bytes, sizeof(fr));
  size_t pos = sizeof(fr);
  if (fr.name_len == 0 || fr.name_len > j.payload.length - pos || fr.num_constants > 256) {
    if (errorOut) *errorOut = kmst_err(11, @"invalid function header in journal");
    return nil;
  }
  NSString *fnName = [[NSString alloc] initWithBytes:bytes + pos length:fr.name_len encoding:NSUTF8StringEncoding];
  if (!fnName) {
    if (errorOut) *errorOut = kmst_err(12, @"invalid function name UTF-8");
    return nil;
  }
  pos += fr.name_len;
  uint64_t alignedPos = kmst_align_up((uint64_t)pos, 8);
  if (alignedPos == 0 || alignedPos > j.payload.length) {
    if (errorOut) *errorOut = kmst_err(13, @"truncated function journal");
    return nil;
  }
  pos = (size_t)alignedPos;

  if (fr.num_constants == 0) {
    id<MTLFunction> fn = nil;
    @try {
      fn = [lib newFunctionWithName:fnName];
    } @catch (NSException *ex) {
      if (errorOut) *errorOut = kmst_err(14, ex.reason ?: @"newFunctionWithName threw");
      return nil;
    }
    if (!fn && errorOut) {
      *errorOut = kmst_err(15, [NSString stringWithFormat:@"function '%@' not found", fnName]);
    }
    return fn;
  }

  MTLFunctionConstantValues *vals = [MTLFunctionConstantValues new];
  for (uint32_t i = 0; i < fr.num_constants; i++) {
    if (pos + sizeof(struct kmtl_func_const) > j.payload.length) {
      if (errorOut) *errorOut = kmst_err(16, @"truncated function constant");
      return nil;
    }
    struct kmtl_func_const fc;
    memcpy(&fc, bytes + pos, sizeof(fc));
    pos += sizeof(fc);
    uint32_t expectedLen = kmtl_func_const_size(fc.data_type);
    if (expectedLen == 0 || expectedLen > 64 || fc.index > KMTL_MAX_FUNC_CONST_INDEX ||
        fc.value_len < expectedLen || fc.value_len > 256 || fc.value_len > j.payload.length - pos) {
      if (errorOut) *errorOut = kmst_err(17, @"invalid function constant");
      return nil;
    }
    uint64_t padded = kmst_align_up(fc.value_len, 8);
    if (padded == 0 || padded > j.payload.length - pos) return nil;
    _Alignas(16) uint8_t valBuf[64] = {0};
    memcpy(valBuf, bytes + pos, expectedLen);
    @try {
      [vals setConstantValue:valBuf type:(MTLDataType)fc.data_type atIndex:(NSUInteger)fc.index];
    } @catch (NSException *ex) {
      if (errorOut) *errorOut = kmst_err(18, ex.reason ?: @"setConstantValue threw");
      return nil;
    }
    pos += (size_t)padded;
  }
  @try {
    return [lib newFunctionWithName:fnName constantValues:vals error:errorOut];
  } @catch (NSException *ex) {
    if (errorOut) *errorOut = kmst_err(19, ex.reason ?: @"newFunctionWithName:constantValues threw");
    return nil;
  }
}

static NSString *_Nullable kmst_normalize_abs_path(NSString *_Nullable raw) {
  if (raw.length == 0) return nil;
  const char *cpath = raw.fileSystemRepresentation;
  if (!cpath || cpath[0] != '/') return nil;
  /* Reject embedded NUL bytes (raw length > C string UTF-8 byte length). */
  NSData *utf8 = [raw dataUsingEncoding:NSUTF8StringEncoding];
  if (!utf8 || strlen(cpath) != utf8.length) return nil;

  /* Strip trailing slashes and reject bare root "/". */
  size_t len = strlen(cpath);
  while (len > 1 && cpath[len - 1] == '/') {
    len--;
  }
  if (len <= 1) return nil;

  /* Reject empty/dot/dot-dot traversal components. */
  const char *p = cpath;
  const char *end = cpath + len;
  while (p < end) {
    while (p < end && *p == '/') p++;
    if (p >= end) break;
    const char *seg = p;
    while (p < end && *p != '/') p++;
    size_t segLen = (size_t)(p - seg);
    if ((segLen == 1 && seg[0] == '.') || (segLen == 2 && seg[0] == '.' && seg[1] == '.')) {
      return nil;
    }
  }
  return [[NSString alloc] initWithBytes:cpath length:len encoding:NSUTF8StringEncoding];
}

static int kmst_open_real_dir(const char *path, bool requireOwner, struct stat *outSt) {
  if (!path || path[0] != '/') {
    errno = EINVAL;
    return -1;
  }
  int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
  if (fd < 0) return -1;
  struct stat st;
  if (fstat(fd, &st) != 0) {
    int saved = errno;
    close(fd);
    errno = saved;
    return -1;
  }
  if (!S_ISDIR(st.st_mode)) {
    close(fd);
    errno = ENOTDIR;
    return -1;
  }
  if (requireOwner && st.st_uid != geteuid()) {
    close(fd);
    errno = EPERM;
    return -1;
  }
  if (outSt) *outSt = st;
  return fd;
}

static bool kmst_target_aliases_base(const struct stat *dirSt,
                                     const struct stat *_Nullable fileSt,
                                     NSString *_Nullable rawBase) {
  if (rawBase.length == 0) return false;
  NSString *normBase = kmst_normalize_abs_path(rawBase);
  if (normBase.length == 0) return false;
  int bfd = open(normBase.fileSystemRepresentation, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
  if (bfd < 0) return false;
  struct stat bst;
  bool ok = (fstat(bfd, &bst) == 0);
  close(bfd);
  if (!ok) return false;
  if (dirSt && S_ISDIR(bst.st_mode) && bst.st_dev == dirSt->st_dev && bst.st_ino == dirSt->st_ino) {
    return true;
  }
  if (fileSt && S_ISREG(bst.st_mode) && bst.st_dev == fileSt->st_dev && bst.st_ino == fileSt->st_ino) {
    return true;
  }
  return false;
}

static bool kmst_ensure_private_cache_dir(NSString *rawDirPath,
                                          NSString *_Nullable baseCopy,
                                          int *outDirFD,
                                          struct stat *outSt) {
  NSString *norm = kmst_normalize_abs_path(rawDirPath);
  if (norm.length == 0) return false;
  const char *cpath = norm.fileSystemRepresentation;

  struct stat st;
  int fd = kmst_open_real_dir(cpath, true, &st);
  if (fd >= 0) {
    if (kmst_target_aliases_base(&st, NULL, baseCopy) || fchmod(fd, 0700) != 0) {
      close(fd);
      return false;
    }
    if (outSt) *outSt = st;
    if (outDirFD) *outDirFD = fd;
    else close(fd);
    return true;
  }
  if (errno != ENOENT) {
    return false;
  }

  /* Walk upward to the deepest existing ancestor, collecting missing components. */
  NSMutableArray<NSString *> *missing = [NSMutableArray array];
  NSString *cur = norm;
  while (cur.length > 1) {
    struct stat probe;
    if (lstat(cur.fileSystemRepresentation, &probe) == 0) {
      break;
    }
    if (errno != ENOENT) {
      return false;
    }
    NSString *leaf = [cur lastPathComponent];
    if (leaf.length == 0 || [leaf isEqualToString:@"/"] ||
        [leaf isEqualToString:@"."] || [leaf isEqualToString:@".."]) {
      return false;
    }
    [missing addObject:leaf];
    cur = [cur stringByDeletingLastPathComponent];
  }
  if (missing.count == 0) return false;

  /* On macOS, /tmp and /var are root-owned OS symlinks to /private/tmp and /private/var. */
  const char *ancPath = cur.fileSystemRepresentation;
  if ([cur isEqualToString:@"/tmp"]) ancPath = "/private/tmp";
  else if ([cur isEqualToString:@"/var"]) ancPath = "/private/var";
  int curFD = kmst_open_real_dir(ancPath, false, NULL);
  if (curFD < 0) return false;

  for (NSInteger i = (NSInteger)missing.count - 1; i >= 0; i--) {
    const char *comp = missing[(NSUInteger)i].fileSystemRepresentation;
    if (mkdirat(curFD, comp, 0700) != 0 && errno != EEXIST) {
      close(curFD);
      return false;
    }
    int nextFD = openat(curFD, comp, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    close(curFD);
    if (nextFD < 0) return false;
    if (fstat(nextFD, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != geteuid()) {
      close(nextFD);
      return false;
    }
    if (kmst_target_aliases_base(&st, NULL, baseCopy) || fchmod(nextFD, 0700) != 0) {
      close(nextFD);
      return false;
    }
    curFD = nextFD;
  }

  if (outSt) *outSt = st;
  if (outDirFD) *outDirFD = curFD;
  else close(curFD);
  return true;
}

API_AVAILABLE(macos(27.0))
@interface KidoMetalPipelineCache () {
  os_unfair_lock _lock;
  uint64_t _libHits;
  uint64_t _libMisses;
  uint64_t _psoHits;
  uint64_t _psoMisses;
}
@property (nonatomic, copy, nullable) NSString *dirPath;
@property (nonatomic, copy, nullable) NSString *baseArchiveDirPath;
@property (nonatomic, strong) NSMutableDictionary<NSData *, id<MTLLibrary>> *libs;
@property (nonatomic, strong) NSMutableDictionary<NSData *, id<MTLFunction>> *fns;
@property (nonatomic, strong) NSMutableDictionary<NSData *, id<MTLComputePipelineState>> *cPSOs;
@property (nonatomic, strong) NSMutableDictionary<NSData *, id<MTLRenderPipelineState>> *rPSOs;
@property (nonatomic, strong) NSMutableDictionary<NSNumber *, id<MTLBinaryArchive>> *archives;
@property (nonatomic, strong) NSMutableDictionary<NSNumber *, id<MTLBinaryArchive>> *baseArchives;
@property (nonatomic, strong) NSMutableSet<NSNumber *> *dirtyArchives;
@property (nonatomic, strong) dispatch_queue_t archiveQueue;
@end

@implementation KidoMetalPipelineCache

+ (instancetype)sharedCache {
  static KidoMetalPipelineCache *sCache = nil;
  static dispatch_once_t onceToken;
  dispatch_once(&onceToken, ^{
    sCache = [[KidoMetalPipelineCache alloc] init];
  });
  return sCache;
}

- (instancetype)init {
  self = [super init];
  if (self) {
    _lock = OS_UNFAIR_LOCK_INIT;
    _libs = [NSMutableDictionary dictionary];
    _fns = [NSMutableDictionary dictionary];
    _cPSOs = [NSMutableDictionary dictionary];
    _rPSOs = [NSMutableDictionary dictionary];
    _archives = [NSMutableDictionary dictionary];
    _baseArchives = [NSMutableDictionary dictionary];
    _dirtyArchives = [NSMutableSet set];
    _archiveQueue = dispatch_queue_create("kido.metal.binarch", DISPATCH_QUEUE_SERIAL);
  }
  return self;
}

- (void)setCacheDirectory:(nullable NSString *)dirPath {
  dispatch_sync(_archiveQueue, ^{
    os_unfair_lock_lock(&self->_lock);
    if ((dirPath == nil && self->_dirPath != nil) ||
        (dirPath != nil && ![self->_dirPath isEqualToString:dirPath])) {
      self->_dirPath = [dirPath copy];
      [self->_archives removeAllObjects];
      [self->_dirtyArchives removeAllObjects];
    }
    os_unfair_lock_unlock(&self->_lock);
  });
}

- (void)setBaseArchiveDirectory:(nullable NSString *)dirPath {
  dispatch_sync(_archiveQueue, ^{
    os_unfair_lock_lock(&self->_lock);
    if ((dirPath == nil && self->_baseArchiveDirPath != nil) ||
        (dirPath != nil && ![self->_baseArchiveDirPath isEqualToString:dirPath])) {
      self->_baseArchiveDirPath = [dirPath copy];
      [self->_baseArchives removeAllObjects];
      [self->_archives removeAllObjects];
      [self->_dirtyArchives removeAllObjects];
    }
    os_unfair_lock_unlock(&self->_lock);
  });
}

- (nullable id<MTLBinaryArchive>)baseBinaryArchiveForDevice:(id<MTLDevice>)dev {
  if (!dev) return nil;
  NSString *baseCopy = nil;
  id<MTLBinaryArchive> existing = nil;
  os_unfair_lock_lock(&_lock);
  existing = _baseArchives[@(dev.registryID)];
  baseCopy = _baseArchiveDirPath;
  os_unfair_lock_unlock(&_lock);
  if (existing || baseCopy.length == 0) return existing;

  NSString *normBase = kmst_normalize_abs_path(baseCopy);
  if (normBase.length == 0) return nil;

  int bfd = open(normBase.fileSystemRepresentation, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
  if (bfd < 0) return nil;
  struct stat st;
  if (fstat(bfd, &st) != 0) {
    close(bfd);
    return nil;
  }

  NSString *archPath = nil;
  if (S_ISREG(st.st_mode)) {
    close(bfd);
    archPath = normBase;
  } else if (S_ISDIR(st.st_mode)) {
    NSString *mtlaName =
        [NSString stringWithFormat:@"pipelines-%llx.mtla", (unsigned long long)dev.registryID];
    int ffd = openat(bfd, mtlaName.fileSystemRepresentation, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    close(bfd);
    if (ffd < 0) return nil;
    struct stat fst;
    bool isReg = (fstat(ffd, &fst) == 0 && S_ISREG(fst.st_mode));
    close(ffd);
    if (!isReg) return nil;
    archPath = [normBase stringByAppendingPathComponent:mtlaName];
  } else {
    close(bfd);
    return nil;
  }

  MTLBinaryArchiveDescriptor *desc = [MTLBinaryArchiveDescriptor new];
  desc.url = [NSURL fileURLWithPath:archPath];
  NSError *err = nil;
  id<MTLBinaryArchive> arch = [dev newBinaryArchiveWithDescriptor:desc error:&err];
  if (!arch) return nil;

  os_unfair_lock_lock(&_lock);
  if ((self->_baseArchiveDirPath == nil) || ![self->_baseArchiveDirPath isEqualToString:baseCopy]) {
    os_unfair_lock_unlock(&_lock);
    return nil;
  }
  id<MTLBinaryArchive> raced = _baseArchives[@(dev.registryID)];
  if (!raced) {
    _baseArchives[@(dev.registryID)] = arch;
    raced = arch;
  }
  os_unfair_lock_unlock(&_lock);
  return raced;
}

- (nullable id<MTLBinaryArchive>)binaryArchiveForDevice:(id<MTLDevice>)dev {
  if (!dev) return nil;
  NSString *dirCopy = nil;
  NSString *baseCopy = nil;
  id<MTLBinaryArchive> existing = nil;
  os_unfair_lock_lock(&_lock);
  existing = _archives[@(dev.registryID)];
  dirCopy = _dirPath;
  baseCopy = _baseArchiveDirPath;
  os_unfair_lock_unlock(&_lock);
  if (existing || dirCopy.length == 0) return existing;

  NSString *normDir = kmst_normalize_abs_path(dirCopy);
  if (normDir.length == 0) return nil;

  int dirFD = -1;
  struct stat dirSt;
  if (!kmst_ensure_private_cache_dir(normDir, baseCopy, &dirFD, &dirSt)) return nil;

  NSString *mtlaName =
      [NSString stringWithFormat:@"pipelines-%llx.mtla", (unsigned long long)dev.registryID];
  NSString *archPath = [normDir stringByAppendingPathComponent:mtlaName];
  MTLBinaryArchiveDescriptor *desc = [MTLBinaryArchiveDescriptor new];
  struct stat ast;
  if (fstatat(dirFD, mtlaName.fileSystemRepresentation, &ast, AT_SYMLINK_NOFOLLOW) == 0) {
    if (!S_ISREG(ast.st_mode) || ast.st_uid != geteuid() ||
        kmst_target_aliases_base(&dirSt, &ast, baseCopy)) {
      close(dirFD);
      return nil;
    }
    desc.url = [NSURL fileURLWithPath:archPath];
  } else if (errno != ENOENT) {
    close(dirFD);
    return nil;
  }
  close(dirFD);

  NSError *err = nil;
  id<MTLBinaryArchive> arch = [dev newBinaryArchiveWithDescriptor:desc error:&err];
  if (!arch && desc.url) {
    desc.url = nil;
    arch = [dev newBinaryArchiveWithDescriptor:desc error:&err];
  }
  if (!arch) return nil;

  os_unfair_lock_lock(&_lock);
  if ((self->_dirPath == nil) || ![self->_dirPath isEqualToString:dirCopy]) {
    os_unfair_lock_unlock(&_lock);
    return nil;
  }
  id<MTLBinaryArchive> raced = _archives[@(dev.registryID)];
  if (!raced) {
    _archives[@(dev.registryID)] = arch;
    raced = arch;
  }
  os_unfair_lock_unlock(&_lock);
  return raced;
}

- (NSArray<id<MTLBinaryArchive>> *)binaryArchivesForDevice:(id<MTLDevice>)dev {
  if (!dev) return @[];
  id<MTLBinaryArchive> baseArch = [self baseBinaryArchiveForDevice:dev];
  id<MTLBinaryArchive> privArch = [self binaryArchiveForDevice:dev];
  if (baseArch && privArch) {
    return @[ baseArch, privArch ];
  }
  if (baseArch) return @[ baseArch ];
  if (privArch) return @[ privArch ];
  return @[];
}

- (void)recordComputeDescriptor:(MTLComputePipelineDescriptor *)desc
                      forDevice:(id<MTLDevice>)dev {
  if (!desc || !dev) return;
  id<MTLBinaryArchive> arch = [self binaryArchiveForDevice:dev];
  if (!arch) return;
  MTLComputePipelineDescriptor *copy = [desc copy];
  copy.binaryArchives = nil;
  dispatch_async(_archiveQueue, ^{
    @try {
      if ([arch addComputePipelineFunctionsWithDescriptor:copy error:nil]) {
        os_unfair_lock_lock(&self->_lock);
        if (self->_archives[@(dev.registryID)] == arch) {
          [self->_dirtyArchives addObject:@(dev.registryID)];
        }
        os_unfair_lock_unlock(&self->_lock);
      }
    } @catch (NSException *ex) {
      (void)ex;
    }
  });
}

- (void)recordRenderDescriptor:(MTLRenderPipelineDescriptor *)desc
                     forDevice:(id<MTLDevice>)dev {
  if (!desc || !dev) return;
  id<MTLBinaryArchive> arch = [self binaryArchiveForDevice:dev];
  if (!arch) return;
  MTLRenderPipelineDescriptor *copy = [desc copy];
  copy.binaryArchives = nil;
  dispatch_async(_archiveQueue, ^{
    @try {
      if ([arch addRenderPipelineFunctionsWithDescriptor:copy error:nil]) {
        os_unfair_lock_lock(&self->_lock);
        if (self->_archives[@(dev.registryID)] == arch) {
          [self->_dirtyArchives addObject:@(dev.registryID)];
        }
        os_unfair_lock_unlock(&self->_lock);
      }
    } @catch (NSException *ex) {
      (void)ex;
    }
  });
}

- (void)flushBinaryArchiveForDevice:(id<MTLDevice>)dev {
  if (!dev) return;
  dispatch_sync(_archiveQueue, ^{
    id<MTLBinaryArchive> arch = nil;
    NSString *dirCopy = nil;
    NSString *baseCopy = nil;
    os_unfair_lock_lock(&self->_lock);
    if ([self->_dirtyArchives containsObject:@(dev.registryID)]) {
      arch = self->_archives[@(dev.registryID)];
      dirCopy = self->_dirPath;
      baseCopy = self->_baseArchiveDirPath;
      [self->_dirtyArchives removeObject:@(dev.registryID)];
    }
    os_unfair_lock_unlock(&self->_lock);
    if (!arch || dirCopy.length == 0) return;

    NSString *normDir = kmst_normalize_abs_path(dirCopy);
    if (normDir.length == 0) return;
    struct stat dirSt;
    int dirFD = kmst_open_real_dir(normDir.fileSystemRepresentation, true, &dirSt);
    if (dirFD < 0) return;
    if (kmst_target_aliases_base(&dirSt, NULL, baseCopy) || fchmod(dirFD, 0700) != 0) {
      close(dirFD);
      return;
    }

    NSString *mtlaName =
        [NSString stringWithFormat:@"pipelines-%llx.mtla", (unsigned long long)dev.registryID];
    struct stat ast;
    if (fstatat(dirFD, mtlaName.fileSystemRepresentation, &ast, AT_SYMLINK_NOFOLLOW) == 0) {
      if (!S_ISREG(ast.st_mode) || ast.st_uid != geteuid() ||
          kmst_target_aliases_base(&dirSt, &ast, baseCopy)) {
        close(dirFD);
        return;
      }
    } else if (errno != ENOENT) {
      close(dirFD);
      return;
    }

    uint8_t rnd[16];
    arc4random_buf(rnd, sizeof(rnd));
    char hex[33];
    static const char kHex[] = "0123456789abcdef";
    for (size_t i = 0; i < sizeof(rnd); i++) {
      hex[i * 2] = kHex[rnd[i] >> 4];
      hex[i * 2 + 1] = kHex[rnd[i] & 0x0f];
    }
    hex[32] = '\0';
    NSString *tmpName = [NSString stringWithFormat:@"%@.tmp.%d.%s", mtlaName, getpid(), hex];
    if (fstatat(dirFD, tmpName.fileSystemRepresentation, &ast, AT_SYMLINK_NOFOLLOW) == 0 ||
        errno != ENOENT) {
      close(dirFD);
      return;
    }
    NSString *tmpPath = [normDir stringByAppendingPathComponent:tmpName];

    NSError *err = nil;
    if ([arch serializeToURL:[NSURL fileURLWithPath:tmpPath] error:&err]) {
      int tmpFD = openat(dirFD, tmpName.fileSystemRepresentation, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
      bool ok = false;
      if (tmpFD >= 0) {
        struct stat tst;
        if (fstat(tmpFD, &tst) == 0 && S_ISREG(tst.st_mode) && tst.st_uid == geteuid() &&
            fchmod(tmpFD, 0600) == 0) {
          ok = true;
        }
        close(tmpFD);
      }
      if (!ok || renameat(dirFD, tmpName.fileSystemRepresentation, dirFD, mtlaName.fileSystemRepresentation) != 0) {
        unlinkat(dirFD, tmpName.fileSystemRepresentation, 0);
      }
    } else {
      unlinkat(dirFD, tmpName.fileSystemRepresentation, 0);
    }
    close(dirFD);
  });
}

- (void)storeLibrary:(id<MTLLibrary>)lib forDevice:(id<MTLDevice>)dev journal:(KidoMetalLibJournal *)journal {
  if (!lib || !dev || !journal) return;
  NSData *key = cacheKeyForDevice(dev, journal->_sha256);
  os_unfair_lock_lock(&_lock);
  if (!_libs[key]) _libs[key] = lib;
  os_unfair_lock_unlock(&_lock);
}

- (nullable id<MTLLibrary>)libraryForDevice:(id<MTLDevice>)dev
                                    journal:(KidoMetalLibJournal *)journal
                                   cacheHit:(BOOL *_Nullable)hitOut
                                      error:(NSError **)errorOut {
  if (!dev || !journal) return nil;
  NSData *key = cacheKeyForDevice(dev, journal->_sha256);
  os_unfair_lock_lock(&_lock);
  id<MTLLibrary> cached = _libs[key];
  if (cached) {
    _libHits++;
    os_unfair_lock_unlock(&_lock);
    if (hitOut) *hitOut = YES;
    return cached;
  }
  _libMisses++;
  os_unfair_lock_unlock(&_lock);

  if (hitOut) *hitOut = NO;
  id<MTLLibrary> lib = compileLibrarySync(dev, journal, errorOut);
  if (lib) {
    os_unfair_lock_lock(&_lock);
    if (!_libs[key]) _libs[key] = lib;
    else lib = _libs[key];
    os_unfair_lock_unlock(&_lock);
  }
  return lib;
}

- (void)storeFunction:(id<MTLFunction>)fn forDevice:(id<MTLDevice>)dev journal:(KidoMetalFnJournal *)journal {
  if (!fn || !dev || !journal) return;
  NSData *key = cacheKeyForDevice(dev, journal->_sha256);
  os_unfair_lock_lock(&_lock);
  if (!_fns[key]) _fns[key] = fn;
  os_unfair_lock_unlock(&_lock);
}

- (nullable id<MTLFunction>)functionForDevice:(id<MTLDevice>)dev
                                      journal:(KidoMetalFnJournal *)journal
                                     cacheHit:(BOOL *_Nullable)hitOut
                                        error:(NSError **)errorOut {
  if (!dev || !journal) return nil;
  NSData *key = cacheKeyForDevice(dev, journal->_sha256);
  os_unfair_lock_lock(&_lock);
  id<MTLFunction> cached = _fns[key];
  os_unfair_lock_unlock(&_lock);
  if (cached) {
    if (hitOut) *hitOut = YES;
    return cached;
  }
  if (hitOut) *hitOut = NO;
  id<MTLLibrary> lib = [self libraryForDevice:dev journal:journal.libJournal cacheHit:NULL error:errorOut];
  if (!lib) return nil;
  id<MTLFunction> fn = createFunctionSync(lib, journal, errorOut);
  if (fn) {
    os_unfair_lock_lock(&_lock);
    if (!_fns[key]) _fns[key] = fn;
    else fn = _fns[key];
    os_unfair_lock_unlock(&_lock);
  }
  return fn;
}

- (void)storeComputePSO:(id<MTLComputePipelineState>)pso
              forDevice:(id<MTLDevice>)dev
                journal:(KidoMetalComputePSOJournal *)journal {
  if (!pso || !dev || !journal) return;
  NSData *key = cacheKeyForDevice(dev, journal->_sha256);
  os_unfair_lock_lock(&_lock);
  if (!_cPSOs[key]) _cPSOs[key] = pso;
  os_unfair_lock_unlock(&_lock);
}

- (nullable id<MTLComputePipelineState>)computePSOForDevice:(id<MTLDevice>)dev
                                                    journal:(KidoMetalComputePSOJournal *)journal
                                                   cacheHit:(BOOL *_Nullable)hitOut
                                                      error:(NSError **)errorOut {
  if (!dev || !journal) return nil;
  NSData *key = cacheKeyForDevice(dev, journal->_sha256);
  os_unfair_lock_lock(&_lock);
  id<MTLComputePipelineState> cached = _cPSOs[key];
  if (cached) {
    _psoHits++;
    os_unfair_lock_unlock(&_lock);
    if (hitOut) *hitOut = YES;
    return cached;
  }
  _psoMisses++;
  os_unfair_lock_unlock(&_lock);

  if (hitOut) *hitOut = NO;
  id<MTLFunction> fn = [self functionForDevice:dev journal:journal.fnJournal cacheHit:NULL error:errorOut];
  if (!fn) return nil;
  id<MTLLibrary> fnLib = [self libraryForDevice:dev journal:journal.fnJournal.libJournal cacheHit:NULL error:nil];

  MTLComputePipelineDescriptor *desc = [MTLComputePipelineDescriptor new];
  desc.computeFunction = fn;
  MTLLinkedFunctions *lf = kmtl_linked_functions_for_library(fnLib, journal.fnJournal.name);
  if (lf) desc.linkedFunctions = lf;
  if (journal.maxTG > 0) desc.maxTotalThreadsPerThreadgroup = (NSUInteger)journal.maxTG;
  if (journal.flags & 1ULL) desc.threadGroupSizeIsMultipleOfThreadExecutionWidth = YES;

  NSArray<id<MTLBinaryArchive>> *archs = [self binaryArchivesForDevice:dev];
  BOOL archiveHit = NO;
  id<MTLComputePipelineState> pso = nil;
  if (archs.count > 0) {
    desc.binaryArchives = archs;
    @try {
      pso = [dev newComputePipelineStateWithDescriptor:desc
                                               options:MTLPipelineOptionFailOnBinaryArchiveMiss
                                            reflection:nil
                                                 error:nil];
      if (pso) archiveHit = YES;
    } @catch (NSException *ex) {
      (void)ex;
    }
  }
  if (!pso) {
    @try {
      pso = [dev newComputePipelineStateWithDescriptor:desc
                                               options:MTLPipelineOptionNone
                                            reflection:nil
                                                 error:errorOut];
    } @catch (NSException *ex) {
      if (errorOut) *errorOut = kmst_err(20, ex.reason ?: @"compute PSO restore threw");
      return nil;
    }
  }
  if (pso) {
    if (archiveHit) {
      os_unfair_lock_lock(&_lock);
      _psoHits++;
      if (_psoMisses > 0) _psoMisses--;
      os_unfair_lock_unlock(&_lock);
      if (hitOut) *hitOut = YES;
    } else if ([self binaryArchiveForDevice:dev]) {
      [self recordComputeDescriptor:desc forDevice:dev];
    }
    os_unfair_lock_lock(&_lock);
    if (!_cPSOs[key]) _cPSOs[key] = pso;
    else pso = _cPSOs[key];
    os_unfair_lock_unlock(&_lock);
  }
  return pso;
}

- (void)storeRenderPSO:(id<MTLRenderPipelineState>)pso
             forDevice:(id<MTLDevice>)dev
               journal:(KidoMetalRenderPSOJournal *)journal {
  if (!pso || !dev || !journal) return;
  NSData *key = cacheKeyForDevice(dev, journal->_sha256);
  os_unfair_lock_lock(&_lock);
  if (!_rPSOs[key]) _rPSOs[key] = pso;
  os_unfair_lock_unlock(&_lock);
}

- (nullable id<MTLRenderPipelineState>)renderPSOForDevice:(id<MTLDevice>)dev
                                                  journal:(KidoMetalRenderPSOJournal *)journal
                                                 cacheHit:(BOOL *_Nullable)hitOut
                                                    error:(NSError **)errorOut {
  if (!dev || !journal) return nil;
  NSData *key = cacheKeyForDevice(dev, journal->_sha256);
  os_unfair_lock_lock(&_lock);
  id<MTLRenderPipelineState> cached = _rPSOs[key];
  if (cached) {
    _psoHits++;
    os_unfair_lock_unlock(&_lock);
    if (hitOut) *hitOut = YES;
    return cached;
  }
  _psoMisses++;
  os_unfair_lock_unlock(&_lock);

  if (hitOut) *hitOut = NO;
  id<MTLFunction> vtxFn = [self functionForDevice:dev journal:journal.vtxFnJournal cacheHit:NULL error:errorOut];
  if (!vtxFn) return nil;
  id<MTLLibrary> vtxLib = [self libraryForDevice:dev journal:journal.vtxFnJournal.libJournal cacheHit:NULL error:nil];
  id<MTLFunction> fragFn = nil;
  id<MTLLibrary> fragLib = nil;
  if (journal.fragFnJournal) {
    fragFn = [self functionForDevice:dev journal:journal.fragFnJournal cacheHit:NULL error:errorOut];
    if (!fragFn) return nil;
    fragLib = [self libraryForDevice:dev journal:journal.fragFnJournal.libJournal cacheHit:NULL error:nil];
  }
  NSString *descErr = nil;
  MTLRenderPipelineDescriptor *desc =
      kmtl_build_mtl_render_pso_desc(dev, vtxFn, fragFn, journal.payload, &descErr);
  if (!desc) {
    if (errorOut) *errorOut = kmst_err(21, descErr ?: @"render PSO descriptor rebuild failed");
    return nil;
  }
  MTLLinkedFunctions *vtxLF = kmtl_linked_functions_for_library(vtxLib, journal.vtxFnJournal.name);
  if (vtxLF) desc.vertexLinkedFunctions = vtxLF;
  if (journal.fragFnJournal) {
    MTLLinkedFunctions *fragLF = kmtl_linked_functions_for_library(fragLib, journal.fragFnJournal.name);
    if (fragLF) desc.fragmentLinkedFunctions = fragLF;
  }
  NSArray<id<MTLBinaryArchive>> *archs = [self binaryArchivesForDevice:dev];
  BOOL archiveHit = NO;
  id<MTLRenderPipelineState> pso = nil;
  if (archs.count > 0) {
    desc.binaryArchives = archs;
    @try {
      pso = [dev newRenderPipelineStateWithDescriptor:desc
                                              options:MTLPipelineOptionFailOnBinaryArchiveMiss
                                           reflection:nil
                                                error:nil];
      if (pso) archiveHit = YES;
    } @catch (NSException *ex) {
      (void)ex;
    }
  }
  if (!pso) {
    @try {
      pso = [dev newRenderPipelineStateWithDescriptor:desc error:errorOut];
    } @catch (NSException *ex) {
      if (errorOut) *errorOut = kmst_err(22, ex.reason ?: @"render PSO restore threw");
      return nil;
    }
  }
  if (pso) {
    if (archiveHit) {
      os_unfair_lock_lock(&_lock);
      _psoHits++;
      if (_psoMisses > 0) _psoMisses--;
      os_unfair_lock_unlock(&_lock);
      if (hitOut) *hitOut = YES;
    } else if ([self binaryArchiveForDevice:dev]) {
      [self recordRenderDescriptor:desc forDevice:dev];
    }
    os_unfair_lock_lock(&_lock);
    if (!_rPSOs[key]) _rPSOs[key] = pso;
    else pso = _rPSOs[key];
    os_unfair_lock_unlock(&_lock);
  }
  return pso;
}

- (void)getStatsLibHits:(uint64_t *_Nullable)libHits
              libMisses:(uint64_t *_Nullable)libMisses
                psoHits:(uint64_t *_Nullable)psoHits
              psoMisses:(uint64_t *_Nullable)psoMisses {
  os_unfair_lock_lock(&_lock);
  if (libHits) *libHits = _libHits;
  if (libMisses) *libMisses = _libMisses;
  if (psoHits) *psoHits = _psoHits;
  if (psoMisses) *psoMisses = _psoMisses;
  os_unfair_lock_unlock(&_lock);
}

- (void)reset {
  dispatch_sync(_archiveQueue, ^{
    os_unfair_lock_lock(&self->_lock);
    [self->_libs removeAllObjects];
    [self->_fns removeAllObjects];
    [self->_cPSOs removeAllObjects];
    [self->_rPSOs removeAllObjects];
    [self->_archives removeAllObjects];
    [self->_baseArchives removeAllObjects];
    [self->_dirtyArchives removeAllObjects];
    self->_libHits = 0;
    self->_libMisses = 0;
    self->_psoHits = 0;
    self->_psoMisses = 0;
    os_unfair_lock_unlock(&self->_lock);
  });
}

@end

/* --- Texture Pixel Dump & Restore Helpers --- */

static uint32_t texTotalSlices(id<MTLTexture> tex) {
  uint32_t s = (uint32_t)tex.arrayLength;
  if (tex.textureType == MTLTextureTypeCube || tex.textureType == MTLTextureTypeCubeArray) {
    s *= 6u;
  }
  return s ? s : 1u;
}

static bool texNeedsPixelDump(id<MTLTexture> tex) {
  if (!tex) return false;
  if (tex.storageMode == MTLStorageModeMemoryless) return false;
  if (tex.sampleCount > 1) return false;
  if (tex.textureType == MTLTextureTypeTextureBuffer) return false;
  return true;
}

typedef struct {
  uint32_t slice;
  uint32_t level;
  uint32_t aspect; /* 0 = normal, 1 = depth, 2 = stencil */
  uint32_t w;
  uint32_t h;
  uint32_t d;
  uint64_t bpr;
  uint64_t bpi;
  uint64_t total_bytes;
} kmst_subimg_info_t;

static void computeSubimgLayout(id<MTLTexture> tex,
                                uint32_t slice,
                                uint32_t level,
                                uint32_t aspect,
                                kmst_subimg_info_t *out) {
  memset(out, 0, sizeof(*out));
  out->slice = slice;
  out->level = level;
  out->aspect = aspect;
  uint32_t w = (uint32_t)(tex.width >> level);
  uint32_t h = (uint32_t)(tex.height >> level);
  uint32_t d = (uint32_t)(tex.depth >> level);
  if (w == 0) w = 1;
  if (h == 0) h = 1;
  if (d == 0) d = 1;
  out->w = w;
  out->h = h;
  out->d = d;

  kmtl_pixfmt_info_t pf = {1, 1, 4};
  if (aspect == 1) {
    pf.block_bytes = 4; /* Depth32Float plane */
  } else if (aspect == 2) {
    pf.block_bytes = 1; /* Stencil8 plane */
  } else {
    (void)kmtl_pixel_format_layout((uint32_t)tex.pixelFormat, &pf);
  }
  uint64_t bw = ((uint64_t)w + pf.block_w - 1ULL) / pf.block_w;
  uint64_t bh = ((uint64_t)h + pf.block_h - 1ULL) / pf.block_h;
  uint64_t minBpr = bw * pf.block_bytes;
  uint64_t bpr = kmst_align_up(minBpr, KMST_BLIT_ROW_ALIGN);
  if (bpr < minBpr) bpr = minBpr;
  uint64_t bpi = bpr * bh;
  out->bpr = bpr;
  out->bpi = bpi;
  out->total_bytes = bpi * (uint64_t)d;
}

static uint32_t texAspectCount(MTLPixelFormat fmt) {
  if (fmt == MTLPixelFormatDepth32Float_Stencil8) return 2u;
  return 1u;
}

static uint32_t texAspectCode(MTLPixelFormat fmt, uint32_t idx) {
  if (fmt == MTLPixelFormatDepth32Float_Stencil8) {
    return (idx == 0) ? 1u : 2u;
  }
  return 0u;
}

static MTLBlitOption texBlitOptionForAspect(uint32_t aspect) {
  if (aspect == 1u) return MTLBlitOptionDepthFromDepthStencil;
  if (aspect == 2u) return MTLBlitOptionStencilFromDepthStencil;
  return MTLBlitOptionNone;
}

static NSUInteger blitBprForTexture(id<MTLTexture> tex, uint64_t bpr) {
  if (tex.textureType == MTLTextureType1D || tex.textureType == MTLTextureType1DArray) {
    return 0;
  }
  return (NSUInteger)bpr;
}

static NSUInteger blitBpiForTexture(id<MTLTexture> tex, uint64_t bpi) {
  if (tex.textureType == MTLTextureType3D) {
    return (NSUInteger)bpi;
  }
  return 0;
}

/* --- SHM Mapping Record --- */

typedef struct {
  void *ptr;
  uint64_t offset;
  uint64_t len;
} kmst_shm_map_t;

/* --- KidoMetalDevice (Checkpoint) --- */

API_AVAILABLE(macos(27.0))
@implementation KidoMetalDevice (Checkpoint)

- (uint64_t)createHostEventForClient:(uint32_t)clientId
                        initialValue:(uint64_t)initialValue
                               error:(NSError **)errorOut {
  __block uint64_t outHandle = 0;
  __block NSError *outErr = nil;
  dispatch_sync(self.deviceQueue, ^{
    KidoMetalClientState *cs = self.clients[@(clientId)];
    if (!cs || cs.removed) {
      outErr = kmst_err(KMTL_ERR_PERM, @"unknown or removed client");
      return;
    }
    id<MTLDevice> dev = cs.slotGpu ?: self.slotGPUs[@(cs.slotId)] ?: self.gpu;
    if (!dev) {
      outErr = kmst_err(KMTL_ERR_DEV_REMOVED, @"GPU device unavailable");
      return;
    }
    id<MTLSharedEvent> ev = [dev newSharedEvent];
    if (!ev) {
      outErr = kmst_err(KMTL_ERR_NOMEM, @"newSharedEvent failed");
      return;
    }
    ev.signaledValue = initialValue;
    uint64_t h = self.nextHandle++;
    KidoMetalEventEntry *ent = [KidoMetalEventEntry new];
    ent.handle = h;
    ent.clientId = clientId;
    ent.event = ev;
    self.events[@(h)] = ent;
    outHandle = h;
  });
  if (errorOut && outErr) *errorOut = outErr;
  return outHandle;
}

- (nullable id<MTLSharedEvent>)hostEventForHandle:(uint64_t)handle clientId:(uint32_t)clientId {
  __block id<MTLSharedEvent> ev = nil;
  dispatch_sync(self.deviceQueue, ^{
    KidoMetalEventEntry *ent = self.events[@(handle)];
    if (ent && (clientId == 0 || ent.clientId == clientId)) {
      ev = ent.event;
    }
  });
  return ev;
}

- (BOOL)destroyHostEvent:(uint64_t)handle clientId:(uint32_t)clientId {
  __block BOOL removed = NO;
  dispatch_sync(self.deviceQueue, ^{
    KidoMetalEventEntry *ent = self.events[@(handle)];
    if (ent && (clientId == 0 || ent.clientId == clientId)) {
      [self.events removeObjectForKey:@(handle)];
      removed = YES;
    }
  });
  return removed;
}

/* Collect all live BAR4 SHM mappings (shared buffers + client completion pages). */
- (void)collectLiveSHMMappingsLocked:(kmst_shm_map_t **)outMaps count:(size_t *)outCount {
  size_t cap = self.buffers.count + self.clients.count + 4;
  kmst_shm_map_t *arr = (kmst_shm_map_t *)calloc(cap, sizeof(*arr));
  size_t n = 0;
  if (arr) {
    for (NSNumber *k in self.buffers) {
      KidoMetalBufferSlot *slot = self.buffers[k];
      if (!slot.isPrivate && !slot.destroyed && slot.hostPtr && slot.alignedLen > 0) {
        arr[n++] = (kmst_shm_map_t){.ptr = slot.hostPtr, .offset = slot.shmOffset, .len = slot.alignedLen};
      }
    }
    for (NSNumber *cid in self.clients) {
      KidoMetalClientState *cs = self.clients[cid];
      KidoMetalCompletionPage *cp = cs.compPage;
      if (cp && !cp.destroyed && cp->_hostPtr && cp->_len > 0) {
        arr[n++] = (kmst_shm_map_t){.ptr = cp->_hostPtr, .offset = cp->_shmOffset, .len = cp->_len};
      }
    }
  }
  *outMaps = arr;
  *outCount = n;
}

/* Quiesce all in-flight Metal command buffers, compiles, maps, and presents under a single monotonic deadline. */
- (BOOL)quiesceOffDeviceQueueWithTimeoutMs:(uint64_t)timeoutMs error:(NSError **)errorOut {
  BOOL hasDeadline = (timeoutMs > 0);
  uint64_t startNs = kmst_now_ns();
  uint64_t timeoutNs = (timeoutMs > UINT64_MAX / 1000000ULL) ? UINT64_MAX : (timeoutMs * 1000000ULL);
  uint64_t deadlineNs = (hasDeadline && startNs <= UINT64_MAX - timeoutNs)
                            ? (startNs + timeoutNs)
                            : UINT64_MAX;
  for (;;) {
    uint64_t nowNs = kmst_now_ns();
    if (hasDeadline && nowNs >= deadlineNs) {
      if (errorOut) *errorOut = kmst_err(EBUSY, @"EBUSY: timed out waiting for in-flight GPU work");
      return NO;
    }
    dispatch_time_t waitT = DISPATCH_TIME_FOREVER;
    if (hasDeadline) {
      uint64_t rem = deadlineNs - nowNs;
      waitT = dispatch_time(DISPATCH_TIME_NOW, (int64_t)(rem > (uint64_t)INT64_MAX ? (uint64_t)INT64_MAX : rem));
    }
    if (dispatch_group_wait(self.inFlightGroup, waitT) != 0) {
      if (hasDeadline && kmst_now_ns() >= deadlineNs) {
        if (errorOut) *errorOut = kmst_err(EBUSY, @"EBUSY: timed out waiting for in-flight GPU work");
        return NO;
      }
      continue;
    }
    if (self.display && ![self.display quiesceUntilUptimeNs:deadlineNs hasDeadline:hasDeadline]) {
      if (errorOut) *errorOut = kmst_err(EBUSY, @"EBUSY: timed out draining display presentation");
      return NO;
    }

    __block NSMutableArray<dispatch_group_t> *groups = [NSMutableArray array];
    __block BOOL idle = NO;
    dispatch_sync(self.deviceQueue, ^{
      for (NSNumber *cid in self.clients) {
        KidoMetalClientState *cs = self.clients[cid];
        if (cs.pendingMapsGroup) [groups addObject:cs.pendingMapsGroup];
        if (cs.pendingPresentsGroup) [groups addObject:cs.pendingPresentsGroup];
      }
      BOOL queuesDrained = YES;
      for (NSNumber *qk in self.queues) {
        KidoMetalQueueState *qs = (KidoMetalQueueState *)self.queues[qk].obj;
        if (qs->_inFlightCount > 0 || qs.completedSeq < qs.submittedSeq) {
          queuesDrained = NO;
          break;
        }
      }
      if (self.globalInFlightCmds == 0 && self.activeCompiles == 0 &&
          self.drainingBuffers.count == 0 && self.drainingCompPages.count == 0 &&
          queuesDrained) {
        idle = YES;
      }
    });

    BOOL groupsDone = YES;
    for (dispatch_group_t g in groups) {
      uint64_t gNow = kmst_now_ns();
      if (hasDeadline && gNow >= deadlineNs) {
        if (errorOut) *errorOut = kmst_err(EBUSY, @"EBUSY: timed out draining pending GPU operations");
        return NO;
      }
      uint64_t stepNs = 100ULL * NSEC_PER_MSEC;
      if (hasDeadline) {
        uint64_t rem = deadlineNs - gNow;
        if (rem < stepNs) stepNs = rem;
      }
      if (dispatch_group_wait(g, dispatch_time(DISPATCH_TIME_NOW, (int64_t)stepNs)) != 0) {
        groupsDone = NO;
        break;
      }
    }
    if (idle && groupsDone) {
      return YES;
    }
    uint64_t afterNs = kmst_now_ns();
    if (hasDeadline && afterNs >= deadlineNs) {
      if (errorOut) *errorOut = kmst_err(EBUSY, @"EBUSY: timed out quiescing Metal device state");
      return NO;
    }
    useconds_t sleepUs = 1000;
    if (hasDeadline) {
      uint64_t remUs = (deadlineNs - afterNs) / 1000ULL;
      if (remUs == 0) continue;
      if (remUs < (uint64_t)sleepUs) sleepUs = (useconds_t)remUs;
    }
    usleep(sleepUs);
  }
}

/* Stream one texture subimage (row-band chunked when large) directly to kmst_writer_t. */
static bool streamSubimgToWriter(kmst_writer_t *w,
                                 id<MTLTexture> tex,
                                 const kmst_subimg_info_t *info,
                                 id<MTLBuffer> _Nullable preStg,
                                 id<MTLDevice> dev,
                                 NSError **errorOut) {
  if (tex.storageMode == MTLStorageModePrivate) {
    if (preStg) {
      if (kmst_is_all_zero((const uint8_t *)preStg.contents, (size_t)info->total_bytes)) {
        return kw_u8(w, (uint8_t)KMST_DATA_ZERO) && kw_u64(w, 0);
      }
      return kw_u8(w, (uint8_t)KMST_DATA_RAW) && kw_u64(w, info->total_bytes) &&
             kw_bytes(w, preStg.contents, (size_t)info->total_bytes);
    }
    /* Stream row-bands of <= KMST_STAGING_CHUNK bytes from private texture. */
    kmtl_pixfmt_info_t pf = {1, 1, 4};
    if (info->aspect == 1) pf.block_bytes = 4;
    else if (info->aspect == 2) pf.block_bytes = 1;
    else (void)kmtl_pixel_format_layout((uint32_t)tex.pixelFormat, &pf);

    uint64_t maxBlockRows = info->bpr > 0 ? (KMST_STAGING_CHUNK / info->bpr) : 1ULL;
    if (maxBlockRows == 0) maxBlockRows = 1ULL;
    uint64_t bandH64 = maxBlockRows * (uint64_t)pf.block_h;
    if (bandH64 > info->h) bandH64 = info->h;
    uint32_t bandH = (uint32_t)bandH64;
    uint64_t maxBandRows = ((uint64_t)bandH + pf.block_h - 1ULL) / pf.block_h;
    uint64_t stgBytes = maxBandRows * info->bpr;
    id<MTLCommandQueue> sq = [dev newCommandQueue];
    id<MTLBuffer> stg = sq ? [dev newBufferWithLength:(NSUInteger)stgBytes options:MTLResourceStorageModeShared] : nil;
    if (!stg) {
      if (errorOut) *errorOut = kmst_err(ENOMEM, @"texture streaming staging buffer allocation failed");
      return false;
    }
    uint64_t leadingZeros = 0;
    BOOL wroteHdr = NO;
    for (uint32_t z = 0; z < info->d; z++) {
      for (uint32_t y = 0; y < info->h; y += bandH) {
        uint32_t curH = (info->h - y) < bandH ? (info->h - y) : bandH;
        uint64_t curBlockRows = ((uint64_t)curH + pf.block_h - 1ULL) / pf.block_h;
        uint64_t curBytes = curBlockRows * info->bpr;
        @autoreleasepool {
          id<MTLCommandBuffer> cb = [sq commandBuffer];
          id<MTLBlitCommandEncoder> b = cb ? [cb blitCommandEncoder] : nil;
          if (!b) {
            if (errorOut) *errorOut = kmst_err(EIO, @"blit encoder unavailable during texture stream");
            return false;
          }
          [b copyFromTexture:tex
                 sourceSlice:info->slice
                 sourceLevel:info->level
                sourceOrigin:MTLOriginMake(0, y, z)
                  sourceSize:MTLSizeMake(info->w, curH, 1)
                    toBuffer:stg
           destinationOffset:0
      destinationBytesPerRow:blitBprForTexture(tex, info->bpr)
    destinationBytesPerImage:0
                     options:texBlitOptionForAspect(info->aspect)];
          [b endEncoding];
          [cb commit];
          [cb waitUntilCompleted];
          if (cb.status != MTLCommandBufferStatusCompleted) {
            if (errorOut) *errorOut = kmst_err(EIO, @"GPU blit readback failed during texture stream");
            return false;
          }
          if (!wroteHdr) {
            if (kmst_is_all_zero((const uint8_t *)stg.contents, (size_t)curBytes)) {
              leadingZeros += curBytes;
            } else {
              if (!kw_u8(w, (uint8_t)KMST_DATA_RAW) || !kw_u64(w, info->total_bytes) ||
                  !kw_zeros(w, leadingZeros) || !kw_bytes(w, stg.contents, (size_t)curBytes)) {
                return false;
              }
              wroteHdr = YES;
            }
          } else {
            if (!kw_bytes(w, stg.contents, (size_t)curBytes)) return false;
          }
        }
      }
    }
    if (!wroteHdr) {
      return kw_u8(w, (uint8_t)KMST_DATA_ZERO) && kw_u64(w, 0);
    }
    return true;
  }

  /* Shared/Managed texture: stream row-bands if subimage exceeds KMST_STAGING_CHUNK. */
  if (info->total_bytes <= KMST_STAGING_CHUNK) {
    uint8_t *tmp = (uint8_t *)calloc(1, (size_t)info->total_bytes);
    if (!tmp) {
      if (errorOut) *errorOut = kmst_err(ENOMEM, @"shared texture readback allocation failed");
      return false;
    }
    MTLRegion reg = MTLRegionMake3D(0, 0, 0, info->w, info->h, info->d);
    [tex getBytes:tmp
      bytesPerRow:(NSUInteger)info->bpr
    bytesPerImage:(NSUInteger)info->bpi
       fromRegion:reg
      mipmapLevel:info->level
            slice:info->slice];
    bool ok = false;
    if (kmst_is_all_zero(tmp, (size_t)info->total_bytes)) {
      ok = kw_u8(w, (uint8_t)KMST_DATA_ZERO) && kw_u64(w, 0);
    } else {
      ok = kw_u8(w, (uint8_t)KMST_DATA_RAW) && kw_u64(w, info->total_bytes) &&
           kw_bytes(w, tmp, (size_t)info->total_bytes);
    }
    free(tmp);
    return ok;
  }

  kmtl_pixfmt_info_t pf = {1, 1, 4};
  (void)kmtl_pixel_format_layout((uint32_t)tex.pixelFormat, &pf);
  uint64_t maxBlockRows = info->bpr > 0 ? (KMST_STAGING_CHUNK / info->bpr) : 1ULL;
  if (maxBlockRows == 0) maxBlockRows = 1ULL;
  uint64_t bandH64 = maxBlockRows * (uint64_t)pf.block_h;
  if (bandH64 > info->h) bandH64 = info->h;
  uint32_t bandH = (uint32_t)bandH64;
  uint64_t maxBandBytes = (((uint64_t)bandH + pf.block_h - 1ULL) / pf.block_h) * info->bpr;
  uint8_t *bandBuf = (uint8_t *)malloc((size_t)maxBandBytes);
  if (!bandBuf) {
    if (errorOut) *errorOut = kmst_err(ENOMEM, @"shared texture streaming buffer failed");
    return false;
  }
  uint64_t leadingZeros = 0;
  BOOL wroteHdr = NO;
  for (uint32_t z = 0; z < info->d; z++) {
    for (uint32_t y = 0; y < info->h; y += bandH) {
      uint32_t curH = (info->h - y) < bandH ? (info->h - y) : bandH;
      uint64_t curBytes = (((uint64_t)curH + pf.block_h - 1ULL) / pf.block_h) * info->bpr;
      memset(bandBuf, 0, (size_t)curBytes);
      [tex getBytes:bandBuf
        bytesPerRow:(NSUInteger)info->bpr
      bytesPerImage:0
         fromRegion:MTLRegionMake3D(0, y, z, info->w, curH, 1)
        mipmapLevel:info->level
              slice:info->slice];
      if (!wroteHdr) {
        if (kmst_is_all_zero(bandBuf, (size_t)curBytes)) {
          leadingZeros += curBytes;
        } else {
          if (!kw_u8(w, (uint8_t)KMST_DATA_RAW) || !kw_u64(w, info->total_bytes) ||
              !kw_zeros(w, leadingZeros) || !kw_bytes(w, bandBuf, (size_t)curBytes)) {
            free(bandBuf);
            return false;
          }
          wroteHdr = YES;
        }
      } else {
        if (!kw_bytes(w, bandBuf, (size_t)curBytes)) {
          free(bandBuf);
          return false;
        }
      }
    }
  }
  free(bandBuf);
  if (!wroteHdr) {
    return kw_u8(w, (uint8_t)KMST_DATA_ZERO) && kw_u64(w, 0);
  }
  return true;
}

/* Stream a large private MTLBuffer directly to kmst_writer_t in <= KMST_STAGING_CHUNK pieces. */
static bool streamPrivBufToWriter(kmst_writer_t *w,
                                  id<MTLBuffer> pbuf,
                                  uint64_t len,
                                  id<MTLDevice> dev,
                                  NSError **errorOut) {
  if (!pbuf || len == 0) {
    return kw_u8(w, (uint8_t)KMST_DATA_ZERO) && kw_u64(w, 0);
  }
  uint64_t chunkCap = len < KMST_STAGING_CHUNK ? len : KMST_STAGING_CHUNK;
  id<MTLCommandQueue> sq = [dev newCommandQueue];
  id<MTLBuffer> stg = sq ? [dev newBufferWithLength:(NSUInteger)chunkCap options:MTLResourceStorageModeShared] : nil;
  if (!stg) {
    if (errorOut) *errorOut = kmst_err(ENOMEM, @"private buffer streaming staging allocation failed");
    return false;
  }
  uint64_t leadingZeros = 0;
  BOOL wroteHdr = NO;
  for (uint64_t off = 0; off < len; off += chunkCap) {
    uint64_t cur = (len - off) < chunkCap ? (len - off) : chunkCap;
    @autoreleasepool {
      id<MTLCommandBuffer> cb = [sq commandBuffer];
      id<MTLBlitCommandEncoder> b = cb ? [cb blitCommandEncoder] : nil;
      if (!b) {
        if (errorOut) *errorOut = kmst_err(EIO, @"blit encoder unavailable during private buffer stream");
        return false;
      }
      [b copyFromBuffer:pbuf sourceOffset:(NSUInteger)off toBuffer:stg destinationOffset:0 size:(NSUInteger)cur];
      [b endEncoding];
      [cb commit];
      [cb waitUntilCompleted];
      if (cb.status != MTLCommandBufferStatusCompleted) {
        if (errorOut) *errorOut = kmst_err(EIO, @"GPU blit readback failed during private buffer stream");
        return false;
      }
      if (!wroteHdr) {
        if (kmst_is_all_zero((const uint8_t *)stg.contents, (size_t)cur)) {
          leadingZeros += cur;
        } else {
          if (!kw_u8(w, (uint8_t)KMST_DATA_RAW) || !kw_u64(w, len) ||
              !kw_zeros(w, leadingZeros) || !kw_bytes(w, stg.contents, (size_t)cur)) {
            return false;
          }
          wroteHdr = YES;
        }
      } else {
        if (!kw_bytes(w, stg.contents, (size_t)cur)) return false;
      }
    }
  }
  if (!wroteHdr) {
    return kw_u8(w, (uint8_t)KMST_DATA_ZERO) && kw_u64(w, 0);
  }
  return true;
}

/* Serialize quiesced Metal state to statePath + sparse BAR4 backing file shmPath (runs on deviceQueue). */
- (BOOL)serializeStateLockedToPath:(nullable NSString *)statePath
                           stateFD:(int)stateFD
                           shmPath:(nullable NSString *)shmPath
                    overrideSlotId:(uint32_t)overrideSlotId
                   overrideSlotGen:(uint32_t)overrideSlotGen
                   hasOverrideSlot:(BOOL)hasOverrideSlot
                             stats:(kmst_stats_t *_Nullable)statsOut
                             error:(NSError **)errorOut {
  if (self->_gfx.accel_structs.count > 0) {
    if (errorOut) {
      *errorOut = kmst_err(ENOTSUP, @"live checkpoint unsupported while acceleration structures are active");
    }
    return NO;
  }
  uint64_t tSerStart = kmst_now_ns();
  uint64_t shmCopied = 0;

  /* 1. Write sparse BAR4 SHM backing file atomically via tmp + rename (VZ path mode only). */
  uint64_t tShm0 = kmst_now_ns();
  if (shmPath.length > 0) {
    NSString *tmpShm = [shmPath stringByAppendingFormat:@".tmp.%d.%llu",
                                                        getpid(), (unsigned long long)tShm0];
    int sfd = open(tmpShm.fileSystemRepresentation, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (sfd < 0) {
      if (errorOut) *errorOut = kmst_err(errno, [NSString stringWithFormat:@"create %@: %s", shmPath, strerror(errno)]);
      return NO;
    }
    if (ftruncate(sfd, (off_t)self.memoryLimitBytes) != 0) {
      int se = errno;
      close(sfd);
      unlink(tmpShm.fileSystemRepresentation);
      if (errorOut) *errorOut = kmst_err(se, [NSString stringWithFormat:@"ftruncate %@: %s", shmPath, strerror(se)]);
      return NO;
    }
    kmst_shm_map_t *maps = NULL;
    size_t mapCount = 0;
    [self collectLiveSHMMappingsLocked:&maps count:&mapCount];
    BOOL shmOk = YES;
    int shmErr = 0;
    for (size_t i = 0; i < mapCount; i++) {
      if (maps[i].offset > self.memoryLimitBytes || maps[i].len > self.memoryLimitBytes - maps[i].offset) {
        shmErr = EINVAL;
        shmOk = NO;
        break;
      }
      if (!kmst_is_all_zero((const uint8_t *)maps[i].ptr, (size_t)maps[i].len)) {
        if (!kmst_pwrite_all(sfd, maps[i].ptr, (size_t)maps[i].len, (off_t)maps[i].offset)) {
          shmErr = errno ? errno : EIO;
          shmOk = NO;
          break;
        }
        shmCopied += maps[i].len;
      }
    }
    free(maps);
    if (close(sfd) != 0 && shmOk) {
      shmErr = errno ? errno : EIO;
      shmOk = NO;
    }
    if (!shmOk) {
      int se = shmErr ? shmErr : EIO;
      unlink(tmpShm.fileSystemRepresentation);
      if (errorOut) *errorOut = kmst_err(se, [NSString stringWithFormat:@"write BAR4 SHM %@: %s", shmPath, strerror(se)]);
      return NO;
    }
    if (rename(tmpShm.fileSystemRepresentation, shmPath.fileSystemRepresentation) != 0) {
      int se = errno;
      unlink(tmpShm.fileSystemRepresentation);
      if (errorOut) *errorOut = kmst_err(se, [NSString stringWithFormat:@"rename BAR4 SHM %@: %s", shmPath, strerror(se)]);
      return NO;
    }
  }
  uint64_t tShm1 = kmst_now_ns();
  if (statsOut) {
    statsOut->shm_write_ns = tShm1 - tShm0;
    statsOut->shm_copied_bytes = shmCopied;
  }

  /* 2. Flush persistent MTLBinaryArchive for every active GPU so child forks hit disk cache. */
  for (NSNumber *sid in self.slotGPUs) {
    [[KidoMetalPipelineCache sharedCache] flushBinaryArchiveForDevice:self.slotGPUs[sid]];
  }
  if (self.gpu) {
    [[KidoMetalPipelineCache sharedCache] flushBinaryArchiveForDevice:self.gpu];
  }

  /* 3. Batched GPU->staging readback for small private buffers & textures (<= KMST_BATCH_STG_MAX);
        larger private resources stream directly to disk in <= KMST_STAGING_CHUNK pieces during section serialization. */
  uint64_t tBlit0 = kmst_now_ns();
  uint64_t batchStgBytes = 0;
  NSMutableDictionary<NSNumber *, id<MTLBuffer>> *privBufStaging = [NSMutableDictionary dictionary];
  NSMutableDictionary<NSNumber *, NSArray<id<MTLBuffer>> *> *texStaging = [NSMutableDictionary dictionary];
  NSMutableDictionary<NSNumber *, id<MTLCommandBuffer>> *devBlitCBs = [NSMutableDictionary dictionary];
  NSMutableDictionary<NSNumber *, id<MTLBlitCommandEncoder>> *devBlitEncs = [NSMutableDictionary dictionary];

  id<MTLBlitCommandEncoder> (^getBlitEnc)(id<MTLDevice>) = ^id<MTLBlitCommandEncoder>(id<MTLDevice> dev) {
    NSNumber *rk = @(dev.registryID);
    id<MTLBlitCommandEncoder> enc = devBlitEncs[rk];
    if (enc) return enc;
    id<MTLCommandQueue> q = [dev newCommandQueue];
    id<MTLCommandBuffer> cb = q ? [q commandBuffer] : nil;
    enc = cb ? [cb blitCommandEncoder] : nil;
    if (cb && enc) {
      devBlitCBs[rk] = cb;
      devBlitEncs[rk] = enc;
    }
    return enc;
  };
  void (^endOpenBlits)(void) = ^{
    for (NSNumber *rk in devBlitEncs) {
      [devBlitEncs[rk] endEncoding];
    }
    [devBlitEncs removeAllObjects];
  };

  for (NSNumber *bk in self.buffers) {
    KidoMetalBufferSlot *slot = self.buffers[bk];
    if (!slot.isPrivate || slot.destroyed || !slot.mtlBuffer || slot.alignedLen == 0) continue;
    if (slot.alignedLen > KMST_STAGING_CHUNK || batchStgBytes > KMST_BATCH_STG_MAX - slot.alignedLen) {
      continue; /* Stream in <= KMST_STAGING_CHUNK pieces directly to disk. */
    }
    id<MTLDevice> dev = slot.mtlBuffer.device ?: self.gpu;
    id<MTLBuffer> stg = [dev newBufferWithLength:(NSUInteger)slot.alignedLen options:MTLResourceStorageModeShared];
    id<MTLBlitCommandEncoder> benc = stg ? getBlitEnc(dev) : nil;
    if (!stg || !benc) {
      endOpenBlits();
      if (errorOut) *errorOut = kmst_err(ENOMEM, @"staging buffer allocation failed for private buffer");
      return NO;
    }
    [benc copyFromBuffer:slot.mtlBuffer sourceOffset:0 toBuffer:stg destinationOffset:0 size:(NSUInteger)slot.alignedLen];
    privBufStaging[bk] = stg;
    batchStgBytes += slot.alignedLen;
  }

  /* Collect all textures requiring GPU readback: live private root textures, detached private parents,
     and acquired private swapchain textures. */
  NSMutableDictionary<NSNumber *, id<MTLTexture>> *allDumpTex = [NSMutableDictionary dictionary];
  NSMutableArray<KidoMetalTexJournal *> *detachedParents = [NSMutableArray array];
  NSMutableDictionary<NSValue *, NSNumber *> *detachedParentIds = [NSMutableDictionary dictionary];
  NSMutableDictionary<NSValue *, NSNumber *> *canonTexByPtr = [NSMutableDictionary dictionary];
  NSMutableDictionary<NSNumber *, NSNumber *> *aliasToCanon = [NSMutableDictionary dictionary];
  uint64_t nextSynthTexId = 1ULL << 62;

  for (uint32_t i = 0; i < self->_gfx.textures.cap; i++) {
    kmtl_handle_entry_t *e = &self->_gfx.textures.slots[i];
    if (e->handle == 0 || !e->obj) continue;
    id<MTLTexture> tex = (__bridge id<MTLTexture>)e->obj;
    KidoMetalTexJournal *tj = self.textureJournals[@(e->handle)];
    if ((e->flags & KMTL_TEX_ENTRY_FLAG_SWAPCHAIN) != 0) {
      BOOL needDump = (self.lastPresentedTexHandle != 0 && e->handle == self.lastPresentedTexHandle);
      if (!needDump && self->_surfacesInitialized) {
        for (uint32_t si = 0; si < self->_surfaces.count && !needDump; si++) {
          const kmtl_surface_t *sf = &self->_surfaces.items[si];
          for (uint32_t k = 0; k < sf->drawable_count; k++) {
            if (sf->slots[k].tex_handle == e->handle && sf->slots[k].state == KMTL_SWAP_SLOT_ACQUIRED) {
              needDump = YES;
              break;
            }
          }
        }
      }
      if (needDump && texNeedsPixelDump(tex)) {
        allDumpTex[@(e->handle)] = tex;
      }
      continue;
    }
    if (tj && (tj.desc.flags & KMTL_TEX_DESC_FLAG_VIEW)) {
      if (!kmtl_ht_find(&self->_gfx.textures, tj.desc.parent_handle) && tj.parentTex && tj.parentJournal) {
        NSValue *pv = [NSValue valueWithNonretainedObject:tj.parentJournal];
        if (!detachedParentIds[pv]) {
          uint64_t synId = nextSynthTexId++;
          detachedParentIds[pv] = @(synId);
          [detachedParents addObject:tj.parentJournal];
          if (texNeedsPixelDump(tj.parentTex)) {
            allDumpTex[@(synId)] = tj.parentTex;
          }
        }
      }
      continue;
    }
    NSValue *ptrKey = [NSValue valueWithPointer:(__bridge const void *)tex];
    NSNumber *existingCanon = canonTexByPtr[ptrKey];
    if (existingCanon) {
      aliasToCanon[@(e->handle)] = existingCanon;
      continue;
    }
    canonTexByPtr[ptrKey] = @(e->handle);
    if (texNeedsPixelDump(tex)) {
      allDumpTex[@(e->handle)] = tex;
    }
  }

  for (NSNumber *tk in allDumpTex) {
    id<MTLTexture> tex = allDumpTex[tk];
    if (tex.storageMode != MTLStorageModePrivate) continue;
    uint32_t slices = texTotalSlices(tex);
    uint32_t mips = (uint32_t)tex.mipmapLevelCount;
    uint32_t aspects = texAspectCount(tex.pixelFormat);
    uint64_t texTotal = 0;
    BOOL canBatch = YES;
    for (uint32_t s = 0; s < slices && canBatch; s++) {
      for (uint32_t m = 0; m < mips && canBatch; m++) {
        for (uint32_t a = 0; a < aspects; a++) {
          kmst_subimg_info_t info;
          computeSubimgLayout(tex, s, m, texAspectCode(tex.pixelFormat, a), &info);
          if (info.total_bytes > KMST_STAGING_CHUNK || texTotal > KMST_STAGING_CHUNK - info.total_bytes) {
            canBatch = NO;
            break;
          }
          texTotal += info.total_bytes;
        }
      }
    }
    if (!canBatch || batchStgBytes > KMST_BATCH_STG_MAX - texTotal) {
      continue; /* Stream row-bands directly to disk during section serialization. */
    }
    id<MTLDevice> dev = tex.device ?: self.gpu;
    id<MTLBlitCommandEncoder> benc = getBlitEnc(dev);
    if (!benc) {
      endOpenBlits();
      if (errorOut) *errorOut = kmst_err(ENOMEM, @"blit encoder unavailable for private texture dump");
      return NO;
    }
    NSMutableArray<id<MTLBuffer>> *subBufs = [NSMutableArray arrayWithCapacity:(NSUInteger)slices * mips * aspects];
    for (uint32_t s = 0; s < slices; s++) {
      for (uint32_t m = 0; m < mips; m++) {
        for (uint32_t a = 0; a < aspects; a++) {
          kmst_subimg_info_t info;
          computeSubimgLayout(tex, s, m, texAspectCode(tex.pixelFormat, a), &info);
          id<MTLBuffer> stg = [dev newBufferWithLength:(NSUInteger)info.total_bytes options:MTLResourceStorageModeShared];
          if (!stg) {
            endOpenBlits();
            if (errorOut) *errorOut = kmst_err(ENOMEM, @"texture staging buffer allocation failed");
            return NO;
          }
          [benc copyFromTexture:tex
                    sourceSlice:s
                    sourceLevel:m
                   sourceOrigin:MTLOriginMake(0, 0, 0)
                     sourceSize:MTLSizeMake(info.w, info.h, info.d)
                       toBuffer:stg
              destinationOffset:0
         destinationBytesPerRow:blitBprForTexture(tex, info.bpr)
       destinationBytesPerImage:blitBpiForTexture(tex, info.bpi)
                        options:texBlitOptionForAspect(info.aspect)];
          [subBufs addObject:stg];
        }
      }
    }
    texStaging[tk] = subBufs;
    batchStgBytes += texTotal;
  }

  for (NSNumber *rk in devBlitEncs) {
    [devBlitEncs[rk] endEncoding];
  }
  for (NSNumber *rk in devBlitCBs) {
    [devBlitCBs[rk] commit];
  }
  for (NSNumber *rk in devBlitCBs) {
    [devBlitCBs[rk] waitUntilCompleted];
    if (devBlitCBs[rk].status != MTLCommandBufferStatusCompleted) {
      if (errorOut) *errorOut = kmst_err(EIO, @"GPU blit readback failed during checkpoint");
      return NO;
    }
  }
  uint64_t tBlit1 = kmst_now_ns();
  if (statsOut) statsOut->blit_ns = tBlit1 - tBlit0;

  /* 4. Deduplicate Library Blobs & Function Specs referenced by ANY live library/fn/PSO. */
  NSMutableDictionary<NSData *, KidoMetalLibJournal *> *uniqueLibs = [NSMutableDictionary dictionary];
  NSMutableDictionary<NSData *, KidoMetalFnJournal *> *uniqueFns = [NSMutableDictionary dictionary];

  void (^regLib)(KidoMetalLibJournal *) = ^(KidoMetalLibJournal *lj) {
    if (!lj) return;
    NSData *hk = [NSData dataWithBytes:lj->_sha256 length:KMST_SHA256_LEN];
    if (!uniqueLibs[hk]) uniqueLibs[hk] = lj;
  };
  void (^regFn)(KidoMetalFnJournal *) = ^(KidoMetalFnJournal *fj) {
    if (!fj) return;
    regLib(fj.libJournal);
    NSData *hk = [NSData dataWithBytes:fj->_sha256 length:KMST_SHA256_LEN];
    if (!uniqueFns[hk]) uniqueFns[hk] = fj;
  };

  for (NSNumber *k in self.libraries) {
    KidoMetalObjEntry *e = self.libraries[k];
    if ([e.journal isKindOfClass:[KidoMetalLibJournal class]]) regLib((KidoMetalLibJournal *)e.journal);
  }
  for (NSNumber *k in self.functions) {
    KidoMetalObjEntry *e = self.functions[k];
    if ([e.journal isKindOfClass:[KidoMetalFnJournal class]]) regFn((KidoMetalFnJournal *)e.journal);
  }
  for (NSNumber *k in self.pipelines) {
    KidoMetalObjEntry *e = self.pipelines[k];
    if ([e.journal isKindOfClass:[KidoMetalComputePSOJournal class]]) {
      regFn(((KidoMetalComputePSOJournal *)e.journal).fnJournal);
    }
  }
  for (NSNumber *k in self.renderPSOJournals) {
    KidoMetalRenderPSOJournal *rj = self.renderPSOJournals[k];
    regFn(rj.vtxFnJournal);
    regFn(rj.fragFnJournal);
  }

  /* 5. Stream top-level KMST binary image directly to passed FD or atomic temp file. */
  BOOL usingPassedFD = (stateFD >= 0);
  NSString *tmpState = nil;
  int fd = stateFD;
  if (usingPassedFD) {
    if (ftruncate(fd, 0) != 0 || lseek(fd, 0, SEEK_SET) != 0) {
      if (errorOut) *errorOut = kmst_err(errno, @"rewind checkpoint fd failed");
      return NO;
    }
  } else {
    tmpState = [statePath stringByAppendingFormat:@".tmp.%d.%llu",
                                                  getpid(), (unsigned long long)kmst_now_ns()];
    fd = open(tmpState.fileSystemRepresentation, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) {
      if (errorOut) *errorOut = kmst_err(errno, [NSString stringWithFormat:@"create %@: %s", statePath, strerror(errno)]);
      return NO;
    }
  }
  kmst_writer_t w;
  if (!kw_init(&w, fd)) {
    if (!usingPassedFD) {
      close(fd);
      unlink(tmpState.fileSystemRepresentation);
    }
    if (errorOut) *errorOut = kmst_err(ENOMEM, @"checkpoint stream buffer allocation failed");
    return NO;
  }

  NSError *streamErr = nil;
  kmst_header_t hdr = {0};
  hdr.magic = KMST_MAGIC;
  hdr.version = KMST_VERSION;
  if (self.display || (self->_surfacesInitialized && self->_surfaces.count > 0)) {
    hdr.flags |= KMST_HDR_HAS_DISPLAY;
  }
  if (kmtl_hotplug_is_dormant(&self->_hotplug)) {
    hdr.flags |= KMST_HDR_DORMANT;
  }
  hdr.host_page_size = self.hostPageSize;
  hdr.shm_limit_bytes = self.memoryLimitBytes;
  hdr.next_handle = self.nextHandle;
  hdr.next_session_tok = self.nextSessionToken;
  hdr.topology_epoch = self->_hotplug.topology_epoch;
  hdr.hotplug_next_gen = self->_hotplug.next_generation;
  hdr.hotplug_max_slots = self->_hotplug.max_slots;

  uint32_t secCount = 0;
  kmst_sec_mark_t mark;
  BOOL streamOk = kw_bytes(&w, &hdr, sizeof(hdr));

  /* Helper to stream texture pixel subimages directly into kmst_writer_t. */
  __block NSError *texStreamErr = nil;
  BOOL (^emitTexPixels)(kmst_writer_t *, NSNumber *, id<MTLTexture>) =
      ^BOOL(kmst_writer_t *wr, NSNumber *tk, id<MTLTexture> tex) {
        if (!texNeedsPixelDump(tex)) {
          return kw_u32(wr, 0);
        }
        uint32_t slices = texTotalSlices(tex);
        uint32_t mips = (uint32_t)tex.mipmapLevelCount;
        uint32_t aspects = texAspectCount(tex.pixelFormat);
        uint32_t totalSubs = slices * mips * aspects;
        if (!kw_u32(wr, totalSubs)) return NO;
        NSArray<id<MTLBuffer>> *stgList = texStaging[tk];
        NSUInteger stgIdx = 0;
        id<MTLDevice> dev = tex.device ?: self.gpu;
        for (uint32_t s = 0; s < slices; s++) {
          for (uint32_t m = 0; m < mips; m++) {
            for (uint32_t a = 0; a < aspects; a++) {
              kmst_subimg_info_t info;
              computeSubimgLayout(tex, s, m, texAspectCode(tex.pixelFormat, a), &info);
              if (!kw_u32(wr, info.slice) || !kw_u32(wr, info.level) || !kw_u32(wr, info.aspect) ||
                  !kw_u32(wr, info.w) || !kw_u32(wr, info.h) || !kw_u32(wr, info.d) ||
                  !kw_u64(wr, info.bpr) || !kw_u64(wr, info.bpi)) {
                return NO;
              }
              id<MTLBuffer> preStg = (tex.storageMode == MTLStorageModePrivate && stgIdx < stgList.count)
                                         ? stgList[stgIdx++]
                                         : nil;
              if (!streamSubimgToWriter(wr, tex, &info, preStg, dev, &texStreamErr)) {
                return NO;
              }
            }
          }
        }
        return YES;
      };

  /* Section 1: Hotplug Slots */
  if (streamOk && kw_begin_sec(&w, KMST_SEC_SLOTS, &mark)) {
    uint32_t cnt = 0;
    for (size_t i = 0; i < self->_hotplug.count && streamOk; i++) {
      const kmtl_hotplug_slot_t *s = &self->_hotplug.slots[i];
      if (!s->in_use) continue;
      streamOk = kw_u32(&w, s->slot_id) && kw_u32(&w, s->generation) && kw_u32(&w, s->state) &&
                 kw_u32(&w, s->flags) && kw_u64(&w, s->bar4_offset) && kw_u64(&w, s->bar4_size) &&
                 kw_u64(&w, s->private_vram_bytes) && kw_u64(&w, s->lease_min_ns) &&
                 kw_u64(&w, s->effective_features) && kw_u64(&w, s->effective_family_mask) &&
                 kw_bytes(&w, s->spec, sizeof(s->spec)) && kw_bytes(&w, &s->info, sizeof(s->info));
      cnt++;
    }
    if (streamOk) streamOk = kw_end_sec(&w, &mark, cnt, &secCount);
  } else {
    streamOk = NO;
  }

  /* Section 2: Clients + Completion Pages */
  if (streamOk && kw_begin_sec(&w, KMST_SEC_CLIENTS, &mark)) {
    uint32_t cnt = 0;
    for (NSNumber *cid in self.clients) {
      if (!streamOk) break;
      KidoMetalClientState *cs = self.clients[cid];
      uint32_t cflags = (cs.removed ? 1u : 0u) | (cs.allowGraphics ? 2u : 0u) |
                        (cs.allowDisplay ? 4u : 0u) | (cs.allowRaytracing ? 16u : 0u) |
                        ((cs.clientCaps & KMTL_CLIENT_CAP_SHARED_OVERFLOW) ? 32u : 0u);
      KidoMetalCompletionPage *cp = cs.compPage;
      BOOL hasCP = (cp != nil && !cp.destroyed && cp->_hostPtr != NULL && cp->_len > 0);
      if (hasCP) cflags |= 8u;
      uint32_t outSlotId = hasOverrideSlot ? overrideSlotId : cs.slotId;
      uint32_t outSlotGen = hasOverrideSlot ? overrideSlotGen : cs.slotGeneration;
      streamOk = kw_u32(&w, cs.clientId) && kw_u32(&w, outSlotId) && kw_u32(&w, outSlotGen) &&
                 kw_u32(&w, cflags) && kw_u64(&w, cs.sessionToken);
      if (streamOk && hasCP) {
        streamOk = kw_u64(&w, cp->_shmOffset) && kw_u64(&w, cp->_len) && kw_u32(&w, cp->_slotCount) &&
                   kw_u64(&w, cp->_usedMask) && kw_bytes(&w, cp->_slotGen, sizeof(cp->_slotGen));
      }
      cnt++;
    }
    if (streamOk) streamOk = kw_end_sec(&w, &mark, cnt, &secCount);
  } else {
    streamOk = NO;
  }

  /* Section 3: Deduplicated Library Blobs */
  if (streamOk && kw_begin_sec(&w, KMST_SEC_LIB_BLOBS, &mark)) {
    uint32_t cnt = 0;
    for (NSData *hk in uniqueLibs) {
      if (!streamOk) break;
      KidoMetalLibJournal *lj = uniqueLibs[hk];
      streamOk = kw_bytes(&w, lj->_sha256, KMST_SHA256_LEN) && kw_u32(&w, lj.kind) &&
                 kw_u64(&w, (uint64_t)lj.payload.length) && kw_bytes(&w, lj.payload.bytes, lj.payload.length);
      cnt++;
    }
    if (streamOk) streamOk = kw_end_sec(&w, &mark, cnt, &secCount);
  } else {
    streamOk = NO;
  }

  /* Section 4: Deduplicated Function Specs */
  if (streamOk && kw_begin_sec(&w, KMST_SEC_FN_SPECS, &mark)) {
    uint32_t cnt = 0;
    for (NSData *hk in uniqueFns) {
      if (!streamOk) break;
      KidoMetalFnJournal *fj = uniqueFns[hk];
      streamOk = kw_bytes(&w, fj->_sha256, KMST_SHA256_LEN) &&
                 kw_bytes(&w, fj.libJournal->_sha256, KMST_SHA256_LEN) && kw_str(&w, fj.name) &&
                 kw_u64(&w, (uint64_t)fj.payload.length) && kw_bytes(&w, fj.payload.bytes, fj.payload.length);
      cnt++;
    }
    if (streamOk) streamOk = kw_end_sec(&w, &mark, cnt, &secCount);
  } else {
    streamOk = NO;
  }

  /* Section 5: Live Libraries */
  if (streamOk && kw_begin_sec(&w, KMST_SEC_LIBRARIES, &mark)) {
    uint32_t cnt = 0;
    for (NSNumber *k in self.libraries) {
      if (!streamOk) break;
      KidoMetalObjEntry *e = self.libraries[k];
      KidoMetalLibJournal *lj = (KidoMetalLibJournal *)e.journal;
      if (!lj) continue;
      streamOk = kw_u64(&w, e.handle) && kw_u32(&w, e.clientId) &&
                 kw_bytes(&w, lj->_sha256, KMST_SHA256_LEN);
      cnt++;
    }
    if (streamOk) streamOk = kw_end_sec(&w, &mark, cnt, &secCount);
  } else {
    streamOk = NO;
  }

  /* Section 6: Live Functions */
  if (streamOk && kw_begin_sec(&w, KMST_SEC_FUNCTIONS, &mark)) {
    uint32_t cnt = 0;
    for (NSNumber *k in self.functions) {
      if (!streamOk) break;
      KidoMetalObjEntry *e = self.functions[k];
      KidoMetalFnJournal *fj = (KidoMetalFnJournal *)e.journal;
      if (!fj) continue;
      streamOk = kw_u64(&w, e.handle) && kw_u32(&w, e.clientId) &&
                 kw_bytes(&w, fj->_sha256, KMST_SHA256_LEN) && kw_str(&w, e.debugName);
      cnt++;
    }
    if (streamOk) streamOk = kw_end_sec(&w, &mark, cnt, &secCount);
  } else {
    streamOk = NO;
  }

  /* Section 7: Live Compute PSOs */
  if (streamOk && kw_begin_sec(&w, KMST_SEC_COMPUTE_PSOS, &mark)) {
    uint32_t cnt = 0;
    for (NSNumber *k in self.pipelines) {
      if (!streamOk) break;
      KidoMetalObjEntry *e = self.pipelines[k];
      KidoMetalComputePSOJournal *pj = (KidoMetalComputePSOJournal *)e.journal;
      if (!pj) continue;
      streamOk = kw_u64(&w, e.handle) && kw_u32(&w, e.clientId) &&
                 kw_bytes(&w, pj.fnJournal->_sha256, KMST_SHA256_LEN) && kw_u64(&w, pj.maxTG) &&
                 kw_u64(&w, pj.flags) && kw_str(&w, e.debugName);
      cnt++;
    }
    if (streamOk) streamOk = kw_end_sec(&w, &mark, cnt, &secCount);
  } else {
    streamOk = NO;
  }

  /* Section 8: Live Queues */
  if (streamOk && kw_begin_sec(&w, KMST_SEC_QUEUES, &mark)) {
    uint32_t cnt = 0;
    for (NSNumber *k in self.queues) {
      if (!streamOk) break;
      KidoMetalObjEntry *e = self.queues[k];
      KidoMetalQueueState *qs = (KidoMetalQueueState *)e.obj;
      uint32_t errCnt = (uint32_t)MIN(qs.errors.count, (NSUInteger)KMST_MAX_ERRORS);
      streamOk = kw_u64(&w, e.handle) && kw_u32(&w, e.clientId) && kw_u32(&w, qs.compSlotIndex) &&
                 kw_u32(&w, qs.compGeneration) && kw_u64(&w, qs.submittedSeq) &&
                 kw_u64(&w, qs.completedSeq) && kw_u64(&w, qs->_fastErrorSeq) &&
                 kw_u64(&w, qs.lastGpuStartNs) && kw_u64(&w, qs.lastGpuEndNs) &&
                 kw_bytes(&w, qs->timings, sizeof(qs->timings)) && kw_u32(&w, errCnt);
      uint32_t emitted = 0;
      for (NSNumber *ek in qs.errors) {
        if (!streamOk || emitted >= errCnt) break;
        streamOk = kw_u64(&w, ek.unsignedLongLongValue) && kw_str(&w, qs.errors[ek]);
        emitted++;
      }
      cnt++;
    }
    if (streamOk) streamOk = kw_end_sec(&w, &mark, cnt, &secCount);
  } else {
    streamOk = NO;
  }

  /* Section 9: Live Shared & Private Buffers (streamed directly to disk) */
  if (streamOk && kw_begin_sec(&w, KMST_SEC_BUFFERS, &mark)) {
    uint32_t cnt = 0;
    for (NSNumber *k in self.buffers) {
      if (!streamOk) break;
      KidoMetalBufferSlot *slot = self.buffers[k];
      if (slot.destroyed) continue;
      uint32_t outSlotId = hasOverrideSlot ? overrideSlotId : slot.slotId;
      streamOk = kw_u64(&w, slot.handle) && kw_u32(&w, slot.clientId) && kw_u32(&w, outSlotId) &&
                 kw_u32(&w, slot.isPrivate ? 1u : 0u) && kw_u64(&w, slot.resourceOptions) &&
                 kw_u64(&w, slot.shmOffset) && kw_u64(&w, slot.alignedLen) && kw_u64(&w, slot.requestedLen);
      if (!streamOk) break;
      if (slot.isPrivate) {
        id<MTLBuffer> stg = privBufStaging[k];
        if (stg && stg.length >= slot.alignedLen) {
          if (kmst_is_all_zero((const uint8_t *)stg.contents, (size_t)slot.alignedLen)) {
            streamOk = kw_u8(&w, (uint8_t)KMST_DATA_ZERO) && kw_u64(&w, 0);
          } else {
            streamOk = kw_u8(&w, (uint8_t)KMST_DATA_RAW) && kw_u64(&w, slot.alignedLen) &&
                       kw_bytes(&w, stg.contents, (size_t)slot.alignedLen);
          }
        } else {
          id<MTLDevice> dev = slot.mtlBuffer.device ?: self.gpu;
          streamOk = streamPrivBufToWriter(&w, slot.mtlBuffer, slot.alignedLen, dev, &streamErr);
        }
      } else {
        streamOk = kw_u8(&w, (uint8_t)KMST_DATA_NONE) && kw_u64(&w, 0);
      }
      cnt++;
    }
    if (streamOk) streamOk = kw_end_sec(&w, &mark, cnt, &secCount);
  } else {
    streamOk = NO;
  }
  [privBufStaging removeAllObjects];

  /* Section 10: Live Non-Swapchain Textures (detached parents first, then root textures, then views). */
  if (streamOk && kw_begin_sec(&w, KMST_SEC_TEXTURES, &mark)) {
    uint32_t cnt = 0;
    for (KidoMetalTexJournal *pj in detachedParents) {
      if (!streamOk) break;
      NSValue *pv = [NSValue valueWithNonretainedObject:pj];
      NSNumber *synId = detachedParentIds[pv];
      id<MTLTexture> ptex = allDumpTex[synId];
      if (!synId || !ptex) continue;
      uint32_t ownerCid = 0;
      for (uint32_t i = 0; i < self->_gfx.textures.cap; i++) {
        kmtl_handle_entry_t *e = &self->_gfx.textures.slots[i];
        if (e->handle == 0) continue;
        KidoMetalTexJournal *tj = self.textureJournals[@(e->handle)];
        if (tj && tj.parentJournal == pj) { ownerCid = e->client_id; break; }
      }
      struct kmtl_texture_desc td = pj.desc;
      streamOk = kw_u64(&w, synId.unsignedLongLongValue) && kw_u32(&w, ownerCid) &&
                 kw_u32(&w, 1u) && kw_bytes(&w, &td, sizeof(td)) &&
                 emitTexPixels(&w, synId, ptex);
      cnt++;
    }
    for (int pass = 0; pass < 3 && streamOk; pass++) {
      for (uint32_t i = 0; i < self->_gfx.textures.cap && streamOk; i++) {
        kmtl_handle_entry_t *e = &self->_gfx.textures.slots[i];
        if (e->handle == 0 || !e->obj) continue;
        if ((e->flags & KMTL_TEX_ENTRY_FLAG_SWAPCHAIN) != 0) continue;
        KidoMetalTexJournal *tj = self.textureJournals[@(e->handle)];
        if (!tj) continue;
        BOOL isView = (tj.desc.flags & KMTL_TEX_DESC_FLAG_VIEW) != 0;
        NSNumber *canonH = (!isView) ? aliasToCanon[@(e->handle)] : nil;
        BOOL isAlias = (canonH != nil);
        if (pass == 0 && (isView || isAlias)) continue;
        if (pass == 1 && !isAlias) continue;
        if (pass == 2 && !isView) continue;

        struct kmtl_texture_desc td = tj.desc;
        uint32_t tflags = 0u;
        if (isAlias) {
          tflags = KMST_TEX_FLAG_ALIAS;
          td.parent_handle = canonH.unsignedLongLongValue;
        } else if (isView && !kmtl_ht_find(&self->_gfx.textures, td.parent_handle) && tj.parentJournal) {
          NSNumber *synId = detachedParentIds[[NSValue valueWithNonretainedObject:tj.parentJournal]];
          if (synId) td.parent_handle = synId.unsignedLongLongValue;
        }
        streamOk = kw_u64(&w, e->handle) && kw_u32(&w, e->client_id) && kw_u32(&w, tflags) &&
                   kw_bytes(&w, &td, sizeof(td));
        if (streamOk) {
          if (isView || isAlias) {
            streamOk = kw_u32(&w, 0u);
          } else {
            streamOk = emitTexPixels(&w, @(e->handle), (__bridge id<MTLTexture>)e->obj);
          }
        }
        cnt++;
      }
    }
    if (streamOk) streamOk = kw_end_sec(&w, &mark, cnt, &secCount);
  } else {
    streamOk = NO;
  }

  /* Section 11: Samplers */
  if (streamOk && kw_begin_sec(&w, KMST_SEC_SAMPLERS, &mark)) {
    uint32_t cnt = 0;
    for (uint32_t i = 0; i < self->_gfx.samplers.cap && streamOk; i++) {
      kmtl_handle_entry_t *e = &self->_gfx.samplers.slots[i];
      if (e->handle == 0 || !e->obj) continue;
      NSData *sd = self.samplerJournals[@(e->handle)];
      if (!sd || sd.length != sizeof(struct kmtl_sampler_desc)) continue;
      streamOk = kw_u64(&w, e->handle) && kw_u32(&w, e->client_id) &&
                 kw_bytes(&w, sd.bytes, sizeof(struct kmtl_sampler_desc));
      cnt++;
    }
    if (streamOk) streamOk = kw_end_sec(&w, &mark, cnt, &secCount);
  } else {
    streamOk = NO;
  }

  /* Section 12: Depth-Stencil States */
  if (streamOk && kw_begin_sec(&w, KMST_SEC_DEPTH_STENC, &mark)) {
    uint32_t cnt = 0;
    for (uint32_t i = 0; i < self->_gfx.depth_stencils.cap && streamOk; i++) {
      kmtl_handle_entry_t *e = &self->_gfx.depth_stencils.slots[i];
      if (e->handle == 0 || !e->obj) continue;
      NSData *dsd = self.depthStencilJournals[@(e->handle)];
      if (!dsd || dsd.length != sizeof(struct kmtl_depth_stencil_desc)) continue;
      streamOk = kw_u64(&w, e->handle) && kw_u32(&w, e->client_id) &&
                 kw_bytes(&w, dsd.bytes, sizeof(struct kmtl_depth_stencil_desc));
      cnt++;
    }
    if (streamOk) streamOk = kw_end_sec(&w, &mark, cnt, &secCount);
  } else {
    streamOk = NO;
  }

  /* Section 13: Render Pipelines */
  if (streamOk && kw_begin_sec(&w, KMST_SEC_RENDER_PSOS, &mark)) {
    uint32_t cnt = 0;
    uint8_t zeroHash[KMST_SHA256_LEN] = {0};
    for (uint32_t i = 0; i < self->_gfx.render_pipelines.cap && streamOk; i++) {
      kmtl_handle_entry_t *e = &self->_gfx.render_pipelines.slots[i];
      if (e->handle == 0 || !e->obj) continue;
      KidoMetalRenderPSOJournal *rj = self.renderPSOJournals[@(e->handle)];
      if (!rj) continue;
      streamOk = kw_u64(&w, e->handle) && kw_u32(&w, e->client_id) &&
                 kw_bytes(&w, rj.vtxFnJournal->_sha256, KMST_SHA256_LEN) &&
                 kw_u8(&w, rj.fragFnJournal ? 1u : 0u) &&
                 kw_bytes(&w, rj.fragFnJournal ? rj.fragFnJournal->_sha256 : zeroHash, KMST_SHA256_LEN) &&
                 kw_u64(&w, (uint64_t)rj.payload.length) &&
                 kw_bytes(&w, rj.payload.bytes, rj.payload.length);
      cnt++;
    }
    if (streamOk) streamOk = kw_end_sec(&w, &mark, cnt, &secCount);
  } else {
    streamOk = NO;
  }

  /* Section 14: Display Surfaces */
  if (streamOk && kw_begin_sec(&w, KMST_SEC_SURFACES, &mark)) {
    uint32_t cnt = 0;
    if (self->_surfacesInitialized) {
      for (uint32_t i = 0; i < self->_surfaces.count && streamOk; i++) {
        const kmtl_surface_t *sf = &self->_surfaces.items[i];
        uint32_t sflags = (sf->framebuffer_only ? 1u : 0u) | (sf->display_sync ? 2u : 0u);
        streamOk = kw_u64(&w, sf->handle) && kw_u32(&w, sf->client_id) && kw_u32(&w, sf->width) &&
                   kw_u32(&w, sf->height) && kw_u32(&w, sf->pixel_format) && kw_u32(&w, sf->drawable_count) &&
                   kw_u32(&w, sflags) && kw_u32(&w, sf->generation) && kw_u64(&w, sf->next_drawable_id) &&
                   kw_u32(&w, sf->cursor);
        for (uint32_t k = 0; k < sf->drawable_count && streamOk; k++) {
          streamOk = kw_u64(&w, sf->slots[k].tex_handle) && kw_u64(&w, sf->slots[k].drawable_id) &&
                     kw_u32(&w, sf->slots[k].state) && kw_u32(&w, sf->slots[k].generation);
          if (!streamOk) break;
          BOOL dumpSlot = (sf->slots[k].state == KMTL_SWAP_SLOT_ACQUIRED) ||
                          (self.lastPresentedTexHandle != 0 &&
                           sf->slots[k].tex_handle == self.lastPresentedTexHandle);
          id<MTLTexture> stex = dumpSlot ? allDumpTex[@(sf->slots[k].tex_handle)] : nil;
          if (stex) {
            streamOk = emitTexPixels(&w, @(sf->slots[k].tex_handle), stex);
          } else {
            streamOk = kw_u32(&w, 0u);
          }
        }
        cnt++;
      }
    }
    if (streamOk) streamOk = kw_end_sec(&w, &mark, cnt, &secCount);
  } else {
    streamOk = NO;
  }
  [texStaging removeAllObjects];

  /* Section 15: Host Shared Events */
  if (streamOk && kw_begin_sec(&w, KMST_SEC_EVENTS, &mark)) {
    uint32_t cnt = 0;
    for (NSNumber *ek in self.events) {
      if (!streamOk) break;
      KidoMetalEventEntry *ent = self.events[ek];
      streamOk = kw_u64(&w, ent.handle) && kw_u32(&w, ent.clientId) && kw_u64(&w, ent.event.signaledValue);
      cnt++;
    }
    if (streamOk) streamOk = kw_end_sec(&w, &mark, cnt, &secCount);
  } else {
    streamOk = NO;
  }

  /* Section 16: Display Geometry & Present Event Counter */
  if (streamOk && kw_begin_sec(&w, KMST_SEC_DISPLAY, &mark)) {
    uint32_t bw = KMTL_DISP_DEF_W, bh = KMTL_DISP_DEF_H, ww = KMTL_DISP_DEF_W, wh = KMTL_DISP_DEF_H,
             sm = 1000, sf = 0;
    uint64_t presentVal = 0;
    uint32_t hasDisp = 0;
    if (self.display) {
      hasDisp = 1;
      [self.display getGeometryOutWidth:&bw height:&bh windowWidth:&ww windowHeight:&wh
                             scaleMilli:&sm stateFlags:&sf];
      presentVal = [self.display presentEventValue];
    }
    streamOk = kw_u32(&w, hasDisp) && kw_u32(&w, bw) && kw_u32(&w, bh) && kw_u32(&w, ww) &&
               kw_u32(&w, wh) && kw_u32(&w, sm) && kw_u64(&w, presentVal) &&
               kw_u64(&w, self.lastPresentedTexHandle) &&
               kw_end_sec(&w, &mark, 1u, &secCount);
  } else {
    streamOk = NO;
  }

  /* Section 17: Cross-Process Exported IOSurface Capability Registry */
  if (streamOk && self.iosurfaceRegistry && self.iosurfaceRegistry.count > 0) {
    NSMutableArray<KidoIOSurfaceEntry *> *liveEntries = [NSMutableArray array];
    NSMutableArray<NSNumber *> *liveCanonHandles = [NSMutableArray array];
    NSMutableArray<NSArray<NSNumber *> *> *liveHolderLists = [NSMutableArray array];
    for (KidoIOSurfaceEntry *ent in [self.iosurfaceRegistry allEntries]) {
      if (!ent.texture || ent.tokenData.length != KMTL_IOSURFACE_TOKEN_LEN) continue;
      NSValue *ptrKey = [NSValue valueWithPointer:(__bridge const void *)ent.texture];
      uint64_t canonH = canonTexByPtr[ptrKey].unsignedLongLongValue;
      NSMutableArray<NSNumber *> *liveHandles = [NSMutableArray array];
      for (NSNumber *hk in ent.holders) {
        if (kmtl_ht_find(&self->_gfx.textures, hk.unsignedLongLongValue)) {
          [liveHandles addObject:hk];
          if (canonH == 0) canonH = hk.unsignedLongLongValue;
        }
      }
      if (canonH == 0 || liveHandles.count == 0) continue;
      [liveEntries addObject:ent];
      [liveCanonHandles addObject:@(canonH)];
      [liveHolderLists addObject:liveHandles];
    }
    if (liveEntries.count > 0) {
      if (kw_begin_sec(&w, KMST_SEC_IOSURFACES, &mark)) {
        for (NSUInteger idx = 0; idx < liveEntries.count && streamOk; idx++) {
          KidoIOSurfaceEntry *ent = liveEntries[idx];
          uint64_t canonH = liveCanonHandles[idx].unsignedLongLongValue;
          NSArray<NSNumber *> *liveHandles = liveHolderLists[idx];
          streamOk = kw_bytes(&w, ent.tokenData.bytes, KMTL_IOSURFACE_TOKEN_LEN) &&
                     kw_u64(&w, canonH) && kw_u32(&w, ent.bytesPerRow) && kw_u32(&w, ent.flags) &&
                     kw_u32(&w, (uint32_t)liveHandles.count);
          for (NSNumber *hk in liveHandles) {
            if (!streamOk) break;
            streamOk = kw_u64(&w, hk.unsignedLongLongValue) && kw_u32(&w, ent.holders[hk].unsignedIntValue);
          }
        }
        if (streamOk) streamOk = kw_end_sec(&w, &mark, (uint32_t)liveEntries.count, &secCount);
      } else {
        streamOk = NO;
      }
    }
  }

  /* Flush stream buffer, patch 64-byte header at offset 0, close, and atomically rename. */
  if (streamOk) {
    streamOk = kw_flush(&w);
  }
  if (streamOk) {
    hdr.section_count = secCount;
    if (!kmst_pwrite_all(fd, &hdr, sizeof(hdr), 0)) {
      w.err = errno ? errno : EIO;
      streamOk = NO;
    }
  }
  uint64_t totalStateBytes = w.pos;
  int wErr = w.err;
  kw_destroy(&w);
  if (!usingPassedFD) {
    if (close(fd) != 0 && streamOk) {
      wErr = errno ? errno : EIO;
      streamOk = NO;
    }
  }
  if (!streamOk) {
    if (!usingPassedFD && tmpState) unlink(tmpState.fileSystemRepresentation);
    if (errorOut) {
      *errorOut = texStreamErr ?: streamErr ?: kmst_err(wErr ? wErr : EIO,
                                                        [NSString stringWithFormat:@"stream write %@: %s",
                                                                                   statePath ?: @"<fd>",
                                                                                   strerror(wErr ? wErr : EIO)]);
    }
    return NO;
  }
  if (!usingPassedFD) {
    if (rename(tmpState.fileSystemRepresentation, statePath.fileSystemRepresentation) != 0) {
      int se = errno;
      unlink(tmpState.fileSystemRepresentation);
      if (errorOut) *errorOut = kmst_err(se, [NSString stringWithFormat:@"rename %@: %s", statePath, strerror(se)]);
      return NO;
    }
  }
  uint64_t tSerEnd = kmst_now_ns();
  if (statsOut) {
    statsOut->serialize_ns = tSerEnd - tSerStart;
    statsOut->state_bytes = totalStateBytes;
  }
  return YES;
}

- (BOOL)serializeStateLockedToPath:(NSString *)statePath
                           shmPath:(NSString *)shmPath
                             stats:(kmst_stats_t *_Nullable)statsOut
                             error:(NSError **)errorOut {
  return [self serializeStateLockedToPath:statePath
                                  stateFD:-1
                                  shmPath:shmPath
                           overrideSlotId:0
                          overrideSlotGen:0
                          hasOverrideSlot:NO
                                    stats:statsOut
                                    error:errorOut];
}

- (void)unmapAllSHMLockedWithStats:(kmst_stats_t *_Nullable)statsOut
                        completion:(void (^)(NSError *_Nullable err))completion {
  VZVirtioSharedMemoryRegion *shm = self.shmRegion;
  if (!shm) {
    completion(nil);
    return;
  }
  kmst_shm_map_t *maps = NULL;
  size_t count = 0;
  [self collectLiveSHMMappingsLocked:&maps count:&count];
  if (count == 0) {
    free(maps);
    completion(nil);
    return;
  }
  uint64_t t0 = kmst_now_ns();
  dispatch_group_t grp = dispatch_group_create();
  __block NSError *firstErr = nil;
  for (size_t i = 0; i < count; i++) {
    dispatch_group_enter(grp);
    [shm unmapMemoryAtOffset:maps[i].offset
                        size:maps[i].len
           completionHandler:^(NSError *_Nullable err) {
             if (err && !firstErr) firstErr = err;
             dispatch_group_leave(grp);
           }];
  }
  free(maps);
  dispatch_group_notify(grp, self.deviceQueue, ^{
    if (statsOut) statsOut->unmap_ns = kmst_now_ns() - t0;
    completion(firstErr);
  });
}

- (void)remapAllSHMLockedWithStats:(kmst_stats_t *_Nullable)statsOut
                        completion:(void (^)(NSError *_Nullable err))completion {
  VZVirtioSharedMemoryRegion *shm = self.shmRegion;
  if (!shm) {
    completion(nil);
    return;
  }
  kmst_shm_map_t *maps = NULL;
  size_t count = 0;
  [self collectLiveSHMMappingsLocked:&maps count:&count];
  if (count == 0) {
    free(maps);
    completion(nil);
    return;
  }
  uint64_t t0 = kmst_now_ns();
  dispatch_group_t grp = dispatch_group_create();
  __block NSError *firstErr = nil;
  for (size_t i = 0; i < count; i++) {
    dispatch_group_enter(grp);
    [shm mapMemory:maps[i].ptr
          atOffset:maps[i].offset
              size:maps[i].len
 completionHandler:^(NSError *_Nullable err) {
   if (err && !firstErr) firstErr = err;
   dispatch_group_leave(grp);
 }];
  }
  free(maps);
  dispatch_group_notify(grp, self.deviceQueue, ^{
    if (statsOut) statsOut->remap_ns = kmst_now_ns() - t0;
    completion(firstErr);
  });
}

- (void)prepareSnapshotToStatePath:(NSString *)statePath
                           shmPath:(NSString *)shmPath
                             stats:(kmst_stats_t *_Nullable)statsOut
                        completion:(void (^)(NSError *_Nullable err))completion {
  dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
    __block kmst_stats_t localStats = {0};
    __block BOOL alreadyDraining = NO;
    __block uint64_t drainTimeoutMs = 0;
    dispatch_sync(self.deviceQueue, ^{
      if (self.drainingForSnapshot) {
        alreadyDraining = YES;
      } else {
        self.drainingForSnapshot = YES;
        drainTimeoutMs = self.gpuDrainTimeoutMs;
      }
    });
    if (alreadyDraining) {
      NSError *busyErr = kmst_err(EBUSY, @"EBUSY: GPU snapshot drain already in progress");
      dispatch_async(dispatch_get_main_queue(), ^{
        if (statsOut) *statsOut = localStats;
        completion(busyErr);
      });
      return;
    }
    uint64_t tq0 = kmst_now_ns();
    NSError *qErr = nil;
    if (![self quiesceOffDeviceQueueWithTimeoutMs:drainTimeoutMs error:&qErr]) {
      dispatch_sync(self.deviceQueue, ^{
        self.drainingForSnapshot = NO;
      });
      dispatch_async(dispatch_get_main_queue(), ^{
        if (statsOut) *statsOut = localStats;
        completion(qErr);
      });
      return;
    }
    localStats.quiesce_ns = kmst_now_ns() - tq0;

    dispatch_async(self.deviceQueue, ^{
      NSError *sErr = nil;
      if (![self serializeStateLockedToPath:statePath shmPath:shmPath stats:&localStats error:&sErr]) {
        self.drainingForSnapshot = NO;
        dispatch_async(dispatch_get_main_queue(), ^{
          if (statsOut) *statsOut = localStats;
          completion(sErr);
        });
        return;
      }
      kmst_stats_t *statsCopy = (kmst_stats_t *)malloc(sizeof(*statsCopy));
      if (statsCopy) *statsCopy = localStats;
      [self unmapAllSHMLockedWithStats:statsCopy
                            completion:^(NSError *_Nullable uErr) {
                              if (uErr) self.drainingForSnapshot = NO;
                              kmst_stats_t finalStats = statsCopy ? *statsCopy : localStats;
                              free(statsCopy);
                              dispatch_async(dispatch_get_main_queue(), ^{
                                if (statsOut) *statsOut = finalStats;
                                completion(uErr);
                              });
                            }];
    });
  });
}

- (void)finishSnapshotRemapWithStats:(kmst_stats_t *_Nullable)statsOut
                          completion:(void (^)(NSError *_Nullable err))completion {
  dispatch_async(self.deviceQueue, ^{
    kmst_stats_t *statsCopy = (kmst_stats_t *)calloc(1, sizeof(*statsCopy));
    [self remapAllSHMLockedWithStats:statsCopy
                          completion:^(NSError *_Nullable err) {
                            self.drainingForSnapshot = NO;
                            uint64_t remapNs = statsCopy ? statsCopy->remap_ns : 0;
                            free(statsCopy);
                            dispatch_async(dispatch_get_main_queue(), ^{
                              if (statsOut) statsOut->remap_ns = remapNs;
                              completion(err);
                            });
                          }];
  });
}

/* Clear device tables before replaying a checkpoint (runs on deviceQueue). */
- (void)resetStateForRestoreLocked {
  self.drainingForSnapshot = NO;
  self.lastPresentedTexHandle = 0;
  self.producerSyncEvent = nil;
  self.producerSyncSeq = 0;
  for (NSNumber *k in self.queues) {
    KidoMetalQueueState *qs = (KidoMetalQueueState *)self.queues[k].obj;
    qs->_compSlot = NULL;
    qs.compPage = nil;
  }
  [self.queues removeAllObjects];
  for (NSNumber *cid in self.clients) {
    KidoMetalClientState *cs = self.clients[cid];
    if (cs.compPage) {
      cs.compPage.destroyed = YES;
      cs.compPage = nil;
    }
  }
  [self.clients removeAllObjects];
  [self.libraries removeAllObjects];
  [self.functions removeAllObjects];
  [self.pipelines removeAllObjects];
  [self.textureJournals removeAllObjects];
  [self.samplerJournals removeAllObjects];
  [self.depthStencilJournals removeAllObjects];
  [self.renderPSOJournals removeAllObjects];
  [self.events removeAllObjects];
  [self.iosurfaceRegistry removeAll];
  [self cleanupAllDisplaySurfaces];
  kmtl_gfx_clear_all(&self->_gfx);

  for (NSNumber *bk in self.buffers) {
    KidoMetalBufferSlot *slot = self.buffers[bk];
    slot.destroyed = YES;
    slot.mtlBuffer = nil;
    if (slot.hostPtr) {
      if (!slot.externalShm) munmap(slot.hostPtr, (size_t)slot.alignedLen);
      slot.hostPtr = NULL;
    }
  }
  [self.buffers removeAllObjects];
  [self.drainingBuffers removeAllObjects];
  [self.drainingCompPages removeAllObjects];
  [self.slotGPUs removeAllObjects];
  self.usedBytes = 0;
  self.overflowVramBytes = 0;

  if (self.shmBackingFD >= 0) {
    close(self.shmBackingFD);
    self.shmBackingFD = -1;
  }
  self.shmBackingPath = nil;

  kmtl_shm_destroy(&self->_shmAlloc);
  kmtl_shm_init(&self->_shmAlloc, self.memoryLimitBytes);
  double prevRate = self.cfgHotplugRate > 0.0 ? self.cfgHotplugRate : self->_hotplug.limiter.rate_per_sec;
  double prevBurst = self.cfgHotplugRate > 0.0 ? self.cfgHotplugBurst : self->_hotplug.limiter.burst;
  uint32_t initSlots = self.hasExplicitHotplugSlots ? self.explicitHotplugSlots : 0u;
  kmtl_hotplug_destroy(&self->_hotplug);
  kmtl_hotplug_init(&self->_hotplug, initSlots);
  kmtl_hotplug_set_rate_limit(&self->_hotplug, prevRate, prevBurst);
}

/* Stream-upload a large private MTLBuffer from mmap'd checkpoint data in <= KMST_STAGING_CHUNK pieces. */
static bool uploadPrivBufChunked(id<MTLDevice> dev,
                                 id<MTLBuffer> dst,
                                 const uint8_t *src,
                                 uint64_t len,
                                 NSError **errorOut) {
  uint64_t chunkCap = len < KMST_STAGING_CHUNK ? len : KMST_STAGING_CHUNK;
  id<MTLCommandQueue> sq = [dev newCommandQueue];
  id<MTLBuffer> stg = sq ? [dev newBufferWithLength:(NSUInteger)chunkCap options:MTLResourceStorageModeShared] : nil;
  if (!stg) {
    if (errorOut) *errorOut = kmst_err(ENOMEM, @"private buffer restore staging allocation failed");
    return false;
  }
  for (uint64_t off = 0; off < len; off += chunkCap) {
    uint64_t cur = (len - off) < chunkCap ? (len - off) : chunkCap;
    memcpy(stg.contents, src + off, (size_t)cur);
    @autoreleasepool {
      id<MTLCommandBuffer> cb = [sq commandBuffer];
      id<MTLBlitCommandEncoder> b = cb ? [cb blitCommandEncoder] : nil;
      if (!b) {
        if (errorOut) *errorOut = kmst_err(EIO, @"blit encoder unavailable on private buffer restore");
        return false;
      }
      [b copyFromBuffer:stg sourceOffset:0 toBuffer:dst destinationOffset:(NSUInteger)off size:(NSUInteger)cur];
      [b endEncoding];
      [cb commit];
      [cb waitUntilCompleted];
      if (cb.status != MTLCommandBufferStatusCompleted) {
        if (errorOut) *errorOut = kmst_err(EIO, @"GPU blit upload failed during private buffer restore");
        return false;
      }
    }
  }
  return true;
}

/* Helper to read & upload texture subimages during restore (batches small textures, streams large ones). */
static bool restoreTexPixels(kmst_reader_t *r,
                             id<MTLTexture> tex,
                             id<MTLDevice> dev,
                             id<MTLBlitCommandEncoder> (^getBlitEnc)(id<MTLDevice>),
                             NSMutableArray<id<MTLBuffer>> *keepAliveStaging,
                             uint64_t *batchStgBytes,
                             NSError **errorOut) {
  uint32_t subCount = 0;
  if (!kr_u32(r, &subCount)) {
    if (errorOut) *errorOut = kmst_err(100, @"truncated texture subimage count");
    return false;
  }
  for (uint32_t si = 0; si < subCount; si++) {
    uint32_t slice = 0, level = 0, aspect = 0, w = 0, h = 0, d = 0;
    uint64_t bpr = 0, bpi = 0, dataLen = 0;
    uint8_t dataKind = 0;
    if (!kr_u32(r, &slice) || !kr_u32(r, &level) || !kr_u32(r, &aspect) ||
        !kr_u32(r, &w) || !kr_u32(r, &h) || !kr_u32(r, &d) ||
        !kr_u64(r, &bpr) || !kr_u64(r, &bpi) || !kr_u8(r, &dataKind) || !kr_u64(r, &dataLen)) {
      if (errorOut) *errorOut = kmst_err(101, @"truncated texture subimage header");
      return false;
    }
    if (dataKind == KMST_DATA_ZERO || dataKind == KMST_DATA_NONE || dataLen == 0) {
      if (dataLen > 0) {
        if (dataLen > r->len - r->pos) return false;
        r->pos += (size_t)dataLen;
      }
      continue;
    }
    if (dataKind != KMST_DATA_RAW || dataLen > r->len - r->pos) {
      if (errorOut) *errorOut = kmst_err(102, @"truncated or invalid texture subimage payload");
      return false;
    }
    const uint8_t *px = r->base + r->pos;
    r->pos += (size_t)dataLen;

    if (!tex) continue;
    if (level >= tex.mipmapLevelCount || slice >= texTotalSlices(tex) || aspect > 2u ||
        w == 0 || h == 0 || d == 0) {
      if (errorOut) *errorOut = kmst_err(EINVAL, @"invalid texture subimage coordinates on restore");
      return false;
    }
    bool isDS = (tex.pixelFormat == MTLPixelFormatDepth32Float_Stencil8);
    if ((isDS && aspect != 1u && aspect != 2u) || (!isDS && aspect != 0u)) {
      if (errorOut) *errorOut = kmst_err(EINVAL, @"texture subimage aspect mismatches pixel format");
      return false;
    }
    kmst_subimg_info_t exp;
    computeSubimgLayout(tex, slice, level, aspect, &exp);
    if (w > exp.w || h > exp.h || d > exp.d) {
      if (errorOut) *errorOut = kmst_err(EINVAL, @"texture subimage dimensions exceed target texture");
      return false;
    }
    kmtl_pixfmt_info_t pf = {1, 1, 4};
    if (aspect == 1u) pf.block_bytes = 4;
    else if (aspect == 2u) pf.block_bytes = 1;
    else (void)kmtl_pixel_format_layout((uint32_t)tex.pixelFormat, &pf);
    uint64_t bw = ((uint64_t)w + pf.block_w - 1ULL) / pf.block_w;
    uint64_t bh = ((uint64_t)h + pf.block_h - 1ULL) / pf.block_h;
    uint64_t minBpr = bw * (uint64_t)pf.block_bytes;
    if (bpr < minBpr || bh == 0 || bpr > UINT64_MAX / bh) {
      if (errorOut) *errorOut = kmst_err(EINVAL, @"invalid texture subimage row stride on restore");
      return false;
    }
    uint64_t minBpi = bpr * bh;
    if (d > 1u && (bpi < minBpi || bpi > UINT64_MAX / (uint64_t)(d - 1u))) {
      if (errorOut) *errorOut = kmst_err(EINVAL, @"invalid texture subimage image stride on restore");
      return false;
    }
    uint64_t needBytes = (d > 1u) ? ((uint64_t)(d - 1u) * bpi) : 0ULL;
    if (needBytes > UINT64_MAX - minBpi || needBytes + minBpi > dataLen) {
      if (errorOut) *errorOut = kmst_err(EINVAL, @"texture subimage payload smaller than layout");
      return false;
    }

    if (tex.storageMode == MTLStorageModePrivate) {
      if (dataLen <= KMST_STAGING_CHUNK && *batchStgBytes <= KMST_BATCH_STG_MAX - dataLen) {
        id<MTLBuffer> stg = [dev newBufferWithBytes:px length:(NSUInteger)dataLen options:MTLResourceStorageModeShared];
        id<MTLBlitCommandEncoder> benc = stg ? getBlitEnc(dev) : nil;
        if (!stg || !benc) {
          if (errorOut) *errorOut = kmst_err(ENOMEM, @"staging buffer failed on texture restore");
          return false;
        }
        [keepAliveStaging addObject:stg];
        *batchStgBytes += dataLen;
        [benc copyFromBuffer:stg
                sourceOffset:0
           sourceBytesPerRow:blitBprForTexture(tex, bpr)
         sourceBytesPerImage:blitBpiForTexture(tex, bpi)
                  sourceSize:MTLSizeMake(w, h, d)
                   toTexture:tex
            destinationSlice:slice
            destinationLevel:level
           destinationOrigin:MTLOriginMake(0, 0, 0)
                     options:texBlitOptionForAspect(aspect)];
      } else {
        /* Stream row-band upload in <= KMST_STAGING_CHUNK pieces. */
        uint64_t maxBlockRows = bpr > 0 ? (KMST_STAGING_CHUNK / bpr) : 1ULL;
        if (maxBlockRows == 0) maxBlockRows = 1ULL;
        uint64_t bandH64 = maxBlockRows * (uint64_t)pf.block_h;
        if (bandH64 > h) bandH64 = h;
        uint32_t bandH = (uint32_t)bandH64;
        uint64_t maxBandBytes = (((uint64_t)bandH + pf.block_h - 1ULL) / pf.block_h) * bpr;
        id<MTLCommandQueue> sq = [dev newCommandQueue];
        id<MTLBuffer> stg = sq ? [dev newBufferWithLength:(NSUInteger)maxBandBytes options:MTLResourceStorageModeShared] : nil;
        if (!stg) {
          if (errorOut) *errorOut = kmst_err(ENOMEM, @"texture restore streaming buffer failed");
          return false;
        }
        for (uint32_t z = 0; z < d; z++) {
          uint64_t sliceOff = (z > 0) ? ((uint64_t)z * bpi) : 0ULL;
          for (uint32_t y = 0; y < h; y += bandH) {
            uint32_t curH = (h - y) < bandH ? (h - y) : bandH;
            uint64_t rowOff = ((uint64_t)y / pf.block_h) * bpr;
            uint64_t curBytes = (((uint64_t)curH + pf.block_h - 1ULL) / pf.block_h) * bpr;
            memcpy(stg.contents, px + sliceOff + rowOff, (size_t)curBytes);
            @autoreleasepool {
              id<MTLCommandBuffer> cb = [sq commandBuffer];
              id<MTLBlitCommandEncoder> b = cb ? [cb blitCommandEncoder] : nil;
              if (!b) {
                if (errorOut) *errorOut = kmst_err(EIO, @"blit encoder unavailable during texture stream restore");
                return false;
              }
              [b copyFromBuffer:stg
                   sourceOffset:0
              sourceBytesPerRow:blitBprForTexture(tex, bpr)
            sourceBytesPerImage:0
                     sourceSize:MTLSizeMake(w, curH, 1)
                      toTexture:tex
               destinationSlice:slice
               destinationLevel:level
              destinationOrigin:MTLOriginMake(0, y, z)
                        options:texBlitOptionForAspect(aspect)];
              [b endEncoding];
              [cb commit];
              [cb waitUntilCompleted];
              if (cb.status != MTLCommandBufferStatusCompleted) {
                if (errorOut) *errorOut = kmst_err(EIO, @"GPU blit upload failed during texture stream restore");
                return false;
              }
            }
          }
        }
      }
    } else if (tex.storageMode != MTLStorageModeMemoryless) {
      MTLRegion reg = MTLRegionMake3D(0, 0, 0, w, h, d);
      [tex replaceRegion:reg
             mipmapLevel:level
                   slice:slice
               withBytes:px
             bytesPerRow:(NSUInteger)bpr
           bytesPerImage:(NSUInteger)bpi];
    }
  }
  return true;
}

/* Replay statePath (or stateFD >= 0) + shmPath (or externalShmBase) into this device (runs on deviceQueue). */
- (void)restoreLockedFromStatePath:(nullable NSString *)statePath
                           stateFD:(int)stateFD
                           shmPath:(nullable NSString *)shmPath
                             mapVZ:(BOOL)mapVZ
                      targetSlotId:(uint32_t)targetSlotId
                     hasTargetSlot:(BOOL)hasTargetSlot
                             stats:(kmst_stats_t *_Nullable)statsOut
                        completion:(void (^)(NSError *_Nullable err))completion {
  uint64_t tStart = kmst_now_ns();
  BOOL usingPassedFD = (stateFD >= 0);
  int cfd = usingPassedFD ? stateFD : open(statePath.fileSystemRepresentation, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if (cfd < 0) {
    completion(kmst_err(errno, [NSString stringWithFormat:@"open %@: %s", statePath, strerror(errno)]));
    return;
  }
  struct stat cst;
  if (fstat(cfd, &cst) != 0 || !S_ISREG(cst.st_mode) || cst.st_size < (off_t)sizeof(kmst_header_t)) {
    if (!usingPassedFD) close(cfd);
    completion(kmst_err(EINVAL, @"invalid or unreadable metal checkpoint file"));
    return;
  }
  uint64_t fileLenU64 = (uint64_t)cst.st_size;
  if (fileLenU64 > (uint64_t)SIZE_MAX) {
    if (!usingPassedFD) close(cfd);
    completion(kmst_err(EFBIG, @"checkpoint file exceeds address space"));
    return;
  }
  size_t fileLen = (size_t)fileLenU64;
  __block void *mapped = mmap(NULL, fileLen, PROT_READ, MAP_PRIVATE, cfd, 0);
  if (!usingPassedFD) close(cfd);
  if (mapped == MAP_FAILED) {
    completion(kmst_err(errno, [NSString stringWithFormat:@"mmap %@: %s", statePath ?: @"<fd>", strerror(errno)]));
    return;
  }
  (void)madvise(mapped, fileLen, MADV_SEQUENTIAL);
  NSMutableDictionary<NSNumber *, id<MTLCommandBuffer>> *devUploadCBs = [NSMutableDictionary dictionary];
  NSMutableDictionary<NSNumber *, id<MTLBlitCommandEncoder>> *devUploadEncs = [NSMutableDictionary dictionary];
  void (^unmapFile)(void) = ^{
    if (mapped && mapped != MAP_FAILED) {
      munmap(mapped, fileLen);
      mapped = NULL;
    }
  };
  void (^finish)(NSError *_Nullable) = ^(NSError *_Nullable err) {
    for (NSNumber *rk in devUploadEncs) {
      [devUploadEncs[rk] endEncoding];
    }
    [devUploadEncs removeAllObjects];
    unmapFile();
    completion(err);
  };

  kmst_reader_t r = {.base = (const uint8_t *)mapped, .len = fileLen, .pos = 0};
  kmst_header_t hdr = {0};
  if (!kr_bytes(&r, &hdr, sizeof(hdr)) || hdr.magic != KMST_MAGIC || hdr.version != KMST_VERSION ||
      hdr.section_count > KMST_MAX_SECTIONS) {
    finish(kmst_err(EINVAL, @"invalid KMST checkpoint header"));
    return;
  }
  BOOL useExtShm = (self.externalShmBase != NULL);
  if (!useExtShm && hdr.shm_limit_bytes != self.memoryLimitBytes) {
    finish(kmst_err(EINVAL, [NSString stringWithFormat:@"checkpoint SHM limit %llu != device limit %llu",
                                                       (unsigned long long)hdr.shm_limit_bytes,
                                                       (unsigned long long)self.memoryLimitBytes]));
    return;
  }

  int sfd = -1;
  if (!useExtShm) {
    sfd = open(shmPath.fileSystemRepresentation, O_RDWR | O_NOFOLLOW | O_CLOEXEC);
    if (sfd < 0) {
      finish(kmst_err(errno, [NSString stringWithFormat:@"open BAR4 SHM %@: %s", shmPath, strerror(errno)]));
      return;
    }
    struct stat sst;
    if (fstat(sfd, &sst) != 0 || !S_ISREG(sst.st_mode) || (uint64_t)sst.st_size < hdr.shm_limit_bytes) {
      close(sfd);
      finish(kmst_err(EINVAL, @"BAR4 SHM backing file is invalid or truncated"));
      return;
    }
  }

  kmtl_hotplug_slot_t savedSlot0 = {0};
  BOOL hadSlot0 = NO;
  if (useExtShm) {
    const kmtl_hotplug_slot_t *s0 = kmtl_hotplug_find_slot_const(&self->_hotplug, 0u);
    if (s0) {
      savedSlot0 = *s0;
      hadSlot0 = YES;
    }
  }

  [self resetStateForRestoreLocked];
  self.shmBackingFD = sfd;
  self.shmBackingPath = shmPath ? [shmPath copy] : nil;
  self.nextHandle = hdr.next_handle > 0 ? hdr.next_handle : 1;
  self.nextSessionToken = hdr.next_session_tok > 0 ? hdr.next_session_tok : 1;
  self->_hotplug.topology_epoch = hdr.topology_epoch;
  self->_hotplug.next_generation = hdr.hotplug_next_gen > 0 ? hdr.hotplug_next_gen : 1u;
  if (!self.hasExplicitHotplugSlots) {
    self->_hotplug.max_slots = hdr.hotplug_max_slots;
  }

  KidoMetalPipelineCache *cache = [KidoMetalPipelineCache sharedCache];
  if (self.cacheDir.length > 0) {
    [cache setCacheDirectory:self.cacheDir];
  }
  if (self.baseArchiveDir.length > 0) {
    [cache setBaseArchiveDirectory:self.baseArchiveDir];
  }
  uint64_t libHits = 0, psoHits = 0;
  uint64_t batchUploadBytes = 0;

  NSMutableDictionary<NSData *, KidoMetalLibJournal *> *libBlobs = [NSMutableDictionary dictionary];
  NSMutableDictionary<NSData *, KidoMetalFnJournal *> *fnSpecs = [NSMutableDictionary dictionary];
  NSMutableDictionary<NSNumber *, id<MTLTexture>> *detachedTexMap = [NSMutableDictionary dictionary];
  NSMutableDictionary<NSNumber *, KidoMetalTexJournal *> *detachedJournalMap = [NSMutableDictionary dictionary];
  NSMutableArray<id<MTLBuffer>> *keepAliveStaging = [NSMutableArray array];

  id<MTLBlitCommandEncoder> (^getUploadEnc)(id<MTLDevice>) = ^id<MTLBlitCommandEncoder>(id<MTLDevice> dev) {
    NSNumber *rk = @(dev.registryID);
    id<MTLBlitCommandEncoder> enc = devUploadEncs[rk];
    if (enc) return enc;
    id<MTLCommandQueue> q = [dev newCommandQueue];
    id<MTLCommandBuffer> cb = q ? [q commandBuffer] : nil;
    enc = cb ? [cb blitCommandEncoder] : nil;
    if (cb && enc) {
      devUploadCBs[rk] = cb;
      devUploadEncs[rk] = enc;
    }
    return enc;
  };

  id<MTLDevice> (^devForClient)(uint32_t) = ^id<MTLDevice>(uint32_t cid) {
    KidoMetalClientState *cs = self.clients[@(cid)];
    if (cs && cs.slotGpu) return cs.slotGpu;
    if (cs && self.slotGPUs[@(cs.slotId)]) return self.slotGPUs[@(cs.slotId)];
    if (self.gpu) return self.gpu;
    return MTLCreateSystemDefaultDevice();
  };

  for (uint32_t si = 0; si < hdr.section_count; si++) {
    kmst_sec_hdr_t sh = {0};
    if (!kr_bytes(&r, &sh, sizeof(sh)) || sh.payload_bytes > r.len - r.pos) {
      finish(kmst_err(EINVAL, @"truncated KMST section header"));
      return;
    }
    kmst_reader_t sr = {.base = r.base + r.pos, .len = (size_t)sh.payload_bytes, .pos = 0};
    r.pos += (size_t)sh.payload_bytes;

    switch (sh.type) {
    case KMST_SEC_SLOTS: {
      for (uint32_t i = 0; i < sh.count; i++) {
        uint32_t slotId = 0, gen = 0, state = 0, flags = 0;
        uint64_t bar4Off = 0, bar4Sz = 0, privVram = 0, leaseNs = 0, effFeat = 0, effFam = 0;
        char spec[128] = {0};
        struct kmtl_device_info dinfo = {0};
        if (!kr_u32(&sr, &slotId) || !kr_u32(&sr, &gen) || !kr_u32(&sr, &state) || !kr_u32(&sr, &flags) ||
            !kr_u64(&sr, &bar4Off) || !kr_u64(&sr, &bar4Sz) || !kr_u64(&sr, &privVram) ||
            !kr_u64(&sr, &leaseNs) || !kr_u64(&sr, &effFeat) || !kr_u64(&sr, &effFam) ||
            !kr_bytes(&sr, spec, sizeof(spec)) || !kr_bytes(&sr, &dinfo, sizeof(dinfo))) {
          finish(kmst_err(EINVAL, @"truncated slot section"));
          return;
        }
        spec[sizeof(spec) - 1] = '\0';
        if (hasTargetSlot && slotId != targetSlotId) {
          continue;
        }
        id<MTLDevice> dev = kmtl_resolve_host_gpu_for_spec(@(spec)) ?: MTLCreateSystemDefaultDevice();
        if (!dev) {
          finish(kmst_err(ENODEV, @"no host Metal GPU available for restore"));
          return;
        }
        if (self->_hotplug.count == self->_hotplug.cap) {
          size_t ncap = self->_hotplug.cap ? self->_hotplug.cap * 2 : 16;
          if (ncap > SIZE_MAX / sizeof(kmtl_hotplug_slot_t)) {
            finish(kmst_err(ENOMEM, @"slot table overflow on restore"));
            return;
          }
          kmtl_hotplug_slot_t *grown = realloc(self->_hotplug.slots, ncap * sizeof(*grown));
          if (!grown) { finish(kmst_err(ENOMEM, @"slot realloc failed")); return; }
          self->_hotplug.slots = grown;
          self->_hotplug.cap = ncap;
        }
        uint32_t localSlotId = (useExtShm && hasTargetSlot) ? 0u : slotId;
        kmtl_hotplug_slot_t *dst = &self->_hotplug.slots[self->_hotplug.count++];
        memset(dst, 0, sizeof(*dst));
        dst->in_use = true;
        dst->slot_id = localSlotId;
        dst->generation = gen;
        dst->state = state;
        dst->flags = flags;
        dst->bar4_offset = (useExtShm && hasTargetSlot) ? 0u : bar4Off;
        dst->bar4_size = (useExtShm && hasTargetSlot) ? self.memoryLimitBytes : bar4Sz;
        dst->private_vram_bytes = privVram;
        dst->lease_min_ns = leaseNs ? leaseNs : KMTL_MIN_LEASE_NS;
        dst->attached_at_ns = kmst_now_ns();
        dst->effective_features = effFeat;
        dst->effective_family_mask = effFam;
        memcpy(dst->spec, spec, sizeof(dst->spec));
        dst->info = dinfo;
        self.slotGPUs[@(localSlotId)] = dev;
        if (!self.gpu) self.gpu = dev;
      }
      atomic_store(&self->_activeDeviceCount, kmtl_hotplug_active_count(&self->_hotplug));
      break;
    }

    case KMST_SEC_CLIENTS: {
      for (uint32_t i = 0; i < sh.count; i++) {
        uint32_t cid = 0, slotId = 0, slotGen = 0, cflags = 0;
        uint64_t tok = 0;
        if (!kr_u32(&sr, &cid) || !kr_u32(&sr, &slotId) || !kr_u32(&sr, &slotGen) ||
            !kr_u32(&sr, &cflags) || !kr_u64(&sr, &tok)) {
          finish(kmst_err(EINVAL, @"truncated client section"));
          return;
        }
        if (hasTargetSlot && slotId != targetSlotId) {
          if (cflags & 8u) {
            uint64_t skipOff = 0, skipLen = 0, skipMask = 0;
            uint32_t skipCnt = 0;
            uint32_t skipGen[KMTL_MAX_COMPLETION_SLOTS];
            if (!kr_u64(&sr, &skipOff) || !kr_u64(&sr, &skipLen) || !kr_u32(&sr, &skipCnt) ||
                !kr_u64(&sr, &skipMask) || !kr_bytes(&sr, skipGen, sizeof(skipGen))) {
              finish(kmst_err(EINVAL, @"truncated client completion page metadata"));
              return;
            }
          }
          continue;
        }
        uint32_t localSlotId = (useExtShm && hasTargetSlot) ? 0u : slotId;
        const kmtl_hotplug_slot_t *hs = kmtl_hotplug_find_slot_const(&self->_hotplug, localSlotId);
        KidoMetalClientState *cs = [KidoMetalClientState new];
        cs.clientId = cid;
        cs.slotId = localSlotId;
        cs.slotGeneration = slotGen;
        cs.removed = (cflags & 1u) != 0;
        cs.allowGraphics = (cflags & 2u) != 0;
        cs.allowDisplay = (cflags & 4u) != 0;
        cs.allowRaytracing = ((cflags & 16u) != 0) ||
                             (!cs.removed && hs != NULL && (hs->effective_features & KMTL_FEAT_RAYTRACING) != 0);
        cs.clientCaps = (cflags & 32u) ? KMTL_CLIENT_CAP_SHARED_OVERFLOW : 0ULL;
        cs.slotGpu = cs.removed ? nil : (self.slotGPUs[@(localSlotId)] ?: self.gpu);
        cs.sessionToken = tok;

        if (cflags & 8u) {
          uint64_t cpOff = 0, cpLen = 0, usedMask = 0;
          uint32_t slotCount = 0;
          uint32_t slotGenArr[KMTL_MAX_COMPLETION_SLOTS] = {0};
          if (!kr_u64(&sr, &cpOff) || !kr_u64(&sr, &cpLen) || !kr_u32(&sr, &slotCount) ||
              !kr_u64(&sr, &usedMask) || !kr_bytes(&sr, slotGenArr, sizeof(slotGenArr))) {
            finish(kmst_err(EINVAL, @"truncated client completion page metadata"));
            return;
          }
          uint64_t pg = self.hostPageSize;
          if (cpLen == 0 || slotCount > KMTL_MAX_COMPLETION_SLOTS ||
              (uint64_t)slotCount * sizeof(struct kmtl_queue_completion) > cpLen ||
              cpOff > self.memoryLimitBytes || cpLen > self.memoryLimitBytes - cpOff ||
              (cpOff % pg) != 0 || (cpLen % pg) != 0 ||
              (useExtShm && (((uintptr_t)self.externalShmBase % (uintptr_t)pg) != 0))) {
            finish(kmst_err(EINVAL, @"invalid client completion page bounds on restore"));
            return;
          }
          if (!kmtl_shm_reserve(&self->_shmAlloc, cpOff, cpLen)) {
            finish(kmst_err(EINVAL, @"completion page SHM range conflict on restore"));
            return;
          }
          void *ptr = NULL;
          if (useExtShm) {
            ptr = (uint8_t *)self.externalShmBase + cpOff;
          } else {
            ptr = mmap(NULL, (size_t)cpLen, PROT_READ | PROT_WRITE, MAP_PRIVATE,
                       self.shmBackingFD, (off_t)cpOff);
            if (ptr == MAP_FAILED) {
              finish(kmst_err(errno, @"mmap completion page failed on restore"));
              return;
            }
          }
          self.usedBytes += cpLen;
          KidoMetalCompletionPage *cp = [KidoMetalCompletionPage new];
          cp.clientId = cid;
          cp.externalShm = useExtShm;
          cp->_hostPtr = ptr;
          cp->_shmOffset = cpOff;
          cp->_len = cpLen;
          cp->_slotCount = slotCount;
          cp->_usedMask = usedMask;
          memcpy(cp->_slotGen, slotGenArr, sizeof(cp->_slotGen));
          cs.compPage = cp;
        }
        self.clients[@(cid)] = cs;
        kmtl_gfx_register_client(&self->_gfx, cid, cs);
      }
      break;
    }

    case KMST_SEC_LIB_BLOBS: {
      for (uint32_t i = 0; i < sh.count; i++) {
        uint8_t hash[KMST_SHA256_LEN];
        uint32_t kind = 0;
        uint64_t plen = 0;
        NSData *payload = nil;
        if (!kr_bytes(&sr, hash, sizeof(hash)) || !kr_u32(&sr, &kind) ||
            !kr_u64(&sr, &plen) || !kr_data(&sr, plen, &payload)) {
          finish(kmst_err(EINVAL, @"truncated library blob section"));
          return;
        }
        KidoMetalLibJournal *lj = [[KidoMetalLibJournal alloc] initWithKind:kind payload:payload];
        if (memcmp(lj->_sha256, hash, KMST_SHA256_LEN) != 0) {
          finish(kmst_err(EINVAL, @"library blob SHA-256 mismatch"));
          return;
        }
        libBlobs[[NSData dataWithBytes:hash length:KMST_SHA256_LEN]] = lj;
      }
      break;
    }

    case KMST_SEC_FN_SPECS: {
      for (uint32_t i = 0; i < sh.count; i++) {
        uint8_t fnHash[KMST_SHA256_LEN], libHash[KMST_SHA256_LEN];
        NSString *name = nil;
        uint64_t plen = 0;
        NSData *payload = nil;
        if (!kr_bytes(&sr, fnHash, sizeof(fnHash)) || !kr_bytes(&sr, libHash, sizeof(libHash)) ||
            !kr_str(&sr, &name) || !kr_u64(&sr, &plen) || !kr_data(&sr, plen, &payload)) {
          finish(kmst_err(EINVAL, @"truncated function spec section"));
          return;
        }
        KidoMetalLibJournal *lj = libBlobs[[NSData dataWithBytes:libHash length:KMST_SHA256_LEN]];
        if (!lj) {
          finish(kmst_err(EINVAL, @"missing library blob for function spec"));
          return;
        }
        KidoMetalFnJournal *fj = [[KidoMetalFnJournal alloc] initWithLibJournal:lj payload:payload name:name ?: @""];
        fnSpecs[[NSData dataWithBytes:fnHash length:KMST_SHA256_LEN]] = fj;
      }
      break;
    }

    case KMST_SEC_LIBRARIES: {
      for (uint32_t i = 0; i < sh.count; i++) {
        uint64_t h = 0;
        uint32_t cid = 0;
        uint8_t libHash[KMST_SHA256_LEN];
        if (!kr_u64(&sr, &h) || !kr_u32(&sr, &cid) || !kr_bytes(&sr, libHash, sizeof(libHash))) {
          finish(kmst_err(EINVAL, @"truncated libraries section"));
          return;
        }
        if (hasTargetSlot && !self.clients[@(cid)]) {
          continue;
        }
        KidoMetalLibJournal *lj = libBlobs[[NSData dataWithBytes:libHash length:KMST_SHA256_LEN]];
        id<MTLDevice> dev = devForClient(cid);
        if (!lj || !dev) { finish(kmst_err(EINVAL, @"cannot resolve library on restore")); return; }
        BOOL hit = NO;
        NSError *err = nil;
        id<MTLLibrary> lib = [cache libraryForDevice:dev journal:lj cacheHit:&hit error:&err];
        if (!lib) { finish(err ?: kmst_err(EIO, @"library restore compile failed")); return; }
        if (hit) libHits++;
        KidoMetalObjEntry *ent = [KidoMetalObjEntry new];
        ent.handle = h;
        ent.clientId = cid;
        ent.obj = lib;
        ent.journal = lj;
        self.libraries[@(h)] = ent;
      }
      break;
    }

    case KMST_SEC_FUNCTIONS: {
      for (uint32_t i = 0; i < sh.count; i++) {
        uint64_t h = 0;
        uint32_t cid = 0;
        uint8_t fnHash[KMST_SHA256_LEN];
        NSString *dbgName = nil;
        if (!kr_u64(&sr, &h) || !kr_u32(&sr, &cid) || !kr_bytes(&sr, fnHash, sizeof(fnHash)) ||
            !kr_str(&sr, &dbgName)) {
          finish(kmst_err(EINVAL, @"truncated functions section"));
          return;
        }
        if (hasTargetSlot && !self.clients[@(cid)]) {
          continue;
        }
        KidoMetalFnJournal *fj = fnSpecs[[NSData dataWithBytes:fnHash length:KMST_SHA256_LEN]];
        id<MTLDevice> dev = devForClient(cid);
        if (!fj || !dev) { finish(kmst_err(EINVAL, @"cannot resolve function on restore")); return; }
        NSError *err = nil;
        id<MTLFunction> fn = [cache functionForDevice:dev journal:fj cacheHit:NULL error:&err];
        if (!fn) { finish(err ?: kmst_err(EIO, @"function restore failed")); return; }
        KidoMetalObjEntry *ent = [KidoMetalObjEntry new];
        ent.handle = h;
        ent.clientId = cid;
        ent.obj = fn;
        ent.debugName = dbgName;
        ent.journal = fj;
        id<MTLLibrary> fnLib = [cache libraryForDevice:dev journal:fj.libJournal cacheHit:NULL error:nil];
        ent.linkedFunctions = kmtl_linked_functions_for_library(fnLib, fj.name);
        self.functions[@(h)] = ent;
      }
      break;
    }

    case KMST_SEC_COMPUTE_PSOS: {
      for (uint32_t i = 0; i < sh.count; i++) {
        uint64_t h = 0, maxTG = 0, pflags = 0;
        uint32_t cid = 0;
        uint8_t fnHash[KMST_SHA256_LEN];
        NSString *dbgName = nil;
        if (!kr_u64(&sr, &h) || !kr_u32(&sr, &cid) || !kr_bytes(&sr, fnHash, sizeof(fnHash)) ||
            !kr_u64(&sr, &maxTG) || !kr_u64(&sr, &pflags) || !kr_str(&sr, &dbgName)) {
          finish(kmst_err(EINVAL, @"truncated compute PSO section"));
          return;
        }
        if (hasTargetSlot && !self.clients[@(cid)]) {
          continue;
        }
        KidoMetalFnJournal *fj = fnSpecs[[NSData dataWithBytes:fnHash length:KMST_SHA256_LEN]];
        id<MTLDevice> dev = devForClient(cid);
        if (!fj || !dev) { finish(kmst_err(EINVAL, @"cannot resolve compute PSO on restore")); return; }
        KidoMetalComputePSOJournal *pj =
            [[KidoMetalComputePSOJournal alloc] initWithFnJournal:fj maxTG:maxTG flags:pflags];
        BOOL hit = NO;
        NSError *err = nil;
        id<MTLComputePipelineState> pso = [cache computePSOForDevice:dev journal:pj cacheHit:&hit error:&err];
        if (!pso) { finish(err ?: kmst_err(EIO, @"compute PSO restore failed")); return; }
        if (hit) psoHits++;
        KidoMetalObjEntry *ent = [KidoMetalObjEntry new];
        ent.handle = h;
        ent.clientId = cid;
        ent.obj = pso;
        ent.debugName = dbgName;
        ent.journal = pj;
        self.pipelines[@(h)] = ent;
        kmtl_gfx_register_pipeline(&self->_gfx, h, cid, ent, pso);
      }
      break;
    }

    case KMST_SEC_QUEUES: {
      for (uint32_t i = 0; i < sh.count; i++) {
        uint64_t h = 0, subSeq = 0, compSeq = 0, errSeq = 0, gStart = 0, gEnd = 0;
        uint32_t cid = 0, compSlotIdx = 0, compGen = 0, errCnt = 0;
        kmtl_seq_timing_t timings[64];
        if (!kr_u64(&sr, &h) || !kr_u32(&sr, &cid) || !kr_u32(&sr, &compSlotIdx) ||
            !kr_u32(&sr, &compGen) || !kr_u64(&sr, &subSeq) || !kr_u64(&sr, &compSeq) ||
            !kr_u64(&sr, &errSeq) || !kr_u64(&sr, &gStart) || !kr_u64(&sr, &gEnd) ||
            !kr_bytes(&sr, timings, sizeof(timings)) || !kr_u32(&sr, &errCnt) || errCnt > KMST_MAX_ERRORS) {
          finish(kmst_err(EINVAL, @"truncated queues section"));
          return;
        }
        if (hasTargetSlot && !self.clients[@(cid)]) {
          for (uint32_t ei = 0; ei < errCnt; ei++) {
            uint64_t eseq = 0;
            NSString *emsg = nil;
            if (!kr_u64(&sr, &eseq) || !kr_str(&sr, &emsg)) {
              finish(kmst_err(EINVAL, @"truncated queue error entry"));
              return;
            }
          }
          continue;
        }
        id<MTLDevice> dev = devForClient(cid);
        id<MTLCommandQueue> q = dev ? [dev newCommandQueue] : nil;
        if (!q) { finish(kmst_err(ENOMEM, @"newCommandQueue failed on restore")); return; }
        KidoMetalQueueState *qs = [[KidoMetalQueueState alloc] initWithQueue:q];
        qs.submittedSeq = subSeq;
        qs.completedSeq = compSeq;
        qs->_fastSubmittedSeq = subSeq;
        qs->_fastCompletedSeq = compSeq;
        qs->_fastErrorSeq = errSeq;
        qs.lastGpuStartNs = gStart;
        qs.lastGpuEndNs = gEnd;
        memcpy(qs->timings, timings, sizeof(timings));
        for (uint32_t ei = 0; ei < errCnt; ei++) {
          uint64_t eseq = 0;
          NSString *emsg = nil;
          if (!kr_u64(&sr, &eseq) || !kr_str(&sr, &emsg)) {
            finish(kmst_err(EINVAL, @"truncated queue error entry"));
            return;
          }
          if (emsg) qs.errors[@(eseq)] = emsg;
        }
        KidoMetalClientState *cs = self.clients[@(cid)];
        if (cs && cs.compPage && compSlotIdx >= 1u && compSlotIdx <= cs.compPage->_slotCount &&
            compSlotIdx <= KMTL_MAX_COMPLETION_SLOTS && cs.compPage->_hostPtr) {
          qs.compPage = cs.compPage;
          qs.compSlotIndex = compSlotIdx;
          qs.compGeneration = compGen;
          qs->_compSlot = (struct kmtl_queue_completion *)cs.compPage->_hostPtr + (compSlotIdx - 1u);
          __atomic_store_n(&qs->_compSlot->completed_seq, compSeq, __ATOMIC_RELEASE);
          __atomic_store_n(&qs->_compSlot->scheduled_seq, compSeq, __ATOMIC_RELAXED);
          __atomic_store_n(&qs->_compSlot->generation, compGen, __ATOMIC_RELEASE);
        }
        KidoMetalObjEntry *ent = [KidoMetalObjEntry new];
        ent.handle = h;
        ent.clientId = cid;
        ent.obj = qs;
        self.queues[@(h)] = ent;
        kmtl_gfx_register_queue(&self->_gfx, h, cid, qs);
        if (self->_tracer) kmtl_tracer_register_queue(self->_tracer, h);
      }
      break;
    }

    case KMST_SEC_BUFFERS: {
      for (uint32_t i = 0; i < sh.count; i++) {
        uint64_t h = 0, resOpts = 0, shmOff = 0, alignedLen = 0, reqLen = 0, dataLen = 0;
        uint32_t cid = 0, slotId = 0, isPriv = 0;
        uint8_t dataKind = 0;
        if (!kr_u64(&sr, &h) || !kr_u32(&sr, &cid) || !kr_u32(&sr, &slotId) || !kr_u32(&sr, &isPriv) ||
            !kr_u64(&sr, &resOpts) || !kr_u64(&sr, &shmOff) || !kr_u64(&sr, &alignedLen) ||
            !kr_u64(&sr, &reqLen) || !kr_u8(&sr, &dataKind) || !kr_u64(&sr, &dataLen)) {
          finish(kmst_err(EINVAL, @"truncated buffers section"));
          return;
        }
        if (hasTargetSlot && (slotId != targetSlotId || !self.clients[@(cid)])) {
          if (dataLen > sr.len - sr.pos) {
            finish(kmst_err(EINVAL, @"truncated buffer payload"));
            return;
          }
          sr.pos += (size_t)dataLen;
          continue;
        }
        id<MTLDevice> dev = devForClient(cid);
        if (!dev) { finish(kmst_err(ENODEV, @"GPU unavailable restoring buffer")); return; }

        KidoMetalBufferSlot *slot = [KidoMetalBufferSlot new];
        slot.handle = h;
        slot.clientId = cid;
        slot.slotId = (useExtShm && hasTargetSlot) ? 0u : slotId;
        slot.isPrivate = (isPriv != 0);
        slot.resourceOptions = resOpts;
        slot.shmOffset = shmOff;
        slot.alignedLen = alignedLen;
        slot.requestedLen = reqLen;
        slot.gpuWriteGen = 0x8000000000000000ULL | (mach_absolute_time() & 0x7FFFFFFFFFFFFFFFULL);

        if (slot.isPrivate) {
          uint32_t sm = (uint32_t)((resOpts & KMTL_RESOURCE_STORAGE_MODE_MASK) >>
                                   KMTL_RESOURCE_STORAGE_MODE_SHIFT);
          MTLResourceOptions mtlOpts = (sm == KMTL_STORAGE_MODE_PRIVATE)
              ? MTLResourceStorageModePrivate
              : MTLResourceStorageModeShared;
          id<MTLBuffer> pmb = [dev newBufferWithLength:(NSUInteger)alignedLen options:mtlOpts];
          if (!pmb) { finish(kmst_err(ENOMEM, @"private buffer alloc failed on restore")); return; }
          slot.mtlBuffer = pmb;
          if (sm != KMTL_STORAGE_MODE_PRIVATE) {
            slot.overflowCharged = YES;
            self.overflowVramBytes += alignedLen;
          }
          if (dataKind == KMST_DATA_RAW && dataLen > 0) {
            if (dataLen > sr.len - sr.pos || dataLen > alignedLen) {
              finish(kmst_err(EINVAL, @"truncated private buffer payload"));
              return;
            }
            const uint8_t *srcPtr = sr.base + sr.pos;
            sr.pos += (size_t)dataLen;
            if (dataLen <= KMST_STAGING_CHUNK && batchUploadBytes <= KMST_BATCH_STG_MAX - dataLen) {
              id<MTLBuffer> stg = [dev newBufferWithBytes:srcPtr
                                                   length:(NSUInteger)dataLen
                                                  options:MTLResourceStorageModeShared];
              id<MTLBlitCommandEncoder> benc = stg ? getUploadEnc(dev) : nil;
              if (!stg || !benc) { finish(kmst_err(ENOMEM, @"private buffer staging failed")); return; }
              [keepAliveStaging addObject:stg];
              batchUploadBytes += dataLen;
              [benc copyFromBuffer:stg sourceOffset:0 toBuffer:pmb destinationOffset:0 size:(NSUInteger)dataLen];
            } else {
              NSError *upErr = nil;
              if (!uploadPrivBufChunked(dev, pmb, srcPtr, dataLen, &upErr)) {
                finish(upErr ?: kmst_err(EIO, @"private buffer stream restore failed"));
                return;
              }
            }
          } else if (dataLen > 0) {
            if (dataLen > sr.len - sr.pos) { finish(kmst_err(EINVAL, @"truncated buffer")); return; }
            sr.pos += (size_t)dataLen;
          }
        } else {
          if (dataLen > 0) {
            if (dataLen > sr.len - sr.pos) { finish(kmst_err(EINVAL, @"truncated shared buffer")); return; }
            sr.pos += (size_t)dataLen;
          }
          uint64_t pg = self.hostPageSize;
          if (alignedLen == 0 || shmOff > self.memoryLimitBytes || alignedLen > self.memoryLimitBytes - shmOff ||
              (shmOff % pg) != 0 || (alignedLen % pg) != 0 ||
              (useExtShm && (((uintptr_t)self.externalShmBase % (uintptr_t)pg) != 0))) {
            finish(kmst_err(EINVAL, @"shared buffer SHM bounds invalid on restore"));
            return;
          }
          if (!kmtl_shm_reserve(&self->_shmAlloc, shmOff, alignedLen)) {
            finish(kmst_err(EINVAL, @"shared buffer SHM range conflict on restore"));
            return;
          }
          void *ptr = NULL;
          if (useExtShm) {
            ptr = (uint8_t *)self.externalShmBase + shmOff;
          } else {
            ptr = mmap(NULL, (size_t)alignedLen, PROT_READ | PROT_WRITE, MAP_PRIVATE,
                       self.shmBackingFD, (off_t)shmOff);
            if (ptr == MAP_FAILED) {
              finish(kmst_err(errno, @"mmap shared buffer failed on restore"));
              return;
            }
          }
          id<MTLBuffer> mb = [dev newBufferWithBytesNoCopy:ptr
                                                    length:(NSUInteger)alignedLen
                                                   options:MTLResourceStorageModeShared
                                               deallocator:nil];
          if (!mb) {
            if (!useExtShm) munmap(ptr, (size_t)alignedLen);
            finish(kmst_err(ENOMEM, @"newBufferWithBytesNoCopy failed on restore"));
            return;
          }
          self.usedBytes += alignedLen;
          slot.externalShm = useExtShm;
          slot.hostPtr = ptr;
          slot.mtlBuffer = mb;
        }
        self.buffers[@(h)] = slot;
        kmtl_gfx_register_buffer(&self->_gfx, h, cid, slot);
      }
      break;
    }

    case KMST_SEC_TEXTURES: {
      for (uint32_t i = 0; i < sh.count; i++) {
        uint64_t h = 0;
        uint32_t cid = 0, tflags = 0;
        struct kmtl_texture_desc td = {0};
        if (!kr_u64(&sr, &h) || !kr_u32(&sr, &cid) || !kr_u32(&sr, &tflags) ||
            !kr_bytes(&sr, &td, sizeof(td))) {
          finish(kmst_err(EINVAL, @"truncated textures section"));
          return;
        }
        if (hasTargetSlot && !self.clients[@(cid)]) {
          NSError *skipErr = nil;
          if (!restoreTexPixels(&sr, nil, nil, getUploadEnc, keepAliveStaging, &batchUploadBytes, &skipErr)) {
            finish(skipErr ?: kmst_err(EINVAL, @"truncated foreign texture pixel payload"));
            return;
          }
          continue;
        }
        id<MTLDevice> dev = devForClient(cid);
        if (!dev) { finish(kmst_err(ENODEV, @"GPU unavailable restoring texture")); return; }
        id<MTLTexture> tex = nil;
        KidoMetalTexJournal *parentJ = nil;
        id<MTLTexture> parentTex = nil;
        if ((tflags & KMST_TEX_FLAG_ALIAS) != 0) {
          kmtl_handle_entry_t *ce = kmtl_ht_find(&self->_gfx.textures, td.parent_handle);
          if (!ce || !ce->obj) {
            finish(kmst_err(EINVAL, @"missing canonical texture for IOSurface alias restore"));
            return;
          }
          tex = (__bridge id<MTLTexture>)ce->obj;
          td.parent_handle = 0;
        } else if (td.flags & KMTL_TEX_DESC_FLAG_VIEW) {
          kmtl_handle_entry_t *pe = kmtl_ht_find(&self->_gfx.textures, td.parent_handle);
          if (pe && pe->obj) {
            parentTex = (__bridge id<MTLTexture>)pe->obj;
            parentJ = self.textureJournals[@(td.parent_handle)];
          } else {
            parentTex = detachedTexMap[@(td.parent_handle)];
            parentJ = detachedJournalMap[@(td.parent_handle)];
          }
          if (!parentTex) {
            finish(kmst_err(EINVAL, @"missing parent texture for texture view restore"));
            return;
          }
          @try {
            if (td.flags & KMTL_TEX_DESC_FLAG_SWIZZLE) {
              MTLTextureSwizzleChannels sw = MTLTextureSwizzleChannelsMake(
                  (MTLTextureSwizzle)td.swizzle[0], (MTLTextureSwizzle)td.swizzle[1],
                  (MTLTextureSwizzle)td.swizzle[2], (MTLTextureSwizzle)td.swizzle[3]);
              tex = [parentTex newTextureViewWithPixelFormat:(MTLPixelFormat)td.pixel_format
                                                 textureType:(MTLTextureType)td.texture_type
                                                      levels:NSMakeRange(td.base_level, td.level_count)
                                                      slices:NSMakeRange(td.base_slice, td.slice_count)
                                                     swizzle:sw];
            } else {
              tex = [parentTex newTextureViewWithPixelFormat:(MTLPixelFormat)td.pixel_format
                                                 textureType:(MTLTextureType)td.texture_type
                                                      levels:NSMakeRange(td.base_level, td.level_count)
                                                      slices:NSMakeRange(td.base_slice, td.slice_count)];
            }
          } @catch (NSException *ex) {
            finish(kmst_err(EINVAL, ex.reason ?: @"texture view restore failed"));
            return;
          }
        } else {
          MTLTextureDescriptor *desc = kmtl_build_mtl_texture_desc(dev, &td);
          if (!desc) { finish(kmst_err(EINVAL, @"invalid texture descriptor on restore")); return; }
          @try {
            tex = [dev newTextureWithDescriptor:desc];
          } @catch (NSException *ex) {
            finish(kmst_err(EINVAL, ex.reason ?: @"texture alloc threw on restore"));
            return;
          }
        }
        if (!tex) { finish(kmst_err(ENOMEM, @"texture allocation failed on restore")); return; }

        NSError *pxErr = nil;
        if (!restoreTexPixels(&sr, tex, dev, getUploadEnc, keepAliveStaging, &batchUploadBytes, &pxErr)) {
          finish(pxErr ?: kmst_err(EIO, @"texture pixel restore failed"));
          return;
        }
        KidoMetalTexJournal *tj = [KidoMetalTexJournal new];
        tj.desc = td;
        tj.parentJournal = parentJ;
        tj.parentTex = (td.flags & KMTL_TEX_DESC_FLAG_VIEW) ? parentTex : nil;

        if (tflags & KMST_TEX_FLAG_DETACH) {
          detachedTexMap[@(h)] = tex;
          detachedJournalMap[@(h)] = tj;
        } else {
          uint32_t entryFlags = (uint32_t)tex.storageMode;
          if ((tflags & KMST_TEX_FLAG_ALIAS) != 0) entryFlags |= KMTL_TEX_FLAG_IOSURF;
          kmtl_handle_entry_t entry = {
            .handle = h,
            .client_id = cid,
            .flags = entryFlags,
            .obj = (__bridge_retained void *)tex,
            .aux0 = ((uint64_t)tex.width & 0xFFFFFFFFULL) | (((uint64_t)tex.height & 0xFFFFFFFFULL) << 32),
            .aux1 = (uint64_t)tex.allocatedSize,
          };
          if (!kmtl_ht_insert(&self->_gfx.textures, entry)) {
            CFRelease(entry.obj);
            finish(kmst_err(ENOMEM, @"texture table insert failed on restore"));
            return;
          }
          self.textureJournals[@(h)] = tj;
        }
      }
      break;
    }

    case KMST_SEC_SAMPLERS: {
      for (uint32_t i = 0; i < sh.count; i++) {
        uint64_t h = 0;
        uint32_t cid = 0;
        struct kmtl_sampler_desc sd = {0};
        if (!kr_u64(&sr, &h) || !kr_u32(&sr, &cid) || !kr_bytes(&sr, &sd, sizeof(sd))) {
          finish(kmst_err(EINVAL, @"truncated samplers section"));
          return;
        }
        if (hasTargetSlot && !self.clients[@(cid)]) {
          continue;
        }
        id<MTLDevice> dev = devForClient(cid);
        MTLSamplerDescriptor *desc = kmtl_build_mtl_sampler_desc(&sd);
        id<MTLSamplerState> samp = (dev && desc) ? [dev newSamplerStateWithDescriptor:desc] : nil;
        if (!samp) { finish(kmst_err(ENOMEM, @"sampler restore failed")); return; }
        kmtl_handle_entry_t entry = {
          .handle = h,
          .client_id = cid,
          .flags = 0,
          .obj = (__bridge_retained void *)samp,
        };
        if (!kmtl_ht_insert(&self->_gfx.samplers, entry)) {
          CFRelease(entry.obj);
          finish(kmst_err(ENOMEM, @"sampler insert failed on restore"));
          return;
        }
        self.samplerJournals[@(h)] = [NSData dataWithBytes:&sd length:sizeof(sd)];
      }
      break;
    }

    case KMST_SEC_DEPTH_STENC: {
      for (uint32_t i = 0; i < sh.count; i++) {
        uint64_t h = 0;
        uint32_t cid = 0;
        struct kmtl_depth_stencil_desc dsd = {0};
        if (!kr_u64(&sr, &h) || !kr_u32(&sr, &cid) || !kr_bytes(&sr, &dsd, sizeof(dsd))) {
          finish(kmst_err(EINVAL, @"truncated depth-stencil section"));
          return;
        }
        if (hasTargetSlot && !self.clients[@(cid)]) {
          continue;
        }
        id<MTLDevice> dev = devForClient(cid);
        MTLDepthStencilDescriptor *desc = kmtl_build_mtl_depth_stencil_desc(&dsd);
        id<MTLDepthStencilState> st = (dev && desc) ? [dev newDepthStencilStateWithDescriptor:desc] : nil;
        if (!st) { finish(kmst_err(ENOMEM, @"depth-stencil restore failed")); return; }
        kmtl_handle_entry_t entry = {
          .handle = h,
          .client_id = cid,
          .flags = 0,
          .obj = (__bridge_retained void *)st,
        };
        if (!kmtl_ht_insert(&self->_gfx.depth_stencils, entry)) {
          CFRelease(entry.obj);
          finish(kmst_err(ENOMEM, @"depth-stencil insert failed on restore"));
          return;
        }
        self.depthStencilJournals[@(h)] = [NSData dataWithBytes:&dsd length:sizeof(dsd)];
      }
      break;
    }

    case KMST_SEC_RENDER_PSOS: {
      for (uint32_t i = 0; i < sh.count; i++) {
        uint64_t h = 0, plen = 0;
        uint32_t cid = 0;
        uint8_t vtxHash[KMST_SHA256_LEN], fragHash[KMST_SHA256_LEN];
        uint8_t hasFrag = 0;
        NSData *payload = nil;
        if (!kr_u64(&sr, &h) || !kr_u32(&sr, &cid) || !kr_bytes(&sr, vtxHash, sizeof(vtxHash)) ||
            !kr_u8(&sr, &hasFrag) || !kr_bytes(&sr, fragHash, sizeof(fragHash)) ||
            !kr_u64(&sr, &plen) || !kr_data(&sr, plen, &payload)) {
          finish(kmst_err(EINVAL, @"truncated render PSO section"));
          return;
        }
        if (hasTargetSlot && !self.clients[@(cid)]) {
          continue;
        }
        KidoMetalFnJournal *vf = fnSpecs[[NSData dataWithBytes:vtxHash length:KMST_SHA256_LEN]];
        KidoMetalFnJournal *ff = hasFrag ? fnSpecs[[NSData dataWithBytes:fragHash length:KMST_SHA256_LEN]] : nil;
        id<MTLDevice> dev = devForClient(cid);
        if (!vf || (hasFrag && !ff) || !dev) {
          finish(kmst_err(EINVAL, @"missing function spec for render PSO restore"));
          return;
        }
        KidoMetalRenderPSOJournal *rj =
            [[KidoMetalRenderPSOJournal alloc] initWithVtxFn:vf fragFn:ff payload:payload];
        BOOL hit = NO;
        NSError *err = nil;
        id<MTLRenderPipelineState> pso = [cache renderPSOForDevice:dev journal:rj cacheHit:&hit error:&err];
        if (!pso) { finish(err ?: kmst_err(EIO, @"render PSO restore failed")); return; }
        if (hit) psoHits++;
        kmtl_handle_entry_t entry = {
          .handle = h,
          .client_id = cid,
          .flags = 0,
          .obj = (__bridge_retained void *)pso,
        };
        if (!kmtl_ht_insert(&self->_gfx.render_pipelines, entry)) {
          CFRelease(entry.obj);
          finish(kmst_err(ENOMEM, @"render PSO table insert failed on restore"));
          return;
        }
        self.renderPSOJournals[@(h)] = rj;
      }
      break;
    }

    case KMST_SEC_SURFACES: {
      for (uint32_t i = 0; i < sh.count; i++) {
        kmtl_surface_t srec = {0};
        uint32_t sflags = 0;
        if (!kr_u64(&sr, &srec.handle) || !kr_u32(&sr, &srec.client_id) ||
            !kr_u32(&sr, &srec.width) || !kr_u32(&sr, &srec.height) ||
            !kr_u32(&sr, &srec.pixel_format) || !kr_u32(&sr, &srec.drawable_count) ||
            !kr_u32(&sr, &sflags) || !kr_u32(&sr, &srec.generation) ||
            !kr_u64(&sr, &srec.next_drawable_id) || !kr_u32(&sr, &srec.cursor)) {
          finish(kmst_err(EINVAL, @"truncated surface record"));
          return;
        }
        if (srec.drawable_count < 2u || srec.drawable_count > KMTL_MAX_SWAPCHAIN_DRAWABLES) {
          finish(kmst_err(EINVAL, @"invalid surface drawable_count on restore"));
          return;
        }
        if (hasTargetSlot && !self.clients[@(srec.client_id)]) {
          for (uint32_t k = 0; k < srec.drawable_count; k++) {
            if (!kr_u64(&sr, &srec.slots[k].tex_handle) || !kr_u64(&sr, &srec.slots[k].drawable_id) ||
                !kr_u32(&sr, &srec.slots[k].state) || !kr_u32(&sr, &srec.slots[k].generation)) {
              finish(kmst_err(EINVAL, @"truncated surface swap slot"));
              return;
            }
            NSError *skipErr = nil;
            if (!restoreTexPixels(&sr, nil, nil, getUploadEnc, keepAliveStaging, &batchUploadBytes, &skipErr)) {
              finish(skipErr ?: kmst_err(EINVAL, @"truncated foreign swapchain pixel payload"));
              return;
            }
          }
          continue;
        }
        [self ensureSurfaceTableInit];
        if (!self.display) {
          id<MTLDevice> dgpu = self.gpu ?: MTLCreateSystemDefaultDevice();
          self.display = [[KidoMetalDisplay alloc] initHeadlessWithDevice:dgpu
                                                                    width:KMTL_DISP_DEF_W
                                                                   height:KMTL_DISP_DEF_H
                                                              capturePath:nil
                                                                    error:nil];
        }
        srec.framebuffer_only = (sflags & 1u) != 0;
        srec.display_sync = (sflags & 2u) != 0;
        id<MTLDevice> dev = devForClient(srec.client_id);
        if (!dev) { finish(kmst_err(ENODEV, @"GPU unavailable restoring surface")); return; }

        for (uint32_t k = 0; k < srec.drawable_count; k++) {
          if (!kr_u64(&sr, &srec.slots[k].tex_handle) || !kr_u64(&sr, &srec.slots[k].drawable_id) ||
              !kr_u32(&sr, &srec.slots[k].state) || !kr_u32(&sr, &srec.slots[k].generation)) {
            finish(kmst_err(EINVAL, @"truncated surface swap slot"));
            return;
          }
          id<MTLTexture> stex = [self allocateSwapchainTextureForDevice:dev
                                                                  width:srec.width
                                                                 height:srec.height
                                                            pixelFormat:(MTLPixelFormat)srec.pixel_format
                                                        framebufferOnly:srec.framebuffer_only];
          if (!stex) { finish(kmst_err(ENOMEM, @"swapchain texture restore failed")); return; }
          NSError *pxErr = nil;
          if (!restoreTexPixels(&sr, stex, dev, getUploadEnc, keepAliveStaging, &batchUploadBytes, &pxErr)) {
            finish(pxErr ?: kmst_err(EIO, @"swapchain pixel restore failed"));
            return;
          }
          kmtl_handle_entry_t entry = {
            .handle = srec.slots[k].tex_handle,
            .client_id = srec.client_id,
            .flags = (uint32_t)stex.storageMode | KMTL_TEX_ENTRY_FLAG_SWAPCHAIN,
            .obj = (__bridge_retained void *)stex,
            .aux0 = ((uint64_t)stex.width & 0xFFFFFFFFULL) | (((uint64_t)stex.height & 0xFFFFFFFFULL) << 32),
            .aux1 = (uint64_t)stex.allocatedSize,
          };
          if (!kmtl_ht_insert(&self->_gfx.textures, entry)) {
            CFRelease(entry.obj);
            finish(kmst_err(ENOMEM, @"swapchain texture table insert failed"));
            return;
          }
        }
        kmtl_surface_t *restored = kmtl_surface_restore(&self->_surfaces, &srec);
        if (!restored) { finish(kmst_err(ENOMEM, @"surface table restore failed")); return; }
        [self attachAuxToSurface:restored];
      }
      break;
    }

    case KMST_SEC_EVENTS: {
      for (uint32_t i = 0; i < sh.count; i++) {
        uint64_t h = 0, sigVal = 0;
        uint32_t cid = 0;
        if (!kr_u64(&sr, &h) || !kr_u32(&sr, &cid) || !kr_u64(&sr, &sigVal)) {
          finish(kmst_err(EINVAL, @"truncated events section"));
          return;
        }
        if (hasTargetSlot && !self.clients[@(cid)]) {
          continue;
        }
        id<MTLDevice> dev = devForClient(cid);
        id<MTLSharedEvent> ev = dev ? [dev newSharedEvent] : nil;
        if (!ev) { finish(kmst_err(ENOMEM, @"shared event restore failed")); return; }
        ev.signaledValue = sigVal;
        KidoMetalEventEntry *ent = [KidoMetalEventEntry new];
        ent.handle = h;
        ent.clientId = cid;
        ent.event = ev;
        self.events[@(h)] = ent;
      }
      break;
    }

    case KMST_SEC_DISPLAY: {
      if (sh.count >= 1u) {
        uint32_t hasDisp = 0, bw = 0, bh = 0, ww = 0, wh = 0, sm = 0;
        uint64_t presentVal = 0;
        if (!kr_u32(&sr, &hasDisp) || !kr_u32(&sr, &bw) || !kr_u32(&sr, &bh) ||
            !kr_u32(&sr, &ww) || !kr_u32(&sr, &wh) || !kr_u32(&sr, &sm) ||
            !kr_u64(&sr, &presentVal)) {
          finish(kmst_err(EINVAL, @"truncated display section"));
          return;
        }
        uint64_t lastPresTex = 0;
        BOOL hasLastField = (sr.len - sr.pos >= sizeof(uint64_t) && kr_u64(&sr, &lastPresTex));
        if (hasTargetSlot) {
          BOOL ownsLastTex = (hasLastField && lastPresTex != 0 &&
                              kmtl_ht_find(&self->_gfx.textures, lastPresTex) != NULL);
          if (hasLastField && lastPresTex != 0 && !ownsLastTex) {
            break;
          }
          BOOL slotHasDisplayState = ownsLastTex || (self->_surfacesInitialized && self->_surfaces.count > 0);
          if (hasDisp && !self.display && slotHasDisplayState) {
            id<MTLDevice> dgpu = self.gpu ?: MTLCreateSystemDefaultDevice();
            self.display = [[KidoMetalDisplay alloc] initHeadlessWithDevice:dgpu
                                                                      width:ww ? ww : KMTL_DISP_DEF_W
                                                                     height:wh ? wh : KMTL_DISP_DEF_H
                                                                capturePath:nil
                                                                      error:nil];
          }
          if (self.display && presentVal > [self.display presentEventValue] && slotHasDisplayState) {
            [self.display restorePresentEventValue:presentVal];
          }
          if (ownsLastTex) {
            self.lastPresentedTexHandle = lastPresTex;
          }
        } else {
          if (hasDisp && !self.display) {
            id<MTLDevice> dgpu = self.gpu ?: MTLCreateSystemDefaultDevice();
            self.display = [[KidoMetalDisplay alloc] initHeadlessWithDevice:dgpu
                                                                      width:ww ? ww : KMTL_DISP_DEF_W
                                                                     height:wh ? wh : KMTL_DISP_DEF_H
                                                                capturePath:nil
                                                                      error:nil];
          }
          if (self.display && presentVal > 0) {
            [self.display restorePresentEventValue:presentVal];
          }
          self.lastPresentedTexHandle = hasLastField ? lastPresTex : 0;
        }
      }
      break;
    }

    case KMST_SEC_IOSURFACES: {
      for (uint32_t i = 0; i < sh.count; i++) {
        uint8_t tok[KMTL_IOSURFACE_TOKEN_LEN];
        uint64_t canonH = 0;
        uint32_t bpr = 0, iflags = 0, hcnt = 0;
        if (!kr_bytes(&sr, tok, sizeof(tok)) || !kr_u64(&sr, &canonH) ||
            !kr_u32(&sr, &bpr) || !kr_u32(&sr, &iflags) || !kr_u32(&sr, &hcnt) ||
            hcnt == 0 || (uint64_t)hcnt > (uint64_t)(sr.len - sr.pos) / 12ULL) {
          finish(kmst_err(EINVAL, @"truncated iosurfaces section"));
          return;
        }
        NSMutableDictionary<NSNumber *, NSNumber *> *holders = [NSMutableDictionary dictionaryWithCapacity:hcnt];
        for (uint32_t hi = 0; hi < hcnt; hi++) {
          uint64_t hh = 0;
          uint32_t hcid = 0;
          if (!kr_u64(&sr, &hh) || !kr_u32(&sr, &hcid)) {
            finish(kmst_err(EINVAL, @"truncated iosurface holder entry"));
            return;
          }
          if (hasTargetSlot && !self.clients[@(hcid)]) {
            continue;
          }
          holders[@(hh)] = @(hcid);
          kmtl_handle_entry_t *he = kmtl_ht_find(&self->_gfx.textures, hh);
          if (he) he->flags |= KMTL_TEX_FLAG_IOSURF;
        }
        if (hasTargetSlot && holders.count == 0) {
          continue;
        }
        kmtl_handle_entry_t *ce = kmtl_ht_find(&self->_gfx.textures, canonH);
        if (!ce || !ce->obj) {
          finish(kmst_err(EINVAL, @"missing canonical texture for iosurface restore"));
          return;
        }
        id<MTLTexture> tex = (__bridge id<MTLTexture>)ce->obj;
        if (![self.iosurfaceRegistry restoreEntryWithToken:tok
                                                   texture:tex
                                               bytesPerRow:bpr
                                                     flags:iflags
                                                   holders:holders]) {
          finish(kmst_err(ENOMEM, @"iosurface registry restore failed"));
          return;
        }
      }
      break;
    }

    default:
      /* Forward-compatible skip of unknown TLV section. */
      break;
    }
  }

  /* Unmap checkpoint file now that all sections and staged payloads have been read. */
  unmapFile();

  /* Execute batched private buffer & texture uploads in a single CB per GPU. */
  for (NSNumber *rk in devUploadEncs) {
    [devUploadEncs[rk] endEncoding];
  }
  for (NSNumber *rk in devUploadCBs) {
    [devUploadCBs[rk] commit];
  }
  for (NSNumber *rk in devUploadCBs) {
    [devUploadCBs[rk] waitUntilCompleted];
    if (devUploadCBs[rk].status != MTLCommandBufferStatusCompleted) {
      completion(kmst_err(EIO, @"GPU blit upload failed during restore"));
      return;
    }
  }
  [keepAliveStaging removeAllObjects];

  if (mapVZ && self.shmRegion) {
    [self remapAllSHMLockedWithStats:NULL
                          completion:^(NSError *_Nullable mapErr) {
                            if (statsOut) {
                              statsOut->restore_ns = kmst_now_ns() - tStart;
                              statsOut->state_bytes = fileLenU64;
                              statsOut->lib_cache_hits = libHits;
                              statsOut->pso_cache_hits = psoHits;
                            }
                            completion(mapErr);
                          }];
    return;
  }

  /* Ensure worker slot 0 stays addressable even when checkpoint came from a different slot ID. */
  if (useExtShm && hadSlot0 && !kmtl_hotplug_find_slot_const(&self->_hotplug, 0u)) {
    uint32_t outSid = 0, outGen = 0;
    int32_t attachRc = kmtl_hotplug_attach(&self->_hotplug, kmst_now_ns(), true, 0u, savedSlot0.lease_min_ns,
                                           0u, self.memoryLimitBytes, savedSlot0.private_vram_bytes, 0u,
                                           savedSlot0.spec, &savedSlot0.info, &outSid, &outGen);
    if (attachRc != KMTL_OK) {
      completion(kmst_err(EIO, [NSString stringWithFormat:@"failed to reattach worker slot 0 on restore (rc=%d)", attachRc]));
      return;
    }
    if (self.gpu) self.slotGPUs[@(0)] = self.gpu;
    atomic_store(&self->_activeDeviceCount, kmtl_hotplug_active_count(&self->_hotplug));
  }

  for (NSNumber *sid in self.slotGPUs) {
    [cache flushBinaryArchiveForDevice:self.slotGPUs[sid]];
  }
  if (self.gpu) {
    [cache flushBinaryArchiveForDevice:self.gpu];
  }

  /* If a headless mailbox display is attached, publish the last presented frame immediately. */
  if (useExtShm && self.display && self.display.onReadbackPixels != nil) {
    BOOL published = NO;
    if (self.lastPresentedTexHandle != 0) {
      kmtl_handle_entry_t *lte = kmtl_ht_find(&self->_gfx.textures, self.lastPresentedTexHandle);
      if (lte && lte->obj) {
        [self.display publishTextureNow:(__bridge id<MTLTexture>)lte->obj];
        published = YES;
      }
    }
    if (!published && self->_surfacesInitialized && self->_surfaces.count > 0) {
      for (uint32_t si = 0; si < self->_surfaces.count; si++) {
        const kmtl_surface_t *s = &self->_surfaces.items[si];
        if (s->drawable_count == 0) continue;
        uint32_t pick = (s->cursor > 0 && s->cursor <= s->drawable_count) ? (s->cursor - 1u) : 0u;
        uint64_t th = s->slots[pick].tex_handle;
        kmtl_handle_entry_t *te = th ? kmtl_ht_find(&self->_gfx.textures, th) : NULL;
        if (te && te->obj) {
          [self.display publishTextureNow:(__bridge id<MTLTexture>)te->obj];
          break;
        }
      }
    }
  }

  if (statsOut) {
    statsOut->restore_ns = kmst_now_ns() - tStart;
    statsOut->state_bytes = fileLenU64;
    statsOut->lib_cache_hits = libHits;
    statsOut->pso_cache_hits = psoHits;
  }
  completion(nil);
}

- (void)restoreLockedFromStatePath:(NSString *)statePath
                           shmPath:(NSString *)shmPath
                             mapVZ:(BOOL)mapVZ
                             stats:(kmst_stats_t *_Nullable)statsOut
                        completion:(void (^)(NSError *_Nullable err))completion {
  [self restoreLockedFromStatePath:statePath
                           stateFD:-1
                           shmPath:shmPath
                             mapVZ:mapVZ
                      targetSlotId:0
                     hasTargetSlot:NO
                             stats:statsOut
                        completion:completion];
}

- (void)restoreFromStatePath:(NSString *)statePath
                     shmPath:(NSString *)shmPath
                       stats:(kmst_stats_t *_Nullable)statsOut
                  completion:(void (^)(NSError *_Nullable err))completion {
  dispatch_async(self.deviceQueue, ^{
    kmst_stats_t *stCopy = (kmst_stats_t *)calloc(1, sizeof(*stCopy));
    [self restoreLockedFromStatePath:statePath
                             shmPath:shmPath
                               mapVZ:YES
                               stats:stCopy
                          completion:^(NSError *_Nullable err) {
                            kmst_stats_t done = stCopy ? *stCopy : (kmst_stats_t){0};
                            free(stCopy);
                            dispatch_async(dispatch_get_main_queue(), ^{
                              if (statsOut) *statsOut = done;
                              completion(err);
                            });
                          }];
  });
}

- (BOOL)checkpointSyncToStatePath:(NSString *)statePath
                          shmPath:(NSString *)shmPath
                            stats:(kmst_stats_t *_Nullable)statsOut
                            error:(NSError **)errorOut {
  __block kmst_stats_t local = {0};
  __block BOOL alreadyDraining = NO;
  __block uint64_t drainTimeoutMs = 0;
  dispatch_sync(self.deviceQueue, ^{
    if (self.drainingForSnapshot) {
      alreadyDraining = YES;
    } else {
      self.drainingForSnapshot = YES;
      drainTimeoutMs = self.gpuDrainTimeoutMs;
    }
  });
  if (alreadyDraining) {
    if (errorOut) *errorOut = kmst_err(EBUSY, @"EBUSY: GPU snapshot drain already in progress");
    return NO;
  }
  uint64_t tq0 = kmst_now_ns();
  if (![self quiesceOffDeviceQueueWithTimeoutMs:drainTimeoutMs error:errorOut]) {
    dispatch_sync(self.deviceQueue, ^{
      self.drainingForSnapshot = NO;
    });
    return NO;
  }
  local.quiesce_ns = kmst_now_ns() - tq0;

  __block BOOL ok = NO;
  __block NSError *serErr = nil;
  dispatch_sync(self.deviceQueue, ^{
    ok = [self serializeStateLockedToPath:statePath shmPath:shmPath stats:&local error:&serErr];
    self.drainingForSnapshot = NO;
  });
  if (statsOut) *statsOut = local;
  if (errorOut && serErr) *errorOut = serErr;
  return ok;
}

- (BOOL)restoreSyncFromStatePath:(NSString *)statePath
                         shmPath:(NSString *)shmPath
                           stats:(kmst_stats_t *_Nullable)statsOut
                           error:(NSError **)errorOut {
  __block NSError *resErr = nil;
  __block kmst_stats_t local = {0};
  dispatch_semaphore_t sem = dispatch_semaphore_create(0);
  dispatch_async(self.deviceQueue, ^{
    [self restoreLockedFromStatePath:statePath
                             shmPath:shmPath
                               mapVZ:NO
                               stats:&local
                          completion:^(NSError *_Nullable err) {
                            resErr = err;
                            dispatch_semaphore_signal(sem);
                          }];
  });
  dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
  if (statsOut) *statsOut = local;
  if (errorOut && resErr) *errorOut = resErr;
  return resErr == nil;
}

- (BOOL)resetForWorkerWithError:(NSError **)errorOut {
  if (![self quiesceOffDeviceQueueWithTimeoutMs:self.gpuDrainTimeoutMs error:errorOut]) {
    return NO;
  }
  dispatch_sync(self.deviceQueue, ^{
    kmtl_hotplug_slot_t savedSlot0 = {0};
    BOOL hadSlot0 = NO;
    const kmtl_hotplug_slot_t *s0 = kmtl_hotplug_find_slot_const(&self->_hotplug, 0u);
    if (s0) {
      savedSlot0 = *s0;
      hadSlot0 = YES;
    }
    [self resetStateForRestoreLocked];
    self.nextHandle = 1;
    self.nextSessionToken = 1;
    self.deviceGeneration++;
    self.stopped = NO;
    if (hadSlot0 && self.gpu) {
      uint32_t outSid = 0, outGen = 0;
      kmtl_hotplug_attach(&self->_hotplug, kmst_now_ns(), true, 0u, savedSlot0.lease_min_ns,
                          0u, self.memoryLimitBytes, savedSlot0.private_vram_bytes, 0u,
                          savedSlot0.spec, &savedSlot0.info, &outSid, &outGen);
      self.slotGPUs[@(0)] = self.gpu;
      atomic_store(&self->_activeDeviceCount, kmtl_hotplug_active_count(&self->_hotplug));
    }
  });
  return YES;
}

- (BOOL)checkpointForWorkerFD:(int)fd
                       slotId:(uint32_t)slotId
                      slotGen:(uint32_t)slotGen
               drainTimeoutMs:(uint64_t)drainTimeoutMs
                        stats:(kmst_stats_t *_Nullable)statsOut
                        error:(NSError **)errorOut {
  if (fd < 0) {
    if (errorOut) *errorOut = kmst_err(EBADF, @"invalid checkpoint fd");
    return NO;
  }
  __block kmst_stats_t local = {0};
  __block BOOL alreadyDraining = NO;
  __block uint64_t effTimeoutMs = 0;
  dispatch_sync(self.deviceQueue, ^{
    if (self.drainingForSnapshot) {
      alreadyDraining = YES;
    } else {
      self.drainingForSnapshot = YES;
      if (drainTimeoutMs == UINT64_MAX) {
        effTimeoutMs = 0;
      } else if (drainTimeoutMs > 0) {
        effTimeoutMs = drainTimeoutMs;
      } else {
        effTimeoutMs = self.gpuDrainTimeoutMs;
      }
    }
  });
  if (alreadyDraining) {
    if (errorOut) *errorOut = kmst_err(EBUSY, @"EBUSY: GPU snapshot drain already in progress");
    return NO;
  }
  uint64_t tq0 = kmst_now_ns();
  if (![self quiesceOffDeviceQueueWithTimeoutMs:effTimeoutMs error:errorOut]) {
    dispatch_sync(self.deviceQueue, ^{
      self.drainingForSnapshot = NO;
    });
    return NO;
  }
  local.quiesce_ns = kmst_now_ns() - tq0;

  __block BOOL ok = NO;
  __block NSError *serErr = nil;
  dispatch_sync(self.deviceQueue, ^{
    ok = [self serializeStateLockedToPath:nil
                                  stateFD:fd
                                  shmPath:nil
                           overrideSlotId:slotId
                          overrideSlotGen:slotGen
                          hasOverrideSlot:YES
                                    stats:&local
                                    error:&serErr];
    self.drainingForSnapshot = NO;
  });
  if (statsOut) *statsOut = local;
  if (errorOut && serErr) *errorOut = serErr;
  return ok;
}

- (BOOL)restoreForWorkerFD:(int)fd
                    slotId:(uint32_t)slotId
                     stats:(kmst_stats_t *_Nullable)statsOut
                     error:(NSError **)errorOut {
  if (fd < 0) {
    if (errorOut) *errorOut = kmst_err(EBADF, @"invalid restore fd");
    return NO;
  }
  __block NSError *resErr = nil;
  __block kmst_stats_t local = {0};
  dispatch_semaphore_t sem = dispatch_semaphore_create(0);
  dispatch_async(self.deviceQueue, ^{
    [self restoreLockedFromStatePath:nil
                             stateFD:fd
                             shmPath:nil
                               mapVZ:NO
                        targetSlotId:slotId
                       hasTargetSlot:YES
                               stats:&local
                          completion:^(NSError *_Nullable err) {
                            resErr = err;
                            dispatch_semaphore_signal(sem);
                          }];
  });
  dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
  if (statsOut) *statsOut = local;
  if (errorOut && resErr) *errorOut = resErr;
  return resErr == nil;
}

@end

#endif
