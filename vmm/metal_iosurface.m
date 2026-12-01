/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#import "metal_iosurface.h"

#if defined(__MAC_27_0)

#include <os/lock.h>
#include <stdlib.h>
#include <string.h>

enum {
  KMTL_IOSURF_ROW_ALIGN = 16u,
  KMTL_TOKEN_MAX_TRIES = 16u,
};

static bool kmtl_token_is_zero(const uint8_t tok[KMTL_IOSURFACE_TOKEN_LEN]) {
  uint8_t acc = 0;
  for (uint32_t i = 0; i < KMTL_IOSURFACE_TOKEN_LEN; i++) {
    acc |= tok[i];
  }
  return acc == 0;
}

static uint32_t kmtl_compute_bpr(id<MTLTexture> tex, uint32_t bprHint) {
  kmtl_pixfmt_info_t lay = {.block_w = 1, .block_h = 1, .block_bytes = 4};
  (void)kmtl_pixel_format_layout((uint32_t)tex.pixelFormat, &lay);
  uint64_t w = (uint64_t)tex.width;
  uint64_t blocks = (w + lay.block_w - 1ULL) / lay.block_w;
  uint64_t minBpr = blocks * lay.block_bytes;
  uint64_t aligned = (minBpr + (KMTL_IOSURF_ROW_ALIGN - 1ULL)) & ~(uint64_t)(KMTL_IOSURF_ROW_ALIGN - 1ULL);
  if (aligned > UINT32_MAX) aligned = UINT32_MAX;
  if (bprHint >= aligned) return bprHint;
  return (uint32_t)aligned;
}

@implementation KidoIOSurfaceEntry

- (instancetype)init {
  self = [super init];
  if (self) {
    _holders = [NSMutableDictionary dictionary];
  }
  return self;
}

- (void)fillInfo:(struct kmtl_iosurface_info *)outInfo {
  if (!outInfo) return;
  memset(outInfo, 0, sizeof(*outInfo));
  if (_tokenData.length == KMTL_IOSURFACE_TOKEN_LEN) {
    memcpy(outInfo->token, _tokenData.bytes, KMTL_IOSURFACE_TOKEN_LEN);
  }
  outInfo->width = _width;
  outInfo->height = _height;
  outInfo->pixel_format = _pixelFormat;
  outInfo->bytes_per_row = _bytesPerRow;
  outInfo->texture_type = _textureType;
  outInfo->storage_mode = _storageMode;
  outInfo->usage = _usage;
  outInfo->flags = _flags;
}

@end

@interface KidoIOSurfaceRegistry () {
  os_unfair_lock _lock;
}
@property (nonatomic, strong) NSMutableDictionary<NSData *, KidoIOSurfaceEntry *> *byToken;
@property (nonatomic, strong) NSMutableDictionary<NSNumber *, KidoIOSurfaceEntry *> *byHandle;
@property (nonatomic, strong) NSMutableDictionary<NSValue *, KidoIOSurfaceEntry *> *byTexPtr;
@end

@implementation KidoIOSurfaceRegistry

- (instancetype)init {
  self = [super init];
  if (self) {
    _lock = OS_UNFAIR_LOCK_INIT;
    _byToken = [NSMutableDictionary dictionary];
    _byHandle = [NSMutableDictionary dictionary];
    _byTexPtr = [NSMutableDictionary dictionary];
  }
  return self;
}

- (NSUInteger)count {
  os_unfair_lock_lock(&_lock);
  NSUInteger n = _byToken.count;
  os_unfair_lock_unlock(&_lock);
  return n;
}

- (NSUInteger)countForClientLocked:(uint32_t)clientId {
  NSUInteger n = 0;
  for (NSNumber *hKey in _byHandle) {
    KidoIOSurfaceEntry *entry = _byHandle[hKey];
    NSNumber *owner = entry.holders[hKey];
    if (owner && owner.unsignedIntValue == clientId) n++;
  }
  return n;
}

- (nullable KidoIOSurfaceEntry *)exportTexture:(id<MTLTexture>)tex
                                        handle:(uint64_t)handle
                                      clientId:(uint32_t)clientId
                               bytesPerRowHint:(uint32_t)bprHint
                                         flags:(uint32_t)flags
                                   errorStatus:(int32_t *_Nullable)statusOut {
  if (!tex || handle == 0) {
    if (statusOut) *statusOut = KMTL_ERR_INVALID_HANDLE;
    return nil;
  }

  os_unfair_lock_lock(&_lock);

  /* Reuse existing entry if this handle or underlying host texture is already exported. */
  KidoIOSurfaceEntry *existing = _byHandle[@(handle)];
  if (!existing) {
    NSValue *texKey = [NSValue valueWithPointer:(__bridge const void *)tex];
    existing = _byTexPtr[texKey];
  }
  if (existing) {
    if (!existing.holders[@(handle)] && _maxPerClient > 0 &&
        [self countForClientLocked:clientId] >= _maxPerClient) {
      os_unfair_lock_unlock(&_lock);
      if (statusOut) *statusOut = KMTL_ERR_NOMEM;
      return nil;
    }
    existing.holders[@(handle)] = @(clientId);
    _byHandle[@(handle)] = existing;
    os_unfair_lock_unlock(&_lock);
    if (statusOut) *statusOut = KMTL_OK;
    return existing;
  }

  if ((_maxGlobal > 0 && _byToken.count >= _maxGlobal) ||
      (_maxPerClient > 0 && [self countForClientLocked:clientId] >= _maxPerClient)) {
    os_unfair_lock_unlock(&_lock);
    if (statusOut) *statusOut = KMTL_ERR_NOMEM;
    return nil;
  }

  uint8_t tok[KMTL_IOSURFACE_TOKEN_LEN];
  NSData *tokData = nil;
  for (uint32_t attempt = 0; attempt < KMTL_TOKEN_MAX_TRIES; attempt++) {
    arc4random_buf(tok, sizeof(tok));
    if (kmtl_token_is_zero(tok)) continue;
    NSData *cand = [NSData dataWithBytes:tok length:sizeof(tok)];
    if (!_byToken[cand]) {
      tokData = cand;
      break;
    }
  }
  if (!tokData) {
    os_unfair_lock_unlock(&_lock);
    if (statusOut) *statusOut = KMTL_ERR_IO;
    return nil;
  }

  KidoIOSurfaceEntry *entry = [KidoIOSurfaceEntry new];
  entry.tokenData = tokData;
  entry.texture = tex;
  entry.width = (uint32_t)tex.width;
  entry.height = (uint32_t)tex.height;
  entry.pixelFormat = (uint32_t)tex.pixelFormat;
  entry.bytesPerRow = kmtl_compute_bpr(tex, bprHint);
  entry.textureType = (uint32_t)tex.textureType;
  entry.storageMode = (uint32_t)tex.storageMode;
  entry.usage = (uint32_t)tex.usage;
  entry.flags = flags;
  entry.holders[@(handle)] = @(clientId);

  NSValue *texKey = [NSValue valueWithPointer:(__bridge const void *)tex];
  _byToken[tokData] = entry;
  _byHandle[@(handle)] = entry;
  _byTexPtr[texKey] = entry;

  os_unfair_lock_unlock(&_lock);
  if (statusOut) *statusOut = KMTL_OK;
  return entry;
}

- (nullable KidoIOSurfaceEntry *)lookupToken:(const uint8_t *)token {
  if (!token || kmtl_token_is_zero(token)) return nil;
  NSData *key = [NSData dataWithBytes:token length:KMTL_IOSURFACE_TOKEN_LEN];
  os_unfair_lock_lock(&_lock);
  KidoIOSurfaceEntry *entry = _byToken[key];
  os_unfair_lock_unlock(&_lock);
  return entry;
}

- (nullable KidoIOSurfaceEntry *)entryForHandle:(uint64_t)handle {
  if (handle == 0) return nil;
  os_unfair_lock_lock(&_lock);
  KidoIOSurfaceEntry *entry = _byHandle[@(handle)];
  os_unfair_lock_unlock(&_lock);
  return entry;
}

- (void)attachHandle:(uint64_t)handle clientId:(uint32_t)clientId toEntry:(KidoIOSurfaceEntry *)entry {
  if (handle == 0 || !entry) return;
  os_unfair_lock_lock(&_lock);
  entry.holders[@(handle)] = @(clientId);
  _byHandle[@(handle)] = entry;
  os_unfair_lock_unlock(&_lock);
}

- (void)releaseHandleLocked:(uint64_t)handle {
  KidoIOSurfaceEntry *entry = _byHandle[@(handle)];
  if (!entry) return;
  [_byHandle removeObjectForKey:@(handle)];
  [entry.holders removeObjectForKey:@(handle)];
  if (entry.holders.count == 0) {
    if (entry.tokenData) {
      [_byToken removeObjectForKey:entry.tokenData];
    }
    if (entry.texture) {
      NSValue *texKey = [NSValue valueWithPointer:(__bridge const void *)entry.texture];
      if (_byTexPtr[texKey] == entry) {
        [_byTexPtr removeObjectForKey:texKey];
      }
      entry.texture = nil;
    }
  }
}

- (void)releaseHandle:(uint64_t)handle {
  if (handle == 0) return;
  os_unfair_lock_lock(&_lock);
  [self releaseHandleLocked:handle];
  os_unfair_lock_unlock(&_lock);
}

- (void)releaseClient:(uint32_t)clientId {
  os_unfair_lock_lock(&_lock);
  NSMutableArray<NSNumber *> *drop = [NSMutableArray array];
  for (NSNumber *hKey in _byHandle) {
    KidoIOSurfaceEntry *entry = _byHandle[hKey];
    NSNumber *owner = entry.holders[hKey];
    if (owner && owner.unsignedIntValue == clientId) {
      [drop addObject:hKey];
    }
  }
  for (NSNumber *hKey in drop) {
    [self releaseHandleLocked:hKey.unsignedLongLongValue];
  }
  os_unfair_lock_unlock(&_lock);
}

- (NSArray<KidoIOSurfaceEntry *> *)allEntries {
  os_unfair_lock_lock(&_lock);
  NSArray<KidoIOSurfaceEntry *> *arr = [_byToken allValues];
  os_unfair_lock_unlock(&_lock);
  return arr;
}

- (BOOL)restoreEntryWithToken:(const uint8_t *)token
                      texture:(id<MTLTexture>)tex
                  bytesPerRow:(uint32_t)bpr
                        flags:(uint32_t)flags
                      holders:(NSDictionary<NSNumber *, NSNumber *> *)holders {
  if (!token || kmtl_token_is_zero(token) || !tex || holders.count == 0) return NO;
  NSData *tokData = [NSData dataWithBytes:token length:KMTL_IOSURFACE_TOKEN_LEN];
  os_unfair_lock_lock(&_lock);
  if (_byToken[tokData] || (_maxGlobal > 0 && _byToken.count >= _maxGlobal)) {
    os_unfair_lock_unlock(&_lock);
    return NO;
  }
  KidoIOSurfaceEntry *entry = [KidoIOSurfaceEntry new];
  entry.tokenData = tokData;
  entry.texture = tex;
  entry.width = (uint32_t)tex.width;
  entry.height = (uint32_t)tex.height;
  entry.pixelFormat = (uint32_t)tex.pixelFormat;
  entry.bytesPerRow = bpr ? bpr : kmtl_compute_bpr(tex, 0);
  entry.textureType = (uint32_t)tex.textureType;
  entry.storageMode = (uint32_t)tex.storageMode;
  entry.usage = (uint32_t)tex.usage;
  entry.flags = flags;
  [entry.holders addEntriesFromDictionary:holders];

  NSValue *texKey = [NSValue valueWithPointer:(__bridge const void *)tex];
  _byToken[tokData] = entry;
  _byTexPtr[texKey] = entry;
  for (NSNumber *hKey in holders) {
    _byHandle[hKey] = entry;
  }
  os_unfair_lock_unlock(&_lock);
  return YES;
}

- (void)removeAll {
  os_unfair_lock_lock(&_lock);
  [_byHandle removeAllObjects];
  [_byTexPtr removeAllObjects];
  [_byToken removeAllObjects];
  os_unfair_lock_unlock(&_lock);
}

@end

static bool kmtl_is_iosurface_opcode(uint32_t op) {
  return op == KMTL_OP_EXPORT_IOSURFACE || op == KMTL_OP_IMPORT_IOSURFACE;
}

API_AVAILABLE(macos(27.0))
@implementation KidoMetalDevice (IOSurface)

- (int32_t)exportIOSurfaceTextureHandle:(uint64_t)texHandle
                               clientId:(uint32_t)clientId
                                  flags:(uint32_t)flags
                        bytesPerRowHint:(uint32_t)bprHint
                                outInfo:(struct kmtl_iosurface_info *)outInfo {
  KidoMetalClientState *cs = self.clients[@(clientId)];
  if (!cs) return KMTL_ERR_PERM;
  if (cs.removed) return KMTL_ERR_DEV_REMOVED;
  const kmtl_hotplug_slot_t *hs = kmtl_hotplug_find_slot_const(&self->_hotplug, cs.slotId);
  if (!hs || !(hs->effective_features & KMTL_FEAT_IOSURFACE)) return KMTL_ERR_UNSUPP;

  kmtl_handle_entry_t *e = kmtl_ht_find(&self->_gfx.textures, texHandle);
  if (!e || e->client_id != clientId || !e->obj) return KMTL_ERR_INVALID_HANDLE;
  if ((e->flags & KMTL_TEX_ENTRY_FLAG_SWAPCHAIN) != 0) return KMTL_ERR_PERM;

  id<MTLTexture> tex = (__bridge id<MTLTexture>)e->obj;
  if (tex.storageMode == MTLStorageModeMemoryless) return KMTL_ERR_INVAL;

  int32_t st = KMTL_OK;
  KidoIOSurfaceEntry *entry = [self.iosurfaceRegistry exportTexture:tex
                                                             handle:texHandle
                                                           clientId:clientId
                                                    bytesPerRowHint:bprHint
                                                              flags:flags
                                                        errorStatus:&st];
  if (!entry) return st != KMTL_OK ? st : KMTL_ERR_NOMEM;

  e->flags |= KMTL_TEX_FLAG_IOSURF;
  [entry fillInfo:outInfo];
  return KMTL_OK;
}

- (int32_t)importIOSurfaceToken:(const uint8_t *)token
                       clientId:(uint32_t)clientId
                  usageOverride:(uint32_t)usageOverride
                          flags:(uint32_t)flags
                      outHandle:(uint64_t *_Nullable)outHandle
                        outInfo:(struct kmtl_iosurface_info *_Nullable)outInfo {
  (void)usageOverride;
  (void)flags;
  KidoMetalClientState *cs = self.clients[@(clientId)];
  if (!cs) return KMTL_ERR_PERM;
  if (cs.removed) return KMTL_ERR_DEV_REMOVED;
  const kmtl_hotplug_slot_t *hs = kmtl_hotplug_find_slot_const(&self->_hotplug, cs.slotId);
  if (!hs || !(hs->effective_features & KMTL_FEAT_IOSURFACE)) return KMTL_ERR_UNSUPP;

  if (self.quotas.max_tex_client > 0 &&
      kmtl_ht_count_client(&self->_gfx.textures, clientId) >= self.quotas.max_tex_client) {
    return KMTL_ERR_NOMEM;
  }
  if (self.iosurfaceRegistry.maxPerClient > 0) {
    /* Enforce optional per-client IOSurface handle quota on import as well. */
    uint32_t curClient = 0;
    for (KidoIOSurfaceEntry *ent in [self.iosurfaceRegistry allEntries]) {
      for (NSNumber *hk in ent.holders) {
        if (ent.holders[hk].unsignedIntValue == clientId) curClient++;
      }
    }
    if (curClient >= self.iosurfaceRegistry.maxPerClient) {
      return KMTL_ERR_NOMEM;
    }
  }

  KidoIOSurfaceEntry *entry = [self.iosurfaceRegistry lookupToken:token];
  if (!entry || !entry.texture) return KMTL_ERR_INVALID_HANDLE;

  id<MTLTexture> tex = entry.texture;
  uint64_t newH = self.nextHandle++;
  kmtl_handle_entry_t te = {
    .handle = newH,
    .client_id = clientId,
    .flags = (uint32_t)tex.storageMode | KMTL_TEX_FLAG_IOSURF,
    .obj = (__bridge_retained void *)tex,
    .aux0 = ((uint64_t)tex.width & 0xFFFFFFFFULL) | (((uint64_t)tex.height & 0xFFFFFFFFULL) << 32),
    .aux1 = (uint64_t)tex.allocatedSize,
  };
  if (!kmtl_ht_insert(&self->_gfx.textures, te)) {
    CFRelease(te.obj);
    return KMTL_ERR_NOMEM;
  }

  /* Journal descriptor so checkpoint/restore preserves cross-process shared texture identity. */
  struct kmtl_texture_desc td = {0};
  td.texture_type = (uint32_t)tex.textureType;
  td.pixel_format = (uint32_t)tex.pixelFormat;
  td.width = (uint32_t)tex.width;
  td.height = (uint32_t)tex.height;
  td.depth = (uint32_t)tex.depth;
  td.mipmap_level_count = (uint32_t)tex.mipmapLevelCount;
  td.sample_count = (uint32_t)tex.sampleCount;
  td.array_length = (uint32_t)tex.arrayLength;
  td.storage_mode = (uint32_t)tex.storageMode;
  td.usage = (uint32_t)tex.usage;
  td.allow_gpu_optimized = tex.allowGPUOptimizedContents ? 1u : 0u;
  KidoMetalTexJournal *tj = [KidoMetalTexJournal new];
  tj.desc = td;
  self.textureJournals[@(newH)] = tj;

  [self.iosurfaceRegistry attachHandle:newH clientId:clientId toEntry:entry];
  if (outHandle) *outHandle = newH;
  if (outInfo) [entry fillInfo:outInfo];
  return KMTL_OK;
}

- (BOOL)handleIOSurfaceOpcode:(struct kmtl_req_hdr)req element:(VZVirtioQueueElement *)elem {
  if (!kmtl_is_iosurface_opcode(req.opcode)) return NO;

  if (req.opcode == KMTL_OP_EXPORT_IOSURFACE) {
    struct kmtl_iosurface_info info;
    memset(&info, 0, sizeof(info));
    int32_t st = [self exportIOSurfaceTextureHandle:req.handle
                                           clientId:req.client_id
                                              flags:(uint32_t)req.arg0
                                    bytesPerRowHint:(uint32_t)req.arg1
                                            outInfo:&info];
    if (st != KMTL_OK) {
      kmtl_reply_error_now(elem, st, @"export IOSurface failed");
      return YES;
    }
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    resp.handle = req.handle;
    resp.arg0 = ((uint64_t)info.width & 0xFFFFFFFFULL) | (((uint64_t)info.height & 0xFFFFFFFFULL) << 32);
    resp.arg1 = ((uint64_t)info.pixel_format & 0xFFFFFFFFULL) | (((uint64_t)info.bytes_per_row & 0xFFFFFFFFULL) << 32);
    uint32_t maxExtra = kmtl_max_extra_bytes(elem);
    if (maxExtra >= sizeof(info)) {
      kmtl_reply_elem_now(elem, resp, &info, (uint32_t)sizeof(info));
    } else {
      kmtl_reply_error_now(elem, KMTL_ERR_INVAL, @"output buffer too small for IOSurface info");
    }
    return YES;
  }

  /* KMTL_OP_IMPORT_IOSURFACE */
  if (elem.readBuffersAvailableByteCount != sizeof(struct kmtl_iosurface_import_req)) {
    kmtl_reply_error_now(elem, KMTL_ERR_INVAL, @"invalid import IOSurface request size");
    return YES;
  }
  NSError *err = nil;
  struct kmtl_iosurface_import_req ir;
  if (![elem readBytesIntoBuffer:&ir exactLength:sizeof(ir) error:&err]) {
    kmtl_reply_error_now(elem, KMTL_ERR_IO, err.localizedDescription);
    return YES;
  }

  uint64_t newH = 0;
  struct kmtl_iosurface_info info;
  memset(&info, 0, sizeof(info));
  int32_t st = [self importIOSurfaceToken:ir.token
                                 clientId:req.client_id
                            usageOverride:ir.usage_override
                                    flags:ir.flags
                                outHandle:&newH
                                  outInfo:&info];
  if (st != KMTL_OK) {
    kmtl_reply_error_now(elem, st, @"import IOSurface failed");
    return YES;
  }
  kmtl_handle_entry_t *te = kmtl_ht_find(&self->_gfx.textures, newH);
  id<MTLTexture> tex = (te && te->obj) ? (__bridge id<MTLTexture>)te->obj : nil;

  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  resp.handle = newH;
  resp.arg0 = tex ? (uint64_t)tex.allocatedSize : 0;
  resp.arg1 = tex ? (((uint64_t)tex.mipmapLevelCount & 0xFFFFFFFFULL) |
                     (((uint64_t)tex.sampleCount & 0xFFFFFFFFULL) << 32))
                  : 0;
  uint32_t maxExtra = kmtl_max_extra_bytes(elem);
  if (maxExtra >= sizeof(info)) {
    kmtl_reply_elem_now(elem, resp, &info, (uint32_t)sizeof(info));
  } else {
    kmtl_reply_elem_now(elem, resp, NULL, 0);
  }
  return YES;
}

@end

#endif
