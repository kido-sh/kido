// kido-vmm runs one kido container VM under Virtualization.framework, with public API only.
// It exits when the guest powers off. SIGTERM or SIGINT stops the VM at once; SIGUSR1 pauses it and
// SIGUSR2 resumes it (--state-file then reads "paused" or "running").
// --forward tcp:HOSTIP:HOSTPORT:GUESTIP:GUESTPORT stands in for QEMU's hostfwd: VZ's NAT has no
// port forwarding, so the helper proxies each TCP connection, or each UDP client with udp:, to the
// guest's address.
// --network FILE attaches the VM to a vmnet network (macOS 26+) that `kido-vmm hold-network` owns.
// --notify-fd N with --watch DIR ... writes a record for each FSEvents event under the DIRs to the
// pipe at descriptor N, for kido's notify relay (notify.h).
#import <AppKit/AppKit.h>
#import <CoreServices/CoreServices.h>
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#import <Virtualization/Virtualization.h>
#import <vmnet/vmnet.h>
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <math.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/un.h>
#include <unistd.h>
#include <xpc/xpc.h>

#include "kmtl_surface.h"
#include "metal.h"
#include "metal_checkpoint.h"
#include "metal_display.h"
#include "nat_proxy.h"
#include "notify.h"
#define KIDO_PORT_RELAY_IMPL
#include "port_relay.h"

#if defined(__MAC_27_0)
@class KidoVirtioNet;
API_AVAILABLE(macos(27.0))
static KidoMetalDevice *gMetalDevice;
API_AVAILABLE(macos(27.0))
static KidoMetalDisplay *gMetalDisplay;
API_AVAILABLE(macos(27.0))
static KidoVirtioNet *gVirtioNet;
#endif

static void shutdownVirtioNet(void);

static void shutdownMetal(void) {
#if defined(__MAC_27_0)
  if (@available(macOS 27.0, *)) {
    [gMetalDevice shutdown];
    gMetalDevice = nil;
    gMetalDisplay = nil;
  }
#endif
}

static NSDate *gStarted;
static NSString *gStateFile;
static NSString *gControlSockPath;
static int gControlListenFD = -1;
static dispatch_source_t gControlSource;
static dispatch_queue_t gControlIOQueue;
static atomic_long gLogLeft = 8 << 20;
static atomic_bool gLogFull;

static interface_ref gNatIface;
static dispatch_queue_t gNatQueue;
static dispatch_source_t gNatGuestSource;
static int gNatProxyFD = -1;
static kido_nat_state gNatState;
static NSMutableArray<NSValue *> *gActiveRelays;

static void stopVmnetInterface(interface_ref iface) {
  if (!iface) return;
  vmnet_interface_set_event_callback(iface, 0, NULL, NULL);
  dispatch_queue_t sq = dispatch_queue_create("kido-vmm.vmnet-stop", DISPATCH_QUEUE_SERIAL);
  dispatch_semaphore_t sem = dispatch_semaphore_create(0);
  vmnet_return_t rc = vmnet_stop_interface(iface, sq, ^(vmnet_return_t status) {
    (void)status;
    dispatch_semaphore_signal(sem);
  });
  if (rc == VMNET_SUCCESS) {
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 1 * NSEC_PER_SEC));
  }
}

static void cleanupRuntime(void) {
  shutdownMetal();
  shutdownVirtioNet();
  if (gActiveRelays) {
    for (NSValue *rv in gActiveRelays) {
      kido_port_relay_t *r = (kido_port_relay_t *)rv.pointerValue;
      if (r) {
        kido_relay_stop(r);
        if (r->fd >= 0) {
          close(r->fd);
          r->fd = -1;
        }
        free(r);
      }
    }
    [gActiveRelays removeAllObjects];
    gActiveRelays = nil;
  }
  if (gControlSource) {
    dispatch_source_cancel(gControlSource);
    gControlSource = nil;
  }
  if (gControlListenFD >= 0) {
    close(gControlListenFD);
    gControlListenFD = -1;
  }
  if (gControlSockPath) {
    unlink(gControlSockPath.fileSystemRepresentation);
    gControlSockPath = nil;
  }
  if (gNatGuestSource) {
    dispatch_source_cancel(gNatGuestSource);
    gNatGuestSource = nil;
  }
  if (gNatProxyFD >= 0) {
    close(gNatProxyFD);
    gNatProxyFD = -1;
  }
  if (gNatIface) {
    interface_ref iface = gNatIface;
    gNatIface = NULL;
    stopVmnetInterface(iface);
  }
}

static void logf_(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void vlogf_(const char *fmt, va_list ap) {
  if (atomic_load(&gLogFull)) return;
  char buf[1024];
  int n = vsnprintf(buf, sizeof(buf), fmt, ap);
  long cost = (n < 0 ? 0 : MIN(n, (int)sizeof(buf))) + 24;
  if (atomic_fetch_sub(&gLogLeft, cost) < cost) {
    if (!atomic_exchange(&gLogFull, true)) fprintf(stderr, "kido-vmm: log limit reached\n");
    return;
  }
  fprintf(stderr, "kido-vmm %7.3f: %s\n", -gStarted.timeIntervalSinceNow, buf);
}
static void logf_(const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vlogf_(fmt, ap);
  va_end(ap);
}
void kido_vmm_logf(const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vlogf_(fmt, ap);
  va_end(ap);
}

static const char *stateName(VZVirtualMachineState s) {
  switch (s) {
  case VZVirtualMachineStateStopped: return "stopped";
  case VZVirtualMachineStateRunning: return "running";
  case VZVirtualMachineStatePaused: return "paused";
  case VZVirtualMachineStateError: return "error";
  case VZVirtualMachineStateStarting: return "starting";
  case VZVirtualMachineStatePausing: return "pausing";
  case VZVirtualMachineStateResuming: return "resuming";
  case VZVirtualMachineStateStopping: return "stopping";
  case VZVirtualMachineStateSaving: return "saving";
  case VZVirtualMachineStateRestoring: return "restoring";
  }
  return "unknown";
}

static void writeState(VZVirtualMachineState s) {
  if (!gStateFile) return;
  char tmp[PATH_MAX], line[32];
  snprintf(tmp, sizeof(tmp), "%s.tmp", gStateFile.fileSystemRepresentation);
  int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
  if (fd < 0) return;
  int n = snprintf(line, sizeof(line), "%s\n", stateName(s));
  bool ok = write(fd, line, (size_t)n) == n;
  close(fd);
  if (ok) rename(tmp, gStateFile.fileSystemRepresentation);
}

// MARK: TCP & UDP forwarding (kqueue-driven, RLIMIT_NOFILE-scaled)

static void relayLog(const char *msg) {
  if (msg) logf_("%s", msg);
}

static int parseAddr(const char *ip, const char *port, struct sockaddr_in *sa) {
  char *end;
  long p = strtol(port, &end, 10);
  memset(sa, 0, sizeof(*sa));
  sa->sin_len = sizeof(*sa);
  sa->sin_family = AF_INET;
  sa->sin_port = htons((uint16_t)p);
  return *end == 0 && p > 0 && p < 65536 && inet_pton(AF_INET, ip, &sa->sin_addr) == 1 ? 0 : -1;
}

// parseForward reads tcp:HOSTIP:HOSTPORT:GUESTIP:GUESTPORT, or the same with udp.
static kido_port_relay_t *parseForward(const char *spec) {
  char *dup = strdup(spec), *parts[5], *save = NULL;
  int n = 0;
  for (char *tok = strtok_r(dup, ":", &save); tok && n < 5; tok = strtok_r(NULL, ":", &save)) parts[n++] = tok;
  kido_port_relay_t *f = calloc(1, sizeof(*f));
  if (!f || n != 5 || strtok_r(NULL, ":", &save) || (strcmp(parts[0], "tcp") != 0 && strcmp(parts[0], "udp") != 0) ||
      parseAddr(parts[1], parts[2], &f->host) != 0 || parseAddr(parts[3], parts[4], &f->guest) != 0) {
    free(f);
    f = NULL;
  } else {
    f->fd = -1;
    f->stop_pipe[0] = -1;
    f->stop_pipe[1] = -1;
    f->udp = strcmp(parts[0], "udp") == 0;
    f->bind_bridge = true;
    f->log_fn = relayLog;
  }
  free(dup);
  return f;
}

static int listenOn(kido_port_relay_t *f) {
  int one = 1;
  if (f->udp) {
    f->fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (f->fd < 0) return -1;
    fcntl(f->fd, F_SETFD, FD_CLOEXEC);
    fcntl(f->fd, F_SETFL, fcntl(f->fd, F_GETFL) | O_NONBLOCK);
    if (bind(f->fd, (struct sockaddr *)&f->host, sizeof(f->host)) != 0 || kido_relay_start(f) != 0) {
      int se = errno;
      close(f->fd);
      f->fd = -1;
      errno = se;
      return -1;
    }
    return 0;
  }
  f->fd = socket(AF_INET, SOCK_STREAM, 0);
  if (f->fd < 0) return -1;
  setsockopt(f->fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  fcntl(f->fd, F_SETFD, FD_CLOEXEC);
  if (bind(f->fd, (struct sockaddr *)&f->host, sizeof(f->host)) != 0 || listen(f->fd, SOMAXCONN) != 0 ||
      kido_relay_start(f) != 0) {
    int se = errno;
    close(f->fd);
    f->fd = -1;
    errno = se;
    return -1;
  }
  return 0;
}

static bool parseU64Arg(const char *s, uint64_t *out) {
  if (!s || *s < '0' || *s > '9') return false;
  char *end = NULL;
  errno = 0;
  unsigned long long v = strtoull(s, &end, 10);
  if (errno != 0 || !end || end == s || *end != '\0') return false;
  *out = (uint64_t)v;
  return true;
}

static bool parseU32Arg(const char *s, uint32_t *out) {
  uint64_t v = 0;
  if (!parseU64Arg(s, &v) || v > UINT32_MAX) return false;
  *out = (uint32_t)v;
  return true;
}

static bool parseDoubleArg(const char *s, double *out) {
  if (!s || *s == '\0' || *s == '-' || *s == '+' || isspace((unsigned char)*s)) return false;
  char *end = NULL;
  errno = 0;
  double v = strtod(s, &end);
  if (errno != 0 || !end || end == s || *end != '\0' || !isfinite(v) || v < 0.0) return false;
  *out = v;
  return true;
}

static uint64_t probeMaxGPUMemoryMB(void) {
  uint64_t hostBytes = 0;
  size_t sz = sizeof(hostBytes);
  if (sysctlbyname("hw.memsize", &hostBytes, &sz, NULL, 0) != 0) {
    hostBytes = 0;
  }
  uint64_t recBytes = 0;
  id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
  if (dev) {
    recBytes = (uint64_t)dev.recommendedMaxWorkingSetSize;
  }
  uint64_t maxBytes = hostBytes > recBytes ? hostBytes : recBytes;
  uint64_t maxMB = maxBytes >> 20;
  if (maxMB < 64ULL) {
    maxMB = 131072ULL; /* fallback only if sysctl and Metal both unavailable */
  }
  return maxMB;
}

// MARK: console

// The console goes through a pipe to a thread that keeps FILE and FILE.1 at most consoleMax bytes
// each, so a guest that writes forever cannot fill the host disk.
typedef struct {
  int in;
  char path[PATH_MAX];
  long long max;
} console_t;

static void *consoleLoop(void *arg) {
  console_t *c = arg;
  char buf[16384], old[PATH_MAX + 2];
  snprintf(old, sizeof(old), "%s.1", c->path);
  int out = open(c->path, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0600);
  long long size = out >= 0 ? lseek(out, 0, SEEK_END) : 0;
  for (;;) {
    ssize_t n = read(c->in, buf, sizeof(buf));
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) break;
    if (size + n > c->max) {
      if (out >= 0) close(out);
      rename(c->path, old);
      out = open(c->path, O_WRONLY | O_APPEND | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
      size = 0;
    }
    if (out >= 0 && write(out, buf, (size_t)n) == n) size += n;
  }
  return NULL;
}

// MARK: vmnet networks

// A vmnet network lives only as long as the process that created it: when that process exits, every
// VM attached to it loses the network, and a VM process that loads it afterwards gets none. So
// `kido-vmm hold-network` creates the network, writes its serialization to a file for the VM
// processes (one data value, rebuilt with xpc_dictionary_set_data) and exits once no VM process holds
// a shared flock on the users file.
static const char *const serializationKey = "networkSerialization";
static char gHeldPath[PATH_MAX];
static struct stat gHeld;

static void usage(void) __attribute__((noreturn));

// parseSubnet reads A.B.C.D/N (N from 16 to 29) into the host's address, the subnet's first (vmnet
// takes the host address, not the network's), and the mask.
static bool parseSubnet(const char *s, struct in_addr *host, struct in_addr *mask) {
  char addr[INET_ADDRSTRLEN], *end;
  const char *slash = strchr(s, '/');
  if (!slash || (size_t)(slash - s) >= sizeof(addr)) return false;
  memcpy(addr, s, (size_t)(slash - s));
  addr[slash - s] = 0;
  long bits = strtol(slash + 1, &end, 10);
  struct in_addr net;
  if (*end || bits < 16 || bits > 29 || inet_pton(AF_INET, addr, &net) != 1) return false;
  mask->s_addr = htonl(~0u << (32 - bits));
  if (net.s_addr & ~mask->s_addr) return false;
  host->s_addr = htonl(ntohl(net.s_addr) + 1);
  return true;
}

// unlinkHeld removes the serialization file unless a later holder has replaced it.
static void unlinkHeld(void) {
  struct stat st;
  if (stat(gHeldPath, &st) == 0 && st.st_dev == gHeld.st_dev && st.st_ino == gHeld.st_ino) unlink(gHeldPath);
}

static void holderExit(int sig) {
  unlinkHeld();
  _exit(0);
}

// exitBusy says vmnet refused the subnet: kido waits until macOS can have released it and retries.
enum { exitBusy = 75 };

// report ends the holder's report to kido: "ok", "busy MSG" or "err MSG".
static int report(FILE *r, int status, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
static int report(FILE *r, int status, const char *fmt, ...) {
  char msg[512];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(msg, sizeof(msg), fmt, ap);
  va_end(ap);
  if (status) logf_("%s", msg);
  if (r) {
    fprintf(r, "%s%s\n", status == 0 ? "" : status == exitBusy ? "busy " : "err ", msg);
    fclose(r);
  }
  return status;
}

API_AVAILABLE(macos(26.0))
static int holdNetwork(const char *subnet, bool hostOnly, const char *path, const char *users, FILE *r) {
  struct in_addr host, mask;
  if (!parseSubnet(subnet, &host, &mask)) return report(r, 2, "bad subnet %s: want A.B.C.D/16 to /29", subnet);
  vmnet_return_t st = 0;
  vmnet_network_configuration_ref config =
      vmnet_network_configuration_create(hostOnly ? VMNET_HOST_MODE : VMNET_SHARED_MODE, &st);
  if (!config) return report(r, 1, "vmnet configuration: status %u", st);
  if ((st = vmnet_network_configuration_set_ipv4_subnet(config, &host, &mask)) != VMNET_SUCCESS)
    return report(r, 1, "vmnet subnet %s: status %u", subnet, st);
  vmnet_network_configuration_disable_dhcp(config);
  if (hostOnly) vmnet_network_configuration_disable_dns_proxy(config);
  // A previous holder that has just exited may still be releasing the subnet, so retry briefly.
  // One killed while VMs were attached leaves it reserved until InternetSharing exits, a minute
  // after its last client. This process would be such a client, so kido waits for that, not it.
  vmnet_network_ref network = NULL;
  for (int i = 0; i < 5 && !(network = vmnet_network_create(config, &st)); i++) usleep(500000);
  if (!network)
    return report(r, st == VMNET_FAILURE || st == VMNET_SHARING_SERVICE_BUSY ? exitBusy : 1, "vmnet refused %s (status %u)",
                  subnet, st);
  xpc_object_t x = vmnet_network_copy_serialization(network, &st);
  size_t len = 0;
  const void *bytes = x && xpc_dictionary_get_count(x) == 1 ? xpc_dictionary_get_data(x, serializationKey, &len) : NULL;
  if (!bytes) return report(r, 1, "unknown vmnet serialization format (status %u)", st);
  char tmp[PATH_MAX];
  snprintf(tmp, sizeof(tmp), "%s.tmp", path);
  int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
  bool ok = fd >= 0 && write(fd, bytes, len) == (ssize_t)len;
  if (fd >= 0) close(fd);
  if (!ok || rename(tmp, path) != 0 || stat(path, &gHeld) != 0) return report(r, 1, "write %s: %s", path, strerror(errno));
  strlcpy(gHeldPath, path, sizeof(gHeldPath));
  signal(SIGTERM, holderExit);
  signal(SIGINT, holderExit);
  int lock = open(users, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
  if (lock < 0) {
    unlinkHeld();
    return report(r, 1, "open %s: %s", users, strerror(errno));
  }
  logf_("holding %s%s", subnet, hostOnly ? " (host-only)" : "");
  report(r, 0, "ok");
  // Every VM process holds a shared lock; give the last one time to detach before the network goes.
  for (;;) {
    if (flock(lock, LOCK_EX) != 0) {
      if (errno == EINTR) continue;
      break;
    }
    flock(lock, LOCK_UN);
    sleep(2);
    if (flock(lock, LOCK_EX | LOCK_NB) == 0) break;
  }
  unlinkHeld();
  CFRelease(network);
  logf_("no VM uses the network any more");
  return 0;
}

static int holdNetworkMain(int argc, const char **argv) {
  const char *subnet = NULL, *path = NULL, *users = NULL;
  bool hostOnly = false;
  for (int i = 0; i < argc; i++) {
    if (!strcmp(argv[i], "--host-only")) hostOnly = true;
    else if (i + 1 < argc && !strcmp(argv[i], "--subnet")) subnet = argv[++i];
    else if (i + 1 < argc && !strcmp(argv[i], "--network")) path = argv[++i];
    else if (i + 1 < argc && !strcmp(argv[i], "--users")) users = argv[++i];
    else usage();
  }
  if (!subnet || !path || !users || strlen(path) >= sizeof(gHeldPath)) usage();
  FILE *r = fcntl(3, F_GETFD) != -1 ? fdopen(3, "w") : NULL;
  if (@available(macOS 26, *)) return holdNetwork(subnet, hostOnly, path, users, r);
  return report(r, 2, "vmnet networks need macOS 26 or later");
}

API_AVAILABLE(macos(26.0))
static vmnet_network_ref loadVmnetNetwork(NSString *path) {
  NSError *error = nil;
  NSData *d = [NSData dataWithContentsOfFile:path options:0 error:&error];
  if (!d) {
    fprintf(stderr, "kido-vmm: network %s: %s\n", path.UTF8String, error.localizedDescription.UTF8String);
    return NULL;
  }
  xpc_object_t dict = xpc_dictionary_create(NULL, NULL, 0);
  xpc_dictionary_set_data(dict, serializationKey, d.bytes, d.length);
  vmnet_return_t st = 0;
  vmnet_network_ref network = vmnet_network_create_with_serialization(dict, &st);
  if (!network) {
    fprintf(stderr, "kido-vmm: network %s: vmnet status %u\n", path.UTF8String, st);
    return NULL;
  }
  return network;
}

API_AVAILABLE(macos(26.0))
static VZNetworkDeviceAttachment *vmnetAttachment(NSString *path) {
  vmnet_network_ref network = loadVmnetNetwork(path);
  if (!network) return nil;
  return [[VZVmnetNetworkDeviceAttachment alloc] initWithNetwork:network];
}

// MARK: 1:1 vmnet NAT proxy for forked VMs

// parseNetProxy reads ORIG_IP:ORIG_GW:ORIG_MASK:EXT_IP:EXT_GW.
static bool parseNetProxy(const char *spec, kido_nat_state *out) {
  char *dup = strdup(spec);
  if (!dup) return false;
  char *parts[5], *save = NULL;
  int n = 0;
  for (char *tok = strtok_r(dup, ":", &save); tok && n < 5; tok = strtok_r(NULL, ":", &save)) parts[n++] = tok;
  struct in_addr a[5];
  bool ok = (n == 5 && !strtok_r(NULL, ":", &save));
  for (int i = 0; ok && i < 5; i++) {
    if (inet_pton(AF_INET, parts[i], &a[i]) != 1) ok = false;
  }
  if (ok) {
    out->orig_ip = a[0].s_addr;
    out->orig_gw = a[1].s_addr;
    out->orig_mask = a[2].s_addr;
    out->ext_ip = a[3].s_addr;
    out->ext_gw = a[4].s_addr;
  }
  free(dup);
  return ok;
}

static VZNetworkDeviceAttachment *startNatProxyAttachment(const kido_nat_state *cfg, NSString *networkPath) {
  int sv[2] = {-1, -1};
  if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0) {
    fprintf(stderr, "kido-vmm: net-proxy socketpair: %s\n", strerror(errno));
    return nil;
  }
  int snd = 1 << 20, rcv = 4 << 20;
  for (int i = 0; i < 2; i++) {
    fcntl(sv[i], F_SETFD, FD_CLOEXEC);
    setsockopt(sv[i], SOL_SOCKET, SO_SNDBUF, &snd, sizeof(snd));
    setsockopt(sv[i], SOL_SOCKET, SO_RCVBUF, &rcv, sizeof(rcv));
  }
  fcntl(sv[1], F_SETFL, fcntl(sv[1], F_GETFL) | O_NONBLOCK);

  gNatState = *cfg;
  gNatQueue = dispatch_queue_create("kido-vmm.nat", DISPATCH_QUEUE_SERIAL);
  dispatch_semaphore_t sem = dispatch_semaphore_create(0);
  __block vmnet_return_t startStatus = VMNET_FAILURE;
  __block size_t maxPkt = 1518;
  __block NSString *extMacStr = nil;

  xpc_object_t desc = xpc_dictionary_create(NULL, NULL, 0);
  xpc_dictionary_set_bool(desc, vmnet_allocate_mac_address_key, true);

  vmnet_start_interface_completion_handler_t doneBlock = ^(vmnet_return_t status, xpc_object_t params) {
    startStatus = status;
    if (status == VMNET_SUCCESS && params) {
      const char *m = xpc_dictionary_get_string(params, vmnet_mac_address_key);
      if (m) extMacStr = @(m);
      uint64_t mp = xpc_dictionary_get_uint64(params, vmnet_max_packet_size_key);
      if (mp >= 1514 && mp <= 65536) maxPkt = (size_t)mp;
    }
    dispatch_semaphore_signal(sem);
  };

  void *vnet = NULL;
  if (networkPath) {
    if (@available(macOS 26.0, *)) {
      vmnet_network_ref loaded = loadVmnetNetwork(networkPath);
      if (!loaded) {
        close(sv[0]);
        close(sv[1]);
        return nil;
      }
      vnet = loaded;
      gNatIface = vmnet_interface_start_with_network(loaded, desc, gNatQueue, doneBlock);
    } else {
      fprintf(stderr, "kido-vmm: --network with --net-proxy needs macOS 26 or later\n");
      close(sv[0]);
      close(sv[1]);
      return nil;
    }
  } else {
    xpc_dictionary_set_uint64(desc, vmnet_operation_mode_key, VMNET_SHARED_MODE);
    xpc_dictionary_set_bool(desc, vmnet_enable_isolation_key, true);
    gNatIface = vmnet_start_interface(desc, gNatQueue, doneBlock);
  }
  if (gNatIface) {
    dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
  }
  if (vnet) {
    CFRelease(vnet);
    vnet = NULL;
  }

  if (!gNatIface || startStatus != VMNET_SUCCESS || !extMacStr || !kido_parse_mac(extMacStr.UTF8String, gNatState.ext_mac)) {
    fprintf(stderr, "kido-vmm: net-proxy vmnet start failed (status %u, mac '%s')\n", startStatus,
            extMacStr ? extMacStr.UTF8String : "");
    interface_ref started = (gNatIface && startStatus == VMNET_SUCCESS) ? gNatIface : NULL;
    gNatIface = NULL;
    stopVmnetInterface(started);
    close(sv[0]);
    close(sv[1]);
    return nil;
  }

  gNatProxyFD = sv[1];
  const size_t bufCap = maxPkt < 2048 ? 2048 : maxPkt;

  // vmnet -> guest
  vmnet_interface_set_event_callback(gNatIface, VMNET_INTERFACE_PACKETS_AVAILABLE, gNatQueue,
      ^(interface_event_t mask, xpc_object_t event) {
        (void)mask;
        (void)event;
        if (!gNatIface || gNatProxyFD < 0) return;
        enum { batch = 32 };
        uint8_t storage[batch][2048];
        uint8_t *heapBuf = bufCap > sizeof(storage[0]) ? malloc(batch * bufCap) : NULL;
        struct iovec iovs[batch];
        struct vmpktdesc pkts[batch];
        for (;;) {
          int cnt = batch;
          for (int i = 0; i < batch; i++) {
            uint8_t *p = heapBuf ? (heapBuf + (size_t)i * bufCap) : storage[i];
            iovs[i].iov_base = p;
            iovs[i].iov_len = bufCap;
            pkts[i].vm_pkt_size = bufCap;
            pkts[i].vm_pkt_iov = &iovs[i];
            pkts[i].vm_pkt_iovcnt = 1;
            pkts[i].vm_flags = 0;
          }
          vmnet_return_t r = vmnet_read(gNatIface, pkts, &cnt);
          if (r != VMNET_SUCCESS || cnt <= 0) break;
          for (int i = 0; i < cnt; i++) {
            uint8_t *p = (uint8_t *)iovs[i].iov_base;
            bool learned = false;
            bool deliver = kido_nat_ext_to_guest(&gNatState, p, pkts[i].vm_pkt_size, &learned);
            if (learned) {
              uint8_t garp[42];
              size_t glen = kido_nat_build_gw_garp(&gNatState, garp);
              if (glen > 0) (void)send(gNatProxyFD, garp, glen, 0);
            }
            if (deliver) {
              (void)send(gNatProxyFD, p, pkts[i].vm_pkt_size, 0);
            }
          }
          if (cnt < batch) break;
        }
        free(heapBuf);
      });

  // guest -> vmnet
  gNatGuestSource = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, (uintptr_t)gNatProxyFD, 0, gNatQueue);
  dispatch_source_set_event_handler(gNatGuestSource, ^{
    if (!gNatIface || gNatProxyFD < 0) return;
    uint8_t stackBuf[2048];
    uint8_t *buf = bufCap > sizeof(stackBuf) ? malloc(bufCap) : stackBuf;
    if (!buf) return;
    for (;;) {
      ssize_t n = recv(gNatProxyFD, buf, bufCap, 0);
      if (n < 0) {
        if (errno == EINTR) continue;
        break;
      }
      if (n == 0) break;
      if (kido_nat_guest_to_ext(&gNatState, buf, (size_t)n)) {
        struct iovec iov = {.iov_base = buf, .iov_len = (size_t)n};
        struct vmpktdesc pkt = {.vm_pkt_size = (size_t)n, .vm_pkt_iov = &iov, .vm_pkt_iovcnt = 1, .vm_flags = 0};
        int cnt = 1;
        (void)vmnet_write(gNatIface, &pkt, &cnt);
      }
    }
    if (buf != stackBuf) free(buf);
  });
  dispatch_resume(gNatGuestSource);

  // Send an initial ARP probe so the bridge replies with its MAC immediately.
  dispatch_async(gNatQueue, ^{
    if (!gNatIface) return;
    uint8_t probe[42];
    size_t plen = kido_nat_build_arp_probe(&gNatState, probe);
    struct iovec iov = {.iov_base = probe, .iov_len = plen};
    struct vmpktdesc pkt = {.vm_pkt_size = plen, .vm_pkt_iov = &iov, .vm_pkt_iovcnt = 1, .vm_flags = 0};
    int cnt = 1;
    (void)vmnet_write(gNatIface, &pkt, &cnt);
  });

  logf_("nat-proxy vmnet ext_mac=%s max_pkt=%zu", extMacStr.UTF8String, maxPkt);
  return [[VZFileHandleNetworkDeviceAttachment alloc]
      initWithFileHandle:[[NSFileHandle alloc] initWithFileDescriptor:sv[0] closeOnDealloc:YES]];
}

#if defined(__MAC_27_0)
// Save/restore-capable VirtIO 1.0 network device built on VZCustomVirtioDevice (macOS 27+).
// Connects directly to vmnet with stateless 1:1 L2/L3 NAT (nat_proxy.h) so N simultaneous
// restored forks share one saved guest IP/MAC cleanly without colliding on vmnet.
enum {
  KIDO_VNET_HDR_LEN = 12,
  KIDO_VNET_STATE_MAGIC = 0x4b4e4554u, // "KNET"
  KIDO_VNET_F_MAC = 5u,
  KIDO_VNET_F_STATUS = 16u,
  KIDO_VNET_S_LINK_UP = 1u,
};

struct __attribute__((packed)) kido_vnet_cfg {
  uint8_t mac[6];
  uint16_t status;
};

API_AVAILABLE(macos(27.0))
@interface KidoVirtioNet : NSObject <VZCustomVirtioDeviceConfigurationDelegate, VZCustomVirtioDeviceDelegate> {
  kido_nat_state _nat;
  NSString *_networkPath;
  interface_ref _iface;
  size_t _maxPkt;
  BOOL _stopped;
}
@property (nonatomic, strong) dispatch_queue_t deviceQueue;
@property (nonatomic, weak, nullable) VZCustomVirtioDevice *device;
@property (nonatomic, strong, nullable) VZVirtioQueue *rxQueue;
@property (nonatomic, strong, nullable) VZVirtioQueue *txQueue;
@property (nonatomic, assign) BOOL driverOK;
@property (nonatomic, assign) BOOL running;
@end

API_AVAILABLE(macos(27.0))
@implementation KidoVirtioNet

- (instancetype)initWithNat:(const kido_nat_state *)cfg networkPath:(nullable NSString *)networkPath {
  self = [super init];
  if (self) {
    _nat = *cfg;
    _networkPath = [networkPath copy];
    _maxPkt = 1518;
    _deviceQueue = dispatch_queue_create("kido-vmm.vnet", DISPATCH_QUEUE_SERIAL);
  }
  return self;
}

- (BOOL)startVmnet {
  dispatch_semaphore_t sem = dispatch_semaphore_create(0);
  __block vmnet_return_t startStatus = VMNET_FAILURE;
  __block size_t maxPkt = 1518;
  __block NSString *extMacStr = nil;

  xpc_object_t desc = xpc_dictionary_create(NULL, NULL, 0);
  xpc_dictionary_set_bool(desc, vmnet_allocate_mac_address_key, true);

  vmnet_start_interface_completion_handler_t doneBlock = ^(vmnet_return_t status, xpc_object_t params) {
    startStatus = status;
    if (status == VMNET_SUCCESS && params) {
      const char *m = xpc_dictionary_get_string(params, vmnet_mac_address_key);
      if (m) extMacStr = @(m);
      uint64_t mp = xpc_dictionary_get_uint64(params, vmnet_max_packet_size_key);
      if (mp >= 1514 && mp <= 65536) maxPkt = (size_t)mp;
    }
    dispatch_semaphore_signal(sem);
  };

  void *vnet = NULL;
  if (_networkPath) {
    vmnet_network_ref loaded = loadVmnetNetwork(_networkPath);
    if (!loaded) return NO;
    vnet = loaded;
    _iface = vmnet_interface_start_with_network(loaded, desc, _deviceQueue, doneBlock);
  } else {
    xpc_dictionary_set_uint64(desc, vmnet_operation_mode_key, VMNET_SHARED_MODE);
    xpc_dictionary_set_bool(desc, vmnet_enable_isolation_key, true);
    _iface = vmnet_start_interface(desc, _deviceQueue, doneBlock);
  }
  if (_iface) {
    dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
  }
  if (vnet) {
    CFRelease(vnet);
    vnet = NULL;
  }

  if (!_iface || startStatus != VMNET_SUCCESS || !extMacStr ||
      !kido_parse_mac(extMacStr.UTF8String, _nat.ext_mac)) {
    fprintf(stderr, "kido-vmm: virtio-net vmnet start failed (status %u, mac '%s')\n", startStatus,
            extMacStr ? extMacStr.UTF8String : "");
    interface_ref started = (_iface && startStatus == VMNET_SUCCESS) ? _iface : NULL;
    _iface = NULL;
    stopVmnetInterface(started);
    return NO;
  }
  _maxPkt = maxPkt;

  __weak typeof(self) wself = self;
  vmnet_interface_set_event_callback(_iface, VMNET_INTERFACE_PACKETS_AVAILABLE, _deviceQueue,
      ^(interface_event_t mask, xpc_object_t event) {
        (void)mask;
        (void)event;
        [wself drainVmnetRx];
      });
  logf_("virtio-net vmnet ext_mac=%s max_pkt=%zu", extMacStr.UTF8String, _maxPkt);
  return YES;
}

- (void)sendArpProbe {
  if (!_iface || _stopped) return;
  uint8_t probe[42];
  size_t plen = kido_nat_build_arp_probe(&_nat, probe);
  struct iovec iov = {.iov_base = probe, .iov_len = plen};
  struct vmpktdesc pkt = {.vm_pkt_size = plen, .vm_pkt_iov = &iov, .vm_pkt_iovcnt = 1, .vm_flags = 0};
  int cnt = 1;
  (void)vmnet_write(_iface, &pkt, &cnt);
}

- (void)deliverFrameToGuest:(const uint8_t *)frame len:(size_t)len {
  if (!_running || !_driverOK || !_rxQueue || _stopped) return;
  VZVirtioQueueElement *elem = [_rxQueue nextElement];
  if (!elem) return;
  uint8_t hdr[KIDO_VNET_HDR_LEN];
  memset(hdr, 0, sizeof(hdr));
  if (elem.writeBuffersAvailableByteCount >= sizeof(hdr) + len) {
    NSError *err = nil;
    if ([elem writeBuffer:hdr exactLength:sizeof(hdr) error:&err]) {
      (void)[elem writeBuffer:(void *)frame exactLength:len error:&err];
    }
  }
  [elem returnToQueue];
}

- (void)drainVmnetRx {
  if (!_iface || !_running || !_driverOK || !_rxQueue || _stopped) return;
  enum { batch = 32 };
  const size_t bufCap = _maxPkt < 2048 ? 2048 : _maxPkt;
  uint8_t stackBuf[batch][2048];
  uint8_t *heapBuf = bufCap > sizeof(stackBuf[0]) ? malloc(batch * bufCap) : NULL;
  if (bufCap > sizeof(stackBuf[0]) && !heapBuf) return;
  struct iovec iovs[batch];
  struct vmpktdesc pkts[batch];
  for (;;) {
    int cnt = batch;
    for (int i = 0; i < batch; i++) {
      uint8_t *p = heapBuf ? (heapBuf + (size_t)i * bufCap) : stackBuf[i];
      iovs[i].iov_base = p;
      iovs[i].iov_len = bufCap;
      pkts[i].vm_pkt_size = bufCap;
      pkts[i].vm_pkt_iov = &iovs[i];
      pkts[i].vm_pkt_iovcnt = 1;
      pkts[i].vm_flags = 0;
    }
    vmnet_return_t r = vmnet_read(_iface, pkts, &cnt);
    if (r != VMNET_SUCCESS || cnt <= 0) break;
    for (int i = 0; i < cnt; i++) {
      uint8_t *p = (uint8_t *)iovs[i].iov_base;
      size_t plen = pkts[i].vm_pkt_size;
      if (plen > bufCap) continue;
      bool learned = false;
      bool deliver = kido_nat_ext_to_guest(&_nat, p, plen, &learned);
      if (learned) {
        uint8_t garp[42];
        size_t glen = kido_nat_build_gw_garp(&_nat, garp);
        if (glen > 0) [self deliverFrameToGuest:garp len:glen];
      }
      if (deliver) {
        [self deliverFrameToGuest:p len:plen];
      }
    }
    if (cnt < batch) break;
  }
  free(heapBuf);
}

- (void)shutdown {
  __block interface_ref iface = NULL;
  dispatch_sync(_deviceQueue, ^{
    if (self->_stopped) return;
    self->_stopped = YES;
    self.running = NO;
    self.driverOK = NO;
    self.rxQueue = nil;
    self.txQueue = nil;
    iface = self->_iface;
    self->_iface = NULL;
    if (iface) {
      vmnet_interface_set_event_callback(iface, 0, NULL, NULL);
    }
  });
  stopVmnetInterface(iface);
}

- (VZCustomVirtioDeviceConfiguration *)makeConfiguration {
  VZCustomVirtioDeviceConfiguration *cfg = [[VZCustomVirtioDeviceConfiguration alloc] init];
  cfg.deviceID = 1;         // VIRTIO_ID_NET (PCI 1af4:1041)
  cfg.PCIClassID = 0x02;    // Network controller
  cfg.PCISubclassID = 0x00; // Ethernet controller
  cfg.virtioQueueCount = 2; // 0 = RX, 1 = TX
  cfg.optionalFeatures.subset0 = (1u << KIDO_VNET_F_MAC) | (1u << KIDO_VNET_F_STATUS);
  struct kido_vnet_cfg nc;
  memcpy(nc.mac, _nat.orig_mac, 6);
  nc.status = KIDO_VNET_S_LINK_UP;
  cfg.deviceSpecificConfiguration = [[VZVirtioDeviceSpecificConfiguration alloc]
      initWithConfigurationData:[NSData dataWithBytes:&nc length:sizeof(nc)]];
  cfg.supportsSaveRestore = YES;
  cfg.provider = [[VZCustomVirtioDeviceDelegateProvider alloc] initWithDeviceQueue:_deviceQueue delegate:self];
  return cfg;
}

- (void)customVirtioConfiguration:(VZCustomVirtioDeviceConfiguration *)configuration
                  didCreateDevice:(VZCustomVirtioDevice *)device {
  self.device = device;
  device.delegate = self;
}

- (void)customVirtioDeviceDidAcceptDriverOk:(VZCustomVirtioDevice *)device {
  self.rxQueue = [device queueAtIndex:0];
  self.txQueue = [device queueAtIndex:1];
  self.driverOK = (self.rxQueue != nil && self.txQueue != nil);
  self.running = YES;
  [self sendArpProbe];
  [self drainVmnetRx];
}

- (void)customVirtioDevice:(VZCustomVirtioDevice *)device didReceiveNotificationForQueue:(VZVirtioQueue *)queue {
  if (_stopped) return;
  if (queue.queueIndex == 1) {
    const size_t maxTotal = KIDO_VNET_HDR_LEN + _maxPkt;
    uint8_t stackBuf[2048];
    uint8_t *buf = maxTotal > sizeof(stackBuf) ? malloc(maxTotal) : stackBuf;
    VZVirtioQueueElement *elem;
    while ((elem = [queue nextElement]) != nil) {
      NSUInteger total = elem.readBuffersByteCount;
      if (buf && total >= KIDO_VNET_HDR_LEN + 14 && total <= maxTotal) {
        NSError *err = nil;
        if ([elem readBytesIntoBuffer:buf exactLength:total error:&err]) {
          size_t flen = (size_t)(total - KIDO_VNET_HDR_LEN);
          if (_running && _iface && kido_nat_guest_to_ext(&_nat, buf + KIDO_VNET_HDR_LEN, flen)) {
            struct iovec iov = {.iov_base = buf + KIDO_VNET_HDR_LEN, .iov_len = flen};
            struct vmpktdesc pkt = {.vm_pkt_size = flen, .vm_pkt_iov = &iov, .vm_pkt_iovcnt = 1, .vm_flags = 0};
            int cnt = 1;
            (void)vmnet_write(_iface, &pkt, &cnt);
          }
        }
      }
      [elem returnToQueue];
    }
    if (buf != stackBuf) free(buf);
  } else if (queue.queueIndex == 0) {
    [self drainVmnetRx];
  }
}

- (void)customVirtioDeviceWillPause:(VZCustomVirtioDevice *)device {
  self.running = NO;
}

- (void)customVirtioDeviceWillResume:(VZCustomVirtioDevice *)device {
  self.rxQueue = [device queueAtIndex:0];
  self.txQueue = [device queueAtIndex:1];
  if (self.rxQueue && self.txQueue) self.driverOK = YES;
  self.running = YES;
  [self sendArpProbe];
  [self drainVmnetRx];
}

- (void)customVirtioDeviceWillStop:(VZCustomVirtioDevice *)device {
  self.running = NO;
  self.driverOK = NO;
  self.rxQueue = nil;
  self.txQueue = nil;
  interface_ref iface = _iface;
  _iface = NULL;
  if (iface) {
    stopVmnetInterface(iface);
  }
}

- (void)customVirtioDeviceWillReset:(VZCustomVirtioDevice *)device {
  self.driverOK = NO;
  self.rxQueue = nil;
  self.txQueue = nil;
}

- (nullable NSData *)customVirtioDeviceSaveStateForRestore:(VZCustomVirtioDevice *)device {
  uint32_t magic = KIDO_VNET_STATE_MAGIC;
  return [NSData dataWithBytes:&magic length:sizeof(magic)];
}

- (BOOL)customVirtioDeviceShouldRestore:(VZCustomVirtioDevice *)device saveState:(NSData *)saveState {
  if (saveState.length != sizeof(uint32_t)) return NO;
  uint32_t magic = 0;
  [saveState getBytes:&magic length:sizeof(magic)];
  if (magic != KIDO_VNET_STATE_MAGIC) return NO;
  self.rxQueue = [device queueAtIndex:0];
  self.txQueue = [device queueAtIndex:1];
  self.driverOK = (self.rxQueue != nil && self.txQueue != nil);
  return YES;
}

@end
#endif

static void shutdownVirtioNet(void) {
#if defined(__MAC_27_0)
  if (@available(macOS 27.0, *)) {
    [gVirtioNet shutdown];
    gVirtioNet = nil;
  }
#endif
}

// MARK: control socket

static void sendControlReply(int fd, const char *msg) {
  size_t len = strlen(msg);
  size_t off = 0;
  while (off < len) {
    ssize_t w = write(fd, msg + off, len - off);
    if (w < 0 && errno == EINTR) continue;
    if (w <= 0) break;
    off += (size_t)w;
  }
  close(fd);
}

static bool validSnapshotTargetPath(const char *path) {
  if (!path || path[0] != '/') return false;
  for (const char *p = path; *p; p++) {
    if (*p == '\r' || *p == '\n') return false;
    if (p[0] == '/' && p[1] == '.' && p[2] == '.' && (p[3] == '/' || p[3] == '\0')) return false;
  }
  return true;
}

static bool startControlSocket(NSString *path, VZVirtualMachine *vm, BOOL allowSnapshot) {
  const char *cpath = path.fileSystemRepresentation;
  struct sockaddr_un addr;
  memset(&addr, 0, sizeof(addr));
  if (strlen(cpath) >= sizeof(addr.sun_path)) {
    fprintf(stderr, "kido-vmm: --control-sock path too long: %s\n", cpath);
    return false;
  }
  struct stat st;
  if (lstat(cpath, &st) == 0) {
    if (S_ISSOCK(st.st_mode)) {
      unlink(cpath);
    } else {
      fprintf(stderr, "kido-vmm: --control-sock %s exists and is not a socket\n", cpath);
      return false;
    }
  }
  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0) {
    fprintf(stderr, "kido-vmm: control socket: %s\n", strerror(errno));
    return false;
  }
  fcntl(fd, F_SETFD, FD_CLOEXEC);
  fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
  addr.sun_family = AF_UNIX;
  strlcpy(addr.sun_path, cpath, sizeof(addr.sun_path));
  mode_t oldMask = umask(0177);
  int brc = bind(fd, (struct sockaddr *)&addr, sizeof(addr));
  int savedErrno = errno;
  umask(oldMask);
  if (brc != 0) {
    fprintf(stderr, "kido-vmm: bind control socket %s: %s\n", cpath, strerror(savedErrno));
    close(fd);
    return false;
  }
  chmod(cpath, 0600);
  if (listen(fd, 16) != 0) {
    fprintf(stderr, "kido-vmm: listen control socket %s: %s\n", cpath, strerror(errno));
    close(fd);
    unlink(cpath);
    return false;
  }

  gControlListenFD = fd;
  gControlSockPath = [path copy];
  gControlIOQueue = dispatch_queue_create("kido-vmm.ctrl", DISPATCH_QUEUE_CONCURRENT);
  gControlSource = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, (uintptr_t)fd, 0, dispatch_get_main_queue());
  dispatch_source_set_event_handler(gControlSource, ^{
    for (;;) {
      int cfd = accept(gControlListenFD, NULL, NULL);
      if (cfd < 0) {
        if (errno == EINTR) continue;
        break;
      }
      fcntl(cfd, F_SETFD, FD_CLOEXEC);
      int cflags = fcntl(cfd, F_GETFL);
      if (cflags >= 0 && (cflags & O_NONBLOCK)) {
        fcntl(cfd, F_SETFL, cflags & ~O_NONBLOCK);
      }
      uid_t euid = 0;
      gid_t egid = 0;
      if (getpeereid(cfd, &euid, &egid) != 0 || euid != geteuid()) {
        close(cfd);
        continue;
      }
      struct timeval tv = {.tv_sec = 5, .tv_usec = 0};
      setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
      setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

      dispatch_async(gControlIOQueue, ^{
        char buf[4096];
        size_t len = 0;
        bool sawNewline = false;
        bool badByte = false;
        while (len + 1 < sizeof(buf)) {
          char ch = 0;
          ssize_t n = read(cfd, &ch, 1);
          if (n < 0 && errno == EINTR) continue;
          if (n <= 0) break;
          if (ch == '\0') {
            badByte = true;
            break;
          }
          if (ch == '\n') {
            sawNewline = true;
            break;
          }
          if (ch != '\r') buf[len++] = ch;
        }
        buf[len] = '\0';
        if (badByte) {
          sendControlReply(cfd, "ERR invalid command\n");
          return;
        }
        if (!sawNewline && len + 1 >= sizeof(buf)) {
          sendControlReply(cfd, "ERR command too long\n");
          return;
        }
        if (len == 0) {
          close(cfd);
          return;
        }
        NSString *cmd = [NSString stringWithUTF8String:buf];
        if (!cmd) {
          sendControlReply(cfd, "ERR invalid utf-8 command\n");
          return;
        }
        dispatch_async(dispatch_get_main_queue(), ^{
          if ([cmd isEqualToString:@"PAUSE"]) {
            if (vm.state == VZVirtualMachineStatePaused) {
              sendControlReply(cfd, "OK\n");
              return;
            }
            if (!vm.canPause) {
              char msg[128];
              snprintf(msg, sizeof(msg), "ERR cannot pause in state %s\n", stateName(vm.state));
              sendControlReply(cfd, msg);
              return;
            }
            [vm pauseWithCompletionHandler:^(NSError *err) {
              if (err) {
                char msg[512];
                snprintf(msg, sizeof(msg), "ERR pause: %s\n", err.localizedDescription.UTF8String);
                sendControlReply(cfd, msg);
              } else {
                sendControlReply(cfd, "OK\n");
              }
            }];
          } else if ([cmd isEqualToString:@"RESUME"]) {
            if (vm.state == VZVirtualMachineStateRunning) {
              sendControlReply(cfd, "OK\n");
              return;
            }
            if (!vm.canResume) {
              char msg[128];
              snprintf(msg, sizeof(msg), "ERR cannot resume in state %s\n", stateName(vm.state));
              sendControlReply(cfd, msg);
              return;
            }
            [vm resumeWithCompletionHandler:^(NSError *err) {
              if (err) {
                char msg[512];
                snprintf(msg, sizeof(msg), "ERR resume: %s\n", err.localizedDescription.UTF8String);
                sendControlReply(cfd, msg);
              } else {
                sendControlReply(cfd, "OK\n");
              }
            }];
          } else if ([cmd isEqualToString:@"STATUS"]) {
            char msg[64];
            snprintf(msg, sizeof(msg), "OK %s\n", stateName(vm.state));
            sendControlReply(cfd, msg);
          } else if ([cmd hasPrefix:@"SNAPSHOT "]) {
            if (!allowSnapshot) {
              sendControlReply(cfd, "ERR cannot snapshot VM with live virtio-fs shares\n");
              return;
            }
            if (vm.state != VZVirtualMachineStatePaused) {
              sendControlReply(cfd, "ERR VM must be paused before snapshot\n");
              return;
            }
            NSString *target = [cmd substringFromIndex:9];
            if (!validSnapshotTargetPath(target.UTF8String)) {
              sendControlReply(cfd, "ERR invalid snapshot path\n");
              return;
            }
            struct stat tst;
            if (lstat(target.fileSystemRepresentation, &tst) == 0) {
              sendControlReply(cfd, "ERR snapshot target already exists\n");
              return;
            }
            struct timeval snapTV = {.tv_sec = 60, .tv_usec = 0};
            setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &snapTV, sizeof(snapTV));
            if (@available(macOS 14.0, *)) {
              NSURL *url = [NSURL fileURLWithPath:target];
              void (^saveVMState)(NSString *_Nullable, NSString *_Nullable, void *_Nullable) =
                  ^(NSString *_Nullable metalStatePath, NSString *_Nullable metalShmPath, void *_Nullable rawStats) {
                    [vm saveMachineStateToURL:url completionHandler:^(NSError *err) {
                      void (^finishReply)(NSError *_Nullable) = ^(NSError *_Nullable remapErr) {
#if defined(__MAC_27_0)
                        if (rawStats) {
                          kmst_stats_t *st = (kmst_stats_t *)rawStats;
                          logf_("metal snapshot: quiesce=%.2fms shm=%.2fms blit=%.2fms ser=%.2fms unmap=%.2fms remap=%.2fms state=%lluB shm_written=%lluB",
                                (double)st->quiesce_ns / 1e6, (double)st->shm_write_ns / 1e6,
                                (double)st->blit_ns / 1e6, (double)st->serialize_ns / 1e6,
                                (double)st->unmap_ns / 1e6, (double)st->remap_ns / 1e6,
                                (unsigned long long)st->state_bytes,
                                (unsigned long long)st->shm_copied_bytes);
                          free(st);
                        }
#endif
                        if (err) {
                          if (metalStatePath) unlink(metalStatePath.fileSystemRepresentation);
                          if (metalShmPath) unlink(metalShmPath.fileSystemRepresentation);
                          char msg[512];
                          snprintf(msg, sizeof(msg), "ERR save state: %s\n", err.localizedDescription.UTF8String);
                          sendControlReply(cfd, msg);
                        } else if (remapErr) {
                          char msg[512];
                          snprintf(msg, sizeof(msg), "ERR metal remap: %s\n", remapErr.localizedDescription.UTF8String);
                          sendControlReply(cfd, msg);
                        } else {
                          int tfd = open(target.fileSystemRepresentation, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
                          if (tfd >= 0) {
                            fchmod(tfd, 0600);
                            close(tfd);
                          }
                          sendControlReply(cfd, "OK\n");
                        }
                      };
#if defined(__MAC_27_0)
                      if (@available(macOS 27.0, *)) {
                        if (gMetalDevice) {
                          [gMetalDevice finishSnapshotRemapWithStats:(kmst_stats_t *)rawStats
                                                          completion:^(NSError *_Nullable remapErr) {
                                                            finishReply(remapErr);
                                                          }];
                          return;
                        }
                      }
#endif
                      finishReply(nil);
                    }];
                  };
#if defined(__MAC_27_0)
              if (@available(macOS 27.0, *)) {
                if (gMetalDevice) {
                  NSString *snapDir = [target stringByDeletingLastPathComponent];
                  NSString *metalStatePath = [snapDir stringByAppendingPathComponent:@"metal-state.kmst"];
                  NSString *metalShmPath = [snapDir stringByAppendingPathComponent:@"metal-bar4.shm"];
                  kmst_stats_t *st = (kmst_stats_t *)calloc(1, sizeof(*st));
                  [gMetalDevice prepareSnapshotToStatePath:metalStatePath
                                                   shmPath:metalShmPath
                                                     stats:st
                                                completion:^(NSError *_Nullable mErr) {
                                                  if (mErr) {
                                                    free(st);
                                                    unlink(metalStatePath.fileSystemRepresentation);
                                                    unlink(metalShmPath.fileSystemRepresentation);
                                                    char msg[512];
                                                    snprintf(msg, sizeof(msg), "ERR metal snapshot: %s\n",
                                                             mErr.localizedDescription.UTF8String);
                                                    sendControlReply(cfd, msg);
                                                    return;
                                                  }
                                                  saveVMState(metalStatePath, metalShmPath, st);
                                                }];
                  return;
                }
              }
#endif
              saveVMState(nil, nil, NULL);
            } else {
              sendControlReply(cfd, "ERR VM state snapshot requires macOS 14 or later\n");
            }
          } else if ([cmd isEqualToString:@"GPU_LS"]) {
#if defined(__MAC_27_0)
            if (@available(macOS 27.0, *)) {
              if (!gMetalDevice) {
                sendControlReply(cfd, "OK []\n");
                return;
              }
              NSString *json = [gMetalDevice listDevicesJSON];
              NSString *reply = [NSString stringWithFormat:@"OK %@\n", json ?: @"[]"];
              sendControlReply(cfd, reply.UTF8String);
              return;
            }
#endif
            sendControlReply(cfd, "OK []\n");
          } else if ([cmd hasPrefix:@"GPU_ATTACH "]) {
#if defined(__MAC_27_0)
            if (@available(macOS 27.0, *)) {
              if (!gMetalDevice) {
                sendControlReply(cfd, "ERR VM does not have a virtio-metal hotplug device\n");
                return;
              }
              NSString *payload = [cmd substringFromIndex:11];
              NSData *pdata = [payload dataUsingEncoding:NSUTF8StringEncoding];
              NSDictionary *obj = pdata ? [NSJSONSerialization JSONObjectWithData:pdata options:0 error:nil] : nil;
              if (![obj isKindOfClass:[NSDictionary class]]) {
                sendControlReply(cfd, "ERR EINVAL: malformed GPU_ATTACH JSON\n");
                return;
              }
              NSString *spec = [obj[@"spec"] isKindOfClass:[NSString class]] ? obj[@"spec"] : @"local";
              uint64_t memMB = [obj[@"memory_mb"] isKindOfClass:[NSNumber class]] ? [obj[@"memory_mb"] unsignedLongLongValue] : 0;
              uint64_t leaseMs = [obj[@"lease_min_ms"] isKindOfClass:[NSNumber class]] ? [obj[@"lease_min_ms"] unsignedLongLongValue] : 5;
              BOOL hasSlot = [obj[@"slot_id"] isKindOfClass:[NSNumber class]];
              uint32_t slotId = hasSlot ? [obj[@"slot_id"] unsignedIntValue] : 0;
              kmtl_gpu_profile_t prof = {0};
              id rawMode = obj[@"mode"];
              if (rawMode && rawMode != [NSNull null]) {
                if (![rawMode isKindOfClass:[NSString class]] ||
                    !kmtl_profile_parse_mode(((NSString *)rawMode).UTF8String, &prof.mode)) {
                  sendControlReply(cfd, "ERR EINVAL: invalid GPU mode (expected auto, compute, or graphics)\n");
                  return;
                }
              }
              id rawMinMetal = obj[@"min_metal"];
              if (rawMinMetal && rawMinMetal != [NSNull null]) {
                BOOL ok = NO;
                if ([rawMinMetal isKindOfClass:[NSString class]]) {
                  ok = kmtl_profile_parse_metal(((NSString *)rawMinMetal).UTF8String, &prof.min_metal);
                } else if ([rawMinMetal isKindOfClass:[NSNumber class]] &&
                           CFGetTypeID((__bridge CFTypeRef)rawMinMetal) != CFBooleanGetTypeID()) {
                  long long n = [rawMinMetal longLongValue];
                  double d = [rawMinMetal doubleValue];
                  if (d == (double)n && (n == 0 || n == 2 || n == 3 || n == 4)) {
                    prof.min_metal = (uint32_t)n;
                    ok = YES;
                  }
                }
                if (!ok) {
                  sendControlReply(cfd, "ERR EINVAL: invalid min_metal (expected 2, 3, 4, metal2, metal3, or metal4)\n");
                  return;
                }
              }
              id rawMaxMetal = obj[@"max_metal"];
              if (rawMaxMetal && rawMaxMetal != [NSNull null]) {
                BOOL ok = NO;
                if ([rawMaxMetal isKindOfClass:[NSString class]]) {
                  ok = kmtl_profile_parse_metal(((NSString *)rawMaxMetal).UTF8String, &prof.max_metal);
                } else if ([rawMaxMetal isKindOfClass:[NSNumber class]] &&
                           CFGetTypeID((__bridge CFTypeRef)rawMaxMetal) != CFBooleanGetTypeID()) {
                  long long n = [rawMaxMetal longLongValue];
                  double d = [rawMaxMetal doubleValue];
                  if (d == (double)n && (n == 0 || n == 2 || n == 3 || n == 4)) {
                    prof.max_metal = (uint32_t)n;
                    ok = YES;
                  }
                }
                if (!ok) {
                  sendControlReply(cfd, "ERR EINVAL: invalid max_metal (expected 2, 3, 4, metal2, metal3, or metal4)\n");
                  return;
                }
              }
              id rawMinFam = obj[@"min_family"];
              if (rawMinFam && rawMinFam != [NSNull null]) {
                if (![rawMinFam isKindOfClass:[NSString class]] ||
                    !kmtl_profile_parse_family(((NSString *)rawMinFam).UTF8String, &prof.min_family)) {
                  sendControlReply(cfd, "ERR EINVAL: invalid min_family (expected apple1..apple10, common1..common3, or mac2)\n");
                  return;
                }
              }
              id rawMaxFam = obj[@"max_family"];
              if (rawMaxFam && rawMaxFam != [NSNull null]) {
                if (![rawMaxFam isKindOfClass:[NSString class]] ||
                    !kmtl_profile_parse_family(((NSString *)rawMaxFam).UTF8String, &prof.max_family)) {
                  sendControlReply(cfd, "ERR EINVAL: invalid max_family (expected apple1..apple10, common1..common3, or mac2)\n");
                  return;
                }
              }
              char profErr[256] = {0};
              if (!kmtl_profile_validate_config(&prof, profErr, sizeof(profErr))) {
                sendControlReply(cfd, [NSString stringWithFormat:@"ERR EINVAL: %s\n", profErr].UTF8String);
                return;
              }
              [gMetalDevice attachDeviceWithSpec:spec
                                        memoryMB:memMB
                                      leaseMinMs:leaseMs
                                 hasExplicitSlot:hasSlot
                                    explicitSlot:slotId
                                         profile:prof
                                      completion:^(NSString *okJSON, NSString *errMsg) {
                                        if (errMsg) {
                                          NSString *clean = [errMsg stringByReplacingOccurrencesOfString:@"\n" withString:@" "];
                                          sendControlReply(cfd, [NSString stringWithFormat:@"ERR %@\n", clean].UTF8String);
                                        } else {
                                          sendControlReply(cfd, [NSString stringWithFormat:@"OK %@\n", okJSON ?: @"{}"].UTF8String);
                                        }
                                      }];
              return;
            }
#endif
            sendControlReply(cfd, "ERR GPU hotplug requires macOS 27 or later\n");
          } else if ([cmd hasPrefix:@"GPU_DETACH "]) {
#if defined(__MAC_27_0)
            if (@available(macOS 27.0, *)) {
              if (!gMetalDevice) {
                sendControlReply(cfd, "ERR ENOENT: no GPU attached\n");
                return;
              }
              NSString *payload = [cmd substringFromIndex:11];
              NSData *pdata = [payload dataUsingEncoding:NSUTF8StringEncoding];
              NSDictionary *obj = pdata ? [NSJSONSerialization JSONObjectWithData:pdata options:0 error:nil] : nil;
              if (![obj isKindOfClass:[NSDictionary class]]) {
                sendControlReply(cfd, "ERR EINVAL: malformed GPU_DETACH JSON\n");
                return;
              }
              NSString *devSel = [obj[@"dev"] isKindOfClass:[NSString class]] ? obj[@"dev"] : @"0";
              uint64_t timeoutMs = [obj[@"timeout_ms"] isKindOfClass:[NSNumber class]] ? [obj[@"timeout_ms"] unsignedLongLongValue] : 5000;
              BOOL force = [obj[@"force"] isKindOfClass:[NSNumber class]] ? [obj[@"force"] boolValue] : NO;
              struct timeval tv = {.tv_sec = (long)(timeoutMs / 1000ULL) + 15, .tv_usec = 0};
              setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
              [gMetalDevice detachDeviceWithSelector:devSel
                                           timeoutMs:timeoutMs
                                               force:force
                                          completion:^(NSString *okJSON, NSString *errMsg) {
                                            if (errMsg) {
                                              NSString *clean = [errMsg stringByReplacingOccurrencesOfString:@"\n" withString:@" "];
                                              sendControlReply(cfd, [NSString stringWithFormat:@"ERR %@\n", clean].UTF8String);
                                            } else {
                                              sendControlReply(cfd, [NSString stringWithFormat:@"OK %@\n", okJSON ?: @"{}"].UTF8String);
                                            }
                                          }];
              return;
            }
#endif
            sendControlReply(cfd, "ERR GPU hotplug requires macOS 27 or later\n");
          } else {
            sendControlReply(cfd, "ERR unknown command\n");
          }
        });
      });
    }
  });
  dispatch_resume(gControlSource);
  return true;
}

// MARK: notifications

// Everything here runs on gNotifyQueue, never on the main queue that runs the VM and the signals.
// The write source owns the pipe and the queue: its cancel handler closes and frees them.
static dispatch_queue_t gNotifyQueue;
static notifyq *gNotify;
static dispatch_source_t gNotifyWrite;
static bool gNotifyArmed, gNotifyStopping;
static FSEventStreamRef gNotifyStream;
static char gNotifyPath[NOTIFY_MAX_PATH];

enum { notifyMaxPerCallback = 4096 };

// notifyStop never runs inside the stream's callback, which must return before the stream goes.
static void notifyStop(void) {
  if (gNotifyStream) {
    FSEventStreamStop(gNotifyStream);
    FSEventStreamInvalidate(gNotifyStream);
    FSEventStreamRelease(gNotifyStream);
    gNotifyStream = NULL;
  }
  if (gNotifyWrite) {
    dispatch_source_cancel(gNotifyWrite);
    if (!gNotifyArmed) dispatch_resume(gNotifyWrite);
    gNotifyWrite = NULL;
  }
}

static void notifyPump(void) {
  if (!gNotifyWrite || gNotifyStopping) return;
  int r = notifyq_drain(gNotify);
  if (r < 0) {
    logf_("notifications stopped: the relay is gone");
    gNotifyStopping = true;
    if (gNotifyArmed) {
      dispatch_suspend(gNotifyWrite);
      gNotifyArmed = false;
    }
    dispatch_async(gNotifyQueue, ^{
      notifyStop();
    });
  } else if (r == 1 && !gNotifyArmed) {
    dispatch_resume(gNotifyWrite);
    gNotifyArmed = true;
  } else if (r == 0 && gNotifyArmed) {
    dispatch_suspend(gNotifyWrite);
    gNotifyArmed = false;
  }
}

// notifyEvents queues each event's path as the file system gives it; anything it cannot take as it
// is becomes a flush, which costs the guest its cache, never a wrong answer.
static void notifyEvents(ConstFSEventStreamRef stream, void *info, size_t n, void *paths,
                         const FSEventStreamEventFlags flags[], const FSEventStreamEventId ids[]) {
  if (!gNotifyWrite || gNotifyStopping) return;
  CFTypeRef events = paths;
  if (n > notifyMaxPerCallback || !events || CFGetTypeID(events) != CFArrayGetTypeID() ||
      (size_t)CFArrayGetCount(events) < n) {
    notifyq_flush(gNotify);
  } else {
    for (size_t i = 0; i < n; i++) {
      CFTypeRef ev = CFArrayGetValueAtIndex(events, (CFIndex)i);
      bool dict = ev && CFGetTypeID(ev) == CFDictionaryGetTypeID();
      CFTypeRef path = dict ? CFDictionaryGetValue(ev, kFSEventStreamEventExtendedDataPathKey) : NULL;
      CFTypeRef idref = dict ? CFDictionaryGetValue(ev, kFSEventStreamEventExtendedFileIDKey) : NULL;
      SInt64 fileid = 0;
      if (idref && CFGetTypeID(idref) == CFNumberGetTypeID()) CFNumberGetValue(idref, kCFNumberSInt64Type, &fileid);
      // The bytes as stored, not the decomposed form CFStringGetFileSystemRepresentation gives: the guest
      // knows each name as the host's server stores it.
      CFIndex len = path && CFGetTypeID(path) == CFStringGetTypeID() ? CFStringGetLength(path) : -1, used = 0;
      if (len < 0 || CFStringGetBytes(path, CFRangeMake(0, len), kCFStringEncodingUTF8, 0, false, (UInt8 *)gNotifyPath,
                                      sizeof(gNotifyPath), &used) != len) {
        notifyq_flush(gNotify);
        continue;
      }
      notifyq_event(gNotify, (uint32_t)flags[i], (uint64_t)fileid, gNotifyPath, (size_t)used);
    }
  }
  notifyPump();
}

// notifyStart takes fd: on failure too, it is closed by the time this returns or soon after.
static bool notifyStart(int fd, NSArray<NSString *> *roots) {
  gNotifyQueue = dispatch_queue_create("kido-vmm.notify", DISPATCH_QUEUE_SERIAL);
  gNotify = fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 ? notifyq_new(fd, 1 << 20) : NULL;
  FSEventStreamContext ctx = {0};
  gNotifyStream = gNotify ? FSEventStreamCreate(NULL, notifyEvents, &ctx, (__bridge CFArrayRef)roots,
                                                kFSEventStreamEventIdSinceNow, 0.01,
                                                kFSEventStreamCreateFlagFileEvents | kFSEventStreamCreateFlagNoDefer |
                                                    kFSEventStreamCreateFlagUseCFTypes |
                                                    kFSEventStreamCreateFlagUseExtendedData |
                                                    kFSEventStreamCreateFlagWatchRoot)
                          : NULL;
  gNotifyWrite = gNotifyStream ? dispatch_source_create(DISPATCH_SOURCE_TYPE_WRITE, (uintptr_t)fd, 0, gNotifyQueue) : NULL;
  if (!gNotifyWrite) {
    if (gNotifyStream) FSEventStreamRelease(gNotifyStream);
    gNotifyStream = NULL;
    notifyq_free(gNotify);
    gNotify = NULL;
    close(fd);
    return false;
  }
  dispatch_source_set_event_handler(gNotifyWrite, ^{
    notifyPump();
  });
  dispatch_source_set_cancel_handler(gNotifyWrite, ^{
    notifyq_free(gNotify);
    gNotify = NULL;
    close(fd);
  });
  FSEventStreamSetDispatchQueue(gNotifyStream, gNotifyQueue);
  if (FSEventStreamStart(gNotifyStream)) return true;
  dispatch_async(gNotifyQueue, ^{
    notifyStop();
  });
  return false;
}

// MARK: VM

@interface Watcher : NSObject <VZVirtualMachineDelegate>
@end

@implementation Watcher
- (void)guestDidStopVirtualMachine:(VZVirtualMachine *)vm {
  logf_("guest powered off");
  cleanupRuntime();
  writeState(VZVirtualMachineStateStopped);
  exit(0);
}
- (void)virtualMachine:(VZVirtualMachine *)vm didStopWithError:(NSError *)error {
  logf_("stopped with error: %s", error.localizedDescription.UTF8String);
  cleanupRuntime();
  writeState(VZVirtualMachineStateError);
  exit(3);
}
- (void)virtualMachine:(VZVirtualMachine *)vm
             networkDevice:(VZNetworkDevice *)networkDevice
    attachmentWasDisconnectedWithError:(NSError *)error {
  logf_("network attachment disconnected: %s", error.localizedDescription.UTF8String);
}
- (void)observeValueForKeyPath:(NSString *)keyPath ofObject:(id)object change:(NSDictionary *)change context:(void *)context {
  VZVirtualMachineState s = ((VZVirtualMachine *)object).state;
  logf_("state %s", stateName(s));
  writeState(s);
}
@end

static void printUsage(FILE *out) {
  fprintf(out, "usage: kido-vmm --kernel IMAGE --initrd CPIO --disk RAW [--cmdline-file FILE | --restore-state FILE]\n"
               "               [--cpus N] [--memory MB] [--mac MAC] [--machine-id FILE] [--control-sock PATH]\n"
               "               [--console FILE [--console-max BYTES]] [--state-file FILE] [--disk-sync full|fsync|none]\n"
               "               [--network FILE] [--net-proxy ORIG_IP:ORIG_GW:ORIG_MASK:EXT_IP:EXT_GW] [--net-egress SPEC]\n"
               "               [--forward tcp|udp:HOSTIP:HOSTPORT:GUESTIP:GUESTPORT ...]\n"
               "               [--extra-disk RAW ...] [--extra-disk-ro RAW ...]\n"
               "               [--share NAME=DIR ...] [--share-ro NAME=DIR ...] [--notify-fd N --watch DIR ...]\n"
               "               [--gpu] [--gpu-memory MB] [--gpu-trace FILE] [--gpu-drain-timeout MS]\n"
               "               [--gpu-max-inflight-per-queue N] [--gpu-max-inflight-global N] [--gpu-max-clients N]\n"
               "               [--gpu-max-slots N] [--gpu-hotplug-rate R] [--gpu-hotplug-burst B]\n"
               "               [--gpu-checkpoint FILE] [--gpu-shm FILE] [--gpu-cache-dir DIR] [--gpu-base-archive PATH]\n"
               "               [--gpu-mode auto|compute|graphics] [--gpu-min-metal 2|3|4] [--gpu-max-metal 2|3|4]\n"
               "               [--gpu-min-family FAMILY] [--gpu-max-family FAMILY]\n"
               "               [--display|--display-headless [--display-size WxH] [--display-scale 1|2] [--display-refresh 60|120] [--display-title TEXT] [--display-capture PATH]]\n"
               "       kido-vmm hold-network --subnet A.B.C.D/N [--host-only] --network FILE --users FILE\n");
}

static void usage(void) {
  printUsage(stderr);
  exit(2);
}

static void hardStop(VZVirtualMachine *vm, const char *why) {
  logf_("%s: stopping (state %s)", why, stateName(vm.state));
  if (!vm.canStop) {
    cleanupRuntime();
    exit(0);
  }
  [vm stopWithCompletionHandler:^(NSError *err) {
    if (err) logf_("stop: %s", err.localizedDescription.UTF8String);
    cleanupRuntime();
    writeState(VZVirtualMachineStateStopped);
    exit(err ? 4 : 0);
  }];
}

#if defined(__MAC_27_0)
API_AVAILABLE(macos(27.0))
@interface KidoDisplayAppDelegate : NSObject <NSApplicationDelegate>
@property (nonatomic, strong) VZVirtualMachine *vm;
@property (nonatomic, strong) KidoMetalDisplay *display;
@end

@implementation KidoDisplayAppDelegate
- (void)applicationDidFinishLaunching:(NSNotification *)notification {
  (void)notification;
  [self.display showWindow];
}
- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication *)sender {
  (void)sender;
  return NO;
}
- (NSApplicationTerminateReply)applicationShouldTerminate:(NSApplication *)sender {
  (void)sender;
  if (self.vm) {
    hardStop(self.vm, "app terminate");
    return NSTerminateCancel;
  }
  return NSTerminateNow;
}
@end
#endif

static dispatch_source_t onSignal(int sig, void (^handler)(void)) {
  signal(sig, SIG_IGN);
  dispatch_source_t s = dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL, (uintptr_t)sig, 0, dispatch_get_main_queue());
  dispatch_source_set_event_handler(s, handler);
  dispatch_resume(s);
  return s;
}

int main(int argc, const char **argv) {
  if (argc > 1 && (!strcmp(argv[1], "--help") || !strcmp(argv[1], "-h"))) {
    printUsage(stdout);
    return 0;
  }
  @autoreleasepool {
    id activity = [NSProcessInfo.processInfo
        beginActivityWithOptions:(NSActivityUserInitiatedAllowingIdleSystemSleep | NSActivityLatencyCritical)
                          reason:@"kido-vmm VM and GPU execution"];
    (void)activity;
    gStarted = [NSDate date];
    signal(SIGPIPE, SIG_IGN);
    (void)kido_relay_raise_nofile();
    if (argc > 1 && !strcmp(argv[1], "hold-network")) return holdNetworkMain(argc - 2, argv + 2);
    NSString *kernel, *initrd, *disk, *cmdlineFile, *mac, *console, *network, *sync = @"full";
    NSString *machineIdFile = nil, *controlSock = nil, *restoreState = nil, *netProxy = nil, *netEgress = nil, *gpuTrace = nil;
    NSString *gpuCheckpoint = nil, *gpuShm = nil, *gpuCacheDir = nil, *gpuBaseArchive = nil;
    NSString *displayTitle = nil, *displayCapture = nil;
    NSInteger cpus = 2, memoryMB = 1024;
    long long consoleMax = 2 << 20;
    BOOL useGPU = NO;
    BOOL gpuDormant = NO;
    BOOL hasGPUMemory = NO;
    BOOL hasGPUProfile = NO;
    BOOL hasGPUDrainTimeout = NO;
    BOOL hasGPUQuotas = NO;
    BOOL hasGPUHotplugCfg = NO;
    BOOL useDisplay = NO;
    BOOL useDisplayHeadless = NO;
    BOOL hasDisplaySize = NO;
    uint32_t displayWidth = KMTL_DISP_DEF_W;
    uint32_t displayHeight = KMTL_DISP_DEF_H;
    uint32_t displayScale = 0u;
    uint32_t displayRefresh = 0u;
    kmtl_gpu_profile_t gpuProfile = {0};
    uint64_t gpuMemoryMB = 0;
    uint64_t gpuDrainTimeoutMs = KMTL_DEF_DRAIN_MS;
    uint32_t gpuMaxInflightQ = 0;
    uint32_t gpuMaxInflightG = 0;
    uint32_t gpuMaxClients = 0;
    uint32_t gpuMaxSlots = 0;
    double gpuHotplugRate = 0.0;
    double gpuHotplugBurst = 0.0;
    NSMutableArray<NSValue *> *forwards = [NSMutableArray array];
    NSMutableArray<NSString *> *extraDisks = [NSMutableArray array];
    NSMutableArray<NSNumber *> *extraReadOnly = [NSMutableArray array];
    NSMutableDictionary<NSString *, VZSharedDirectory *> *shares = [NSMutableDictionary dictionary];
    NSMutableArray<NSString *> *watch = [NSMutableArray array];
    int notifyFD = -1;
    for (int i = 1; i < argc; i++) {
      const char *a = argv[i];
      if (!strcmp(a, "--gpu")) {
        useGPU = YES;
        continue;
      }
      if (!strcmp(a, "--gpu-dormant")) {
        gpuDormant = YES;
        continue;
      }
      if (!strcmp(a, "--display")) {
        useDisplay = YES;
        continue;
      }
      if (!strcmp(a, "--display-headless")) {
        useDisplayHeadless = YES;
        continue;
      }
      if (i + 1 >= argc) usage();
      NSString *v = @(argv[++i]);
      if (!strcmp(a, "--kernel")) kernel = v;
      else if (!strcmp(a, "--initrd")) initrd = v;
      else if (!strcmp(a, "--disk")) disk = v;
      else if (!strcmp(a, "--cmdline-file")) cmdlineFile = v;
      else if (!strcmp(a, "--machine-id")) machineIdFile = v;
      else if (!strcmp(a, "--control-sock")) controlSock = v;
      else if (!strcmp(a, "--restore-state")) restoreState = v;
      else if (!strcmp(a, "--net-proxy")) netProxy = v;
      else if (!strcmp(a, "--cpus")) cpus = v.integerValue;
      else if (!strcmp(a, "--memory")) memoryMB = v.integerValue;
      else if (!strcmp(a, "--gpu-memory")) {
        uint64_t parsed = 0;
        uint64_t maxMB = probeMaxGPUMemoryMB();
        if (!parseU64Arg(v.UTF8String, &parsed) || parsed < 64ULL || parsed > maxMB) {
          fprintf(stderr, "kido-vmm: bad --gpu-memory %s (must be 64..%llu MB)\n",
                  v.UTF8String, (unsigned long long)maxMB);
          return 2;
        }
        hasGPUMemory = YES;
        gpuMemoryMB = parsed;
      } else if (!strcmp(a, "--gpu-drain-timeout")) {
        uint64_t parsed = 0;
        if (!parseU64Arg(v.UTF8String, &parsed)) {
          fprintf(stderr, "kido-vmm: bad --gpu-drain-timeout %s (expected milliseconds >= 0; 0 = unlimited)\n",
                  v.UTF8String);
          return 2;
        }
        hasGPUDrainTimeout = YES;
        gpuDrainTimeoutMs = parsed;
      } else if (!strcmp(a, "--gpu-max-inflight-per-queue")) {
        if (!parseU32Arg(v.UTF8String, &gpuMaxInflightQ)) {
          fprintf(stderr, "kido-vmm: bad --gpu-max-inflight-per-queue %s (expected uint32 >= 0)\n", v.UTF8String);
          return 2;
        }
        hasGPUQuotas = YES;
      } else if (!strcmp(a, "--gpu-max-inflight-global")) {
        if (!parseU32Arg(v.UTF8String, &gpuMaxInflightG)) {
          fprintf(stderr, "kido-vmm: bad --gpu-max-inflight-global %s (expected uint32 >= 0)\n", v.UTF8String);
          return 2;
        }
        hasGPUQuotas = YES;
      } else if (!strcmp(a, "--gpu-max-clients")) {
        if (!parseU32Arg(v.UTF8String, &gpuMaxClients)) {
          fprintf(stderr, "kido-vmm: bad --gpu-max-clients %s (expected uint32 >= 0)\n", v.UTF8String);
          return 2;
        }
        hasGPUQuotas = YES;
      } else if (!strcmp(a, "--gpu-max-slots")) {
        if (!parseU32Arg(v.UTF8String, &gpuMaxSlots)) {
          fprintf(stderr, "kido-vmm: bad --gpu-max-slots %s (expected uint32 >= 0)\n", v.UTF8String);
          return 2;
        }
        hasGPUHotplugCfg = YES;
      } else if (!strcmp(a, "--gpu-hotplug-rate")) {
        if (!parseDoubleArg(v.UTF8String, &gpuHotplugRate)) {
          fprintf(stderr, "kido-vmm: bad --gpu-hotplug-rate %s (expected number >= 0)\n", v.UTF8String);
          return 2;
        }
        hasGPUHotplugCfg = YES;
      } else if (!strcmp(a, "--gpu-hotplug-burst")) {
        if (!parseDoubleArg(v.UTF8String, &gpuHotplugBurst)) {
          fprintf(stderr, "kido-vmm: bad --gpu-hotplug-burst %s (expected number >= 0)\n", v.UTF8String);
          return 2;
        }
        hasGPUHotplugCfg = YES;
      }
      else if (!strcmp(a, "--gpu-trace")) gpuTrace = v;
      else if (!strcmp(a, "--gpu-checkpoint")) gpuCheckpoint = v;
      else if (!strcmp(a, "--gpu-shm")) gpuShm = v;
      else if (!strcmp(a, "--gpu-cache-dir")) gpuCacheDir = v;
      else if (!strcmp(a, "--gpu-base-archive")) gpuBaseArchive = v;
      else if (!strcmp(a, "--net-egress")) netEgress = v;
      else if (!strcmp(a, "--gpu-mode")) {
        if (!kmtl_profile_parse_mode(v.UTF8String, &gpuProfile.mode)) {
          fprintf(stderr, "kido-vmm: bad --gpu-mode %s (expected auto, compute, or graphics)\n", v.UTF8String);
          return 2;
        }
        hasGPUProfile = YES;
      } else if (!strcmp(a, "--gpu-min-metal")) {
        if (!kmtl_profile_parse_metal(v.UTF8String, &gpuProfile.min_metal) || gpuProfile.min_metal == 0) {
          fprintf(stderr, "kido-vmm: bad --gpu-min-metal %s (expected 2, 3, 4, metal2, metal3, or metal4)\n", v.UTF8String);
          return 2;
        }
        hasGPUProfile = YES;
      } else if (!strcmp(a, "--gpu-max-metal")) {
        if (!kmtl_profile_parse_metal(v.UTF8String, &gpuProfile.max_metal) || gpuProfile.max_metal == 0) {
          fprintf(stderr, "kido-vmm: bad --gpu-max-metal %s (expected 2, 3, 4, metal2, metal3, or metal4)\n", v.UTF8String);
          return 2;
        }
        hasGPUProfile = YES;
      } else if (!strcmp(a, "--gpu-min-family")) {
        if (!kmtl_profile_parse_family(v.UTF8String, &gpuProfile.min_family) || gpuProfile.min_family == KMTL_GPU_FAMILY_NONE) {
          fprintf(stderr, "kido-vmm: bad --gpu-min-family %s (expected apple1..apple10, common1..common3, or mac2)\n", v.UTF8String);
          return 2;
        }
        hasGPUProfile = YES;
      } else if (!strcmp(a, "--gpu-max-family")) {
        if (!kmtl_profile_parse_family(v.UTF8String, &gpuProfile.max_family) || gpuProfile.max_family == KMTL_GPU_FAMILY_NONE) {
          fprintf(stderr, "kido-vmm: bad --gpu-max-family %s (expected apple1..apple10, common1..common3, or mac2)\n", v.UTF8String);
          return 2;
        }
        hasGPUProfile = YES;
      } else if (!strcmp(a, "--display-size")) {
        if (!kmtl_display_parse_size(v.UTF8String, &displayWidth, &displayHeight)) {
          fprintf(stderr, "kido-vmm: bad --display-size %s (expected WxH with dimensions 64..%u)\n",
                  v.UTF8String, (unsigned)KMTL_DISPLAY_MAX_DIM);
          return 2;
        }
        hasDisplaySize = YES;
      } else if (!strcmp(a, "--display-scale")) {
        uint32_t parsed = 0u;
        if (!parseU32Arg(v.UTF8String, &parsed) || (parsed != 1u && parsed != 2u)) {
          fprintf(stderr, "kido-vmm: bad --display-scale %s (expected 1 or 2)\n", v.UTF8String);
          return 2;
        }
        displayScale = parsed;
      } else if (!strcmp(a, "--display-refresh")) {
        uint32_t parsed = 0u;
        if (!parseU32Arg(v.UTF8String, &parsed) || (parsed != 60u && parsed != 120u)) {
          fprintf(stderr, "kido-vmm: bad --display-refresh %s (expected 60 or 120)\n", v.UTF8String);
          return 2;
        }
        displayRefresh = parsed;
      } else if (!strcmp(a, "--display-title")) {
        displayTitle = v;
      } else if (!strcmp(a, "--display-capture")) {
        displayCapture = v;
      }
      else if (!strcmp(a, "--mac")) mac = v;
      else if (!strcmp(a, "--console")) console = v;
      else if (!strcmp(a, "--console-max")) consoleMax = v.longLongValue;
      else if (!strcmp(a, "--state-file")) gStateFile = v;
      else if (!strcmp(a, "--disk-sync")) sync = v;
      else if (!strcmp(a, "--network")) network = v;
      else if (!strcmp(a, "--extra-disk") || !strcmp(a, "--extra-disk-ro")) {
        [extraDisks addObject:v];
        [extraReadOnly addObject:@(strcmp(a, "--extra-disk-ro") == 0)];
      } else if (!strcmp(a, "--share") || !strcmp(a, "--share-ro")) {
        NSRange eq = [v rangeOfString:@"="];
        NSString *name = eq.location == NSNotFound ? @"" : [v substringToIndex:eq.location];
        NSString *dir = eq.location == NSNotFound ? @"" : [v substringFromIndex:eq.location + 1];
        NSError *bad = nil;
        BOOL isDir = NO;
        NSString *why = nil;
        if (![VZMultipleDirectoryShare validateName:name error:&bad]) why = bad.localizedDescription ?: @"invalid name";
        else if (shares[name]) why = @"the name is given twice";
        else if (![dir hasPrefix:@"/"]) why = @"DIR is not an absolute path";
        else if (![NSFileManager.defaultManager fileExistsAtPath:dir isDirectory:&isDir] || !isDir)
          why = @"DIR is not a directory";
        if (why) {
          fprintf(stderr, "kido-vmm: bad %s %s: %s\n", a, v.UTF8String, why.UTF8String);
          return 2;
        }
        shares[name] = [[VZSharedDirectory alloc] initWithURL:[NSURL fileURLWithPath:dir]
                                                     readOnly:strcmp(a, "--share-ro") == 0];
      } else if (!strcmp(a, "--notify-fd")) {
        notifyFD = v.intValue;
        struct stat st;
        if (notifyFD < 3 || fstat(notifyFD, &st) != 0 || !S_ISFIFO(st.st_mode)) {
          fprintf(stderr, "kido-vmm: bad --notify-fd %s: not a pipe\n", v.UTF8String);
          return 2;
        }
      } else if (!strcmp(a, "--watch")) {
        if (![v hasPrefix:@"/"]) {
          fprintf(stderr, "kido-vmm: bad --watch %s: not an absolute path\n", v.UTF8String);
          return 2;
        }
        [watch addObject:v];
      } else if (!strcmp(a, "--forward")) {
        kido_port_relay_t *f = parseForward(v.UTF8String);
        if (!f) {
          fprintf(stderr, "kido-vmm: bad --forward %s\n", v.UTF8String);
          return 2;
        }
        [forwards addObject:[NSValue valueWithPointer:f]];
      } else usage();
    }
    if (!kernel || !initrd || !disk || (!cmdlineFile && !restoreState)) usage();
    if (restoreState && shares.count > 0) {
      fprintf(stderr, "kido-vmm: --restore-state cannot be combined with --share\n");
      return 2;
    }
    if ((gpuCheckpoint || gpuShm) && !restoreState) {
      fprintf(stderr, "kido-vmm: --gpu-checkpoint/--gpu-shm require --restore-state\n");
      return 2;
    }
    if (gpuCheckpoint && !useGPU && !gpuDormant) {
      useGPU = YES;
    }
    if (notifyFD >= 0 && !watch.count) close(notifyFD);
    else if (notifyFD >= 0 && !notifyStart(notifyFD, watch)) logf_("notifications off");

    NSError *error = nil;
    NSString *cmdline = @"";
    if (cmdlineFile) {
      cmdline = [NSString stringWithContentsOfFile:cmdlineFile encoding:NSUTF8StringEncoding error:&error];
      if (!cmdline) {
        fprintf(stderr, "kido-vmm: %s\n", error.localizedDescription.UTF8String);
        return 1;
      }
      unlink(cmdlineFile.fileSystemRepresentation);
    }

    VZLinuxBootLoader *boot = [[VZLinuxBootLoader alloc] initWithKernelURL:[NSURL fileURLWithPath:kernel]];
    boot.initialRamdiskURL = [NSURL fileURLWithPath:initrd];
    boot.commandLine = [cmdline stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];

    VZVirtualMachineConfiguration *config = [VZVirtualMachineConfiguration new];
    VZGenericPlatformConfiguration *platform = [[VZGenericPlatformConfiguration alloc] init];
    if (machineIdFile) {
      NSData *existingID = [NSData dataWithContentsOfFile:machineIdFile];
      if (existingID) {
        VZGenericMachineIdentifier *mid = [[VZGenericMachineIdentifier alloc] initWithDataRepresentation:existingID];
        if (!mid) {
          fprintf(stderr, "kido-vmm: invalid machine identifier in %s\n", machineIdFile.UTF8String);
          return 1;
        }
        platform.machineIdentifier = mid;
      } else {
        if (restoreState) {
          fprintf(stderr, "kido-vmm: --restore-state requires an existing --machine-id file\n");
          return 1;
        }
        NSData *rep = platform.machineIdentifier.dataRepresentation;
        char tmpID[PATH_MAX];
        snprintf(tmpID, sizeof(tmpID), "%s.tmp", machineIdFile.fileSystemRepresentation);
        int idfd = open(tmpID, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        bool ok = idfd >= 0 && write(idfd, rep.bytes, rep.length) == (ssize_t)rep.length;
        if (idfd >= 0) close(idfd);
        if (!ok || rename(tmpID, machineIdFile.fileSystemRepresentation) != 0) {
          fprintf(stderr, "kido-vmm: write --machine-id %s: %s\n", machineIdFile.UTF8String, strerror(errno));
          unlink(tmpID);
          return 1;
        }
      }
    }
    config.platform = platform;
    config.bootLoader = boot;
    config.CPUCount = (NSUInteger)cpus;
    config.memorySize = (unsigned long long)memoryMB << 20;
    config.entropyDevices = @[ [[VZVirtioEntropyDeviceConfiguration alloc] init] ];

    if (console) {
      int p[2];
      console_t *c = calloc(1, sizeof(*c));
      pthread_t t;
      if (consoleMax < 4096 || strlcpy(c->path, console.fileSystemRepresentation, sizeof(c->path)) >= sizeof(c->path) ||
          pipe(p) != 0) {
        fprintf(stderr, "kido-vmm: console %s: %s\n", console.UTF8String, strerror(errno));
        return 1;
      }
      fcntl(p[0], F_SETFD, FD_CLOEXEC);
      fcntl(p[1], F_SETFD, FD_CLOEXEC);
      c->in = p[0];
      c->max = consoleMax;
      pthread_create(&t, NULL, consoleLoop, c);
      int fd = p[1];
      VZVirtioConsoleDeviceSerialPortConfiguration *port = [[VZVirtioConsoleDeviceSerialPortConfiguration alloc] init];
      port.attachment = [[VZFileHandleSerialPortAttachment alloc]
          initWithFileHandleForReading:nil
                  fileHandleForWriting:[[NSFileHandle alloc] initWithFileDescriptor:fd closeOnDealloc:YES]];
      config.serialPorts = @[ port ];
    }

    VZDiskImageSynchronizationMode syncMode = VZDiskImageSynchronizationModeFull;
    if ([sync isEqualToString:@"fsync"]) syncMode = VZDiskImageSynchronizationModeFsync;
    else if ([sync isEqualToString:@"none"]) syncMode = VZDiskImageSynchronizationModeNone;
    else if (![sync isEqualToString:@"full"]) usage();
    VZDiskImageStorageDeviceAttachment *attachment =
        [[VZDiskImageStorageDeviceAttachment alloc] initWithURL:[NSURL fileURLWithPath:disk]
                                                       readOnly:NO
                                                    cachingMode:VZDiskImageCachingModeAutomatic
                                            synchronizationMode:syncMode
                                                          error:&error];
    if (!attachment) {
      fprintf(stderr, "kido-vmm: disk: %s\n", error.localizedDescription.UTF8String);
      return 1;
    }
    NSMutableArray<VZStorageDeviceConfiguration *> *storage =
        [NSMutableArray arrayWithObject:[[VZVirtioBlockDeviceConfiguration alloc] initWithAttachment:attachment]];
    for (NSUInteger i = 0; i < extraDisks.count; i++) {
      VZDiskImageStorageDeviceAttachment *extra =
          [[VZDiskImageStorageDeviceAttachment alloc] initWithURL:[NSURL fileURLWithPath:extraDisks[i]]
                                                         readOnly:extraReadOnly[i].boolValue
                                                      cachingMode:VZDiskImageCachingModeAutomatic
                                              synchronizationMode:syncMode
                                                            error:&error];
      if (!extra) {
        fprintf(stderr, "kido-vmm: disk %s: %s\n", extraDisks[i].UTF8String, error.localizedDescription.UTF8String);
        return 1;
      }
      [storage addObject:[[VZVirtioBlockDeviceConfiguration alloc] initWithAttachment:extra]];
    }
    config.storageDevices = storage;

#if defined(__MAC_27_0)
    NSMutableArray *customDevices = [NSMutableArray array];
#endif
    NSString *logMacStr = mac ?: @"auto";
    BOOL useCustomVirtioNet = NO;
    if (!netEgress) {
      const char *envEgress = getenv("KIDO_NET_EGRESS");
      if (envEgress && envEgress[0] != '\0') {
        netEgress = @(envEgress);
      } else {
        const char *envIso = getenv("KIDO_ISOLATION");
        if (envIso && strcasecmp(envIso, "strict") == 0) {
          netEgress = @"public-only";
        }
      }
    }
    kido_egress_policy_t egressPolicy;
    memset(&egressPolicy, 0, sizeof(egressPolicy));
    if (netEgress && !kido_egress_parse_spec(netEgress.UTF8String, &egressPolicy)) {
      fprintf(stderr, "kido-vmm: bad --net-egress %s\n", netEgress.UTF8String);
      return 2;
    }
    if (kido_egress_requires_enforcement(&egressPolicy) && !netProxy) {
      fprintf(stderr, "kido-vmm: enforced egress policy '%s' requires --net-proxy (refusing unfiltered NAT)\n",
              netEgress ? netEgress.UTF8String : "strict");
      return 2;
    }
    if (!gpuBaseArchive) {
      const char *envBase = getenv("KIDO_GPU_BASE_ARCHIVE");
      if (envBase && envBase[0] != '\0') {
        gpuBaseArchive = @(envBase);
      }
    }
    if (netProxy) {
      kido_nat_state natCfg;
      memset(&natCfg, 0, sizeof(natCfg));
      natCfg.egress = egressPolicy;
      VZMACAddress *m = mac ? [[VZMACAddress alloc] initWithString:mac] : nil;
      if (!m || !parseNetProxy(netProxy.UTF8String, &natCfg) ||
          !kido_parse_mac(m.string.UTF8String, natCfg.orig_mac)) {
        fprintf(stderr, "kido-vmm: bad --net-proxy %s (or missing/invalid --mac)\n", netProxy.UTF8String);
        return 2;
      }
      logMacStr = m.string;
#if defined(__MAC_27_0)
      if (@available(macOS 27.0, *)) {
        gVirtioNet = [[KidoVirtioNet alloc] initWithNat:&natCfg networkPath:network];
        if (![gVirtioNet startVmnet]) return 1;
        [customDevices addObject:[gVirtioNet makeConfiguration]];
        useCustomVirtioNet = YES;
      }
#endif
      if (!useCustomVirtioNet) {
        VZVirtioNetworkDeviceConfiguration *net = [[VZVirtioNetworkDeviceConfiguration alloc] init];
        net.MACAddress = m;
        net.attachment = startNatProxyAttachment(&natCfg, network);
        if (!net.attachment) return 1;
        config.networkDevices = @[ net ];
      }
    } else {
      VZVirtioNetworkDeviceConfiguration *net = [[VZVirtioNetworkDeviceConfiguration alloc] init];
      if (mac) {
        VZMACAddress *m = [[VZMACAddress alloc] initWithString:mac];
        if (!m) {
          fprintf(stderr, "kido-vmm: bad MAC %s\n", mac.UTF8String);
          return 2;
        }
        net.MACAddress = m;
      }
      logMacStr = net.MACAddress.string;
      if (!network) {
        net.attachment = [[VZNATNetworkDeviceAttachment alloc] init];
      } else if (@available(macOS 26, *)) {
        if (!(net.attachment = vmnetAttachment(network))) return 1;
      } else {
        fprintf(stderr, "kido-vmm: --network needs macOS 26 or later\n");
        return 2;
      }
      config.networkDevices = @[ net ];
    }

    if (shares.count) {
      VZVirtioFileSystemDeviceConfiguration *fs = [[VZVirtioFileSystemDeviceConfiguration alloc] initWithTag:@"kido"];
      fs.share = [[VZMultipleDirectoryShare alloc] initWithDirectories:shares];
      config.directorySharingDevices = @[ fs ];
    }

    if (hasGPUMemory && !useGPU && !gpuDormant) {
      fprintf(stderr, "kido-vmm: --gpu-memory requires --gpu\n");
      return 2;
    }
    if (hasGPUDrainTimeout && !useGPU && !gpuDormant) {
      fprintf(stderr, "kido-vmm: --gpu-drain-timeout requires --gpu\n");
      return 2;
    }
    if ((hasGPUQuotas || hasGPUHotplugCfg) && !useGPU && !gpuDormant) {
      fprintf(stderr, "kido-vmm: GPU quota/hotplug flags require --gpu\n");
      return 2;
    }
    if (gpuTrace && !useGPU) {
      fprintf(stderr, "kido-vmm: --gpu-trace requires --gpu\n");
      return 2;
    }
    if (hasGPUProfile && !useGPU) {
      fprintf(stderr, "kido-vmm: --gpu-mode/--gpu-min-metal/--gpu-max-metal/--gpu-min-family/--gpu-max-family require --gpu\n");
      return 2;
    }
    if ((useDisplay || useDisplayHeadless) && !useGPU && !gpuDormant) {
      fprintf(stderr, "kido-vmm: --display/--display-headless require --gpu\n");
      return 2;
    }
    if ((hasDisplaySize || displayScale != 0u || displayRefresh != 0u || displayTitle || displayCapture) &&
        !useDisplay && !useDisplayHeadless) {
      fprintf(stderr, "kido-vmm: --display-size/--display-scale/--display-refresh/--display-title/--display-capture require --display or --display-headless\n");
      return 2;
    }
    if ((useDisplay || useDisplayHeadless) && gpuProfile.mode == KMTL_GPU_MODE_COMPUTE) {
      fprintf(stderr, "kido-vmm: --display requires graphics capability (cannot be combined with --gpu-mode compute)\n");
      return 2;
    }
    if ((useDisplay || useDisplayHeadless) && gpuProfile.mode == KMTL_GPU_MODE_AUTO) {
      gpuProfile.mode = KMTL_GPU_MODE_GRAPHICS;
      hasGPUProfile = YES;
    }
    if (hasGPUProfile) {
      char profErr[256] = {0};
      if (!kmtl_profile_validate_config(&gpuProfile, profErr, sizeof(profErr))) {
        fprintf(stderr, "kido-vmm: invalid GPU profile: %s\n", profErr);
        return 2;
      }
    }
    if (useGPU || gpuDormant) {
#if defined(__MAC_27_0)
      if (@available(macOS 27.0, *)) {
        uint64_t limitBytes = hasGPUMemory ? (gpuMemoryMB << 20) : 0;
        BOOL effectiveDormant = (!useGPU && gpuDormant);
        if (gpuCheckpoint) {
          kmst_header_t ckptHdr = {0};
          if (!kmst_peek_header(gpuCheckpoint.fileSystemRepresentation, &ckptHdr)) {
            fprintf(stderr, "kido-vmm: invalid --gpu-checkpoint %s\n", gpuCheckpoint.UTF8String);
            return 1;
          }
          if (ckptHdr.shm_limit_bytes > 0) {
            limitBytes = ckptHdr.shm_limit_bytes;
          }
          if ((ckptHdr.flags & KMST_HDR_DORMANT) != 0) {
            effectiveDormant = YES;
          }
          if ((ckptHdr.flags & KMST_HDR_HAS_DISPLAY) != 0 && !useDisplay) {
            useDisplayHeadless = YES;
          }
        }
        if (useDisplay && !useDisplayHeadless) {
          NSApplication *app = [NSApplication sharedApplication];
          [app setActivationPolicy:NSApplicationActivationPolicyRegular];
          id<MTLDevice> dispGPU = MTLCreateSystemDefaultDevice();
          gMetalDisplay = [[KidoMetalDisplay alloc] initWithDevice:dispGPU
                                                             width:displayWidth
                                                            height:displayHeight
                                                             title:displayTitle
                                                       capturePath:displayCapture
                                                             error:&error];
          if (!gMetalDisplay) {
            fprintf(stderr, "kido-vmm: --display: %s\n",
                    error.localizedDescription.UTF8String ?: "failed to initialize display");
            return 1;
          }
        } else if (useDisplayHeadless) {
          id<MTLDevice> dispGPU = MTLCreateSystemDefaultDevice();
          gMetalDisplay = [[KidoMetalDisplay alloc] initHeadlessWithDevice:dispGPU
                                                                     width:displayWidth
                                                                    height:displayHeight
                                                               capturePath:displayCapture
                                                                     error:&error];
          if (!gMetalDisplay) {
            fprintf(stderr, "kido-vmm: --display-headless: %s\n",
                    error.localizedDescription.UTF8String ?: "failed to initialize headless display");
            return 1;
          }
        }
        if (gMetalDisplay) {
          if (displayScale != 0u || displayRefresh != 0u) {
            [gMetalDisplay setPreferredScale:displayScale refreshHz:displayRefresh];
          }
          kido_display_info_wire_v2_t dinfo = {0};
          [gMetalDisplay fillDisplayInfoV2:&dinfo];
          logf_("display info v2: %ux%u@%uHz scale_120=%u tr=%u (%s)",
                dinfo.preferred_w, dinfo.preferred_h, dinfo.preferred_refresh_mhz / 1000u,
                dinfo.scale_120, dinfo.transport, dinfo.product_name);
        }
        gMetalDevice = [[KidoMetalDevice alloc] initWithMemoryLimitBytes:limitBytes
                                                                 dormant:effectiveDormant
                                                                 profile:gpuProfile
                                                                 display:gMetalDisplay
                                                               tracePath:gpuTrace
                                                                   error:&error];
        if (!gMetalDevice) {
          [gMetalDisplay shutdown];
          gMetalDisplay = nil;
          fprintf(stderr, "kido-vmm: --gpu: %s\n", error.localizedDescription.UTF8String);
          return 1;
        }
        gMetalDevice.gpuDrainTimeoutMs = gpuDrainTimeoutMs;
        if (hasGPUQuotas) {
          kmtl_quotas_t q = gMetalDevice.quotas;
          if (gpuMaxInflightQ > 0) q.max_inflight_queue = gpuMaxInflightQ;
          if (gpuMaxInflightG > 0) q.max_inflight_global = gpuMaxInflightG;
          if (gpuMaxClients > 0) q.max_clients = gpuMaxClients;
          gMetalDevice.quotas = q;
        }
        if (hasGPUHotplugCfg) {
          [gMetalDevice setHotplugMaxSlots:gpuMaxSlots
                                ratePerSec:gpuHotplugRate
                                     burst:gpuHotplugBurst];
        }
        if (gpuCacheDir.length > 0) {
          [gMetalDevice setCacheDirectory:gpuCacheDir];
        }
        if (gpuBaseArchive.length > 0) {
          [gMetalDevice setBaseArchiveDirectory:gpuBaseArchive];
        }
        [customDevices addObject:[gMetalDevice makeConfiguration]];
      } else if (useGPU) {
        fprintf(stderr, "kido-vmm: --gpu requires macOS 27 or later\n");
        return 2;
      }
#else
      (void)gpuMemoryMB;
      (void)gpuDrainTimeoutMs;
      (void)gpuMaxInflightQ;
      (void)gpuMaxInflightG;
      (void)gpuMaxClients;
      (void)gpuMaxSlots;
      (void)gpuHotplugRate;
      (void)gpuHotplugBurst;
      (void)gpuTrace;
      (void)gpuBaseArchive;
      (void)displayWidth;
      (void)displayHeight;
      (void)displayScale;
      (void)displayRefresh;
      (void)displayTitle;
      (void)displayCapture;
      if (useGPU) {
        fprintf(stderr, "kido-vmm: --gpu requires building with macOS 27 SDK or later\n");
        return 2;
      }
#endif
    }
#if defined(__MAC_27_0)
    if (@available(macOS 27.0, *)) {
      if (customDevices.count > 0) {
        config.customVirtioDevices = customDevices;
      }
    }
#endif

    if (![config validateWithError:&error]) {
      fprintf(stderr, "kido-vmm: invalid configuration: %s\n", error.localizedDescription.UTF8String);
      return 1;
    }
    if (restoreState) {
      if (@available(macOS 14.0, *)) {
        if (![config validateSaveRestoreSupportWithError:&error]) {
          fprintf(stderr, "kido-vmm: configuration does not support restore: %s\n",
                  error.localizedDescription.UTF8String);
          return 1;
        }
      } else {
        fprintf(stderr, "kido-vmm: --restore-state requires macOS 14 or later\n");
        return 2;
      }
    }
    gActiveRelays = [NSMutableArray arrayWithCapacity:forwards.count];
    uint64_t relayNofile = forwards.count > 0 ? kido_relay_raise_nofile() : 0;
    for (NSValue *v in forwards) {
      kido_port_relay_t *f = v.pointerValue;
      f->max_conns = f->udp ? kido_relay_udp_cap(relayNofile, forwards.count)
                            : kido_relay_tcp_cap(relayNofile, forwards.count);
      char ip[INET_ADDRSTRLEN];
      inet_ntop(AF_INET, &f->host.sin_addr, ip, sizeof(ip));
      if (listenOn(f) != 0) {
        fprintf(stderr, "kido-vmm: listen %s:%d: %s\n", ip, ntohs(f->host.sin_port), strerror(errno));
        cleanupRuntime();
        return 1;
      }
      [gActiveRelays addObject:v];
    }

    VZVirtualMachine *vm = [[VZVirtualMachine alloc] initWithConfiguration:config];
    Watcher *watcher = [Watcher new];
    vm.delegate = watcher;
    [vm addObserver:watcher forKeyPath:@"state" options:NSKeyValueObservingOptionNew context:NULL];

    if (controlSock && !startControlSocket(controlSock, vm, shares.count == 0)) {
      cleanupRuntime();
      return 1;
    }

    dispatch_source_t term = onSignal(SIGTERM, ^{ hardStop(vm, "SIGTERM"); });
    dispatch_source_t intr = onSignal(SIGINT, ^{ hardStop(vm, "SIGINT"); });
    dispatch_source_t usr1 = onSignal(SIGUSR1, ^{
      if (!vm.canPause) return;
      [vm pauseWithCompletionHandler:^(NSError *err) {
        if (err) logf_("pause: %s", err.localizedDescription.UTF8String);
      }];
    });
    dispatch_source_t usr2 = onSignal(SIGUSR2, ^{
      if (!vm.canResume) return;
      [vm resumeWithCompletionHandler:^(NSError *err) {
        if (err) logf_("resume: %s", err.localizedDescription.UTF8String);
      }];
    });
    (void)term, (void)intr, (void)usr1, (void)usr2;

    logf_("cpus %ld, memory %ld MB, MAC %s, %s, %lu forwards, %lu shares%s", (long)cpus, (long)memoryMB,
          logMacStr.UTF8String,
          useCustomVirtioNet ? "virtio-net" : (netProxy ? "nat-proxy" : (network ? "vmnet network" : "NAT")),
          (unsigned long)forwards.count, (unsigned long)shares.count, restoreState ? ", restoring" : "");

    if (restoreState) {
      if (@available(macOS 14.0, *)) {
        NSURL *stateURL = [NSURL fileURLWithPath:restoreState];
        [vm restoreMachineStateFromURL:stateURL completionHandler:^(NSError *err) {
          if (err) {
            logf_("restore failed: %s", err.localizedDescription.UTF8String);
            cleanupRuntime();
            writeState(VZVirtualMachineStateError);
            exit(1);
          }
          logf_("restored, resuming");
          void (^resumeRestoredVM)(void) = ^{
            [vm resumeWithCompletionHandler:^(NSError *rerr) {
              if (rerr) {
                logf_("resume after restore failed: %s", rerr.localizedDescription.UTF8String);
                cleanupRuntime();
                writeState(VZVirtualMachineStateError);
                exit(1);
              }
              logf_("resumed");
            }];
          };
#if defined(__MAC_27_0)
          if (@available(macOS 27.0, *)) {
            if (gMetalDevice && gpuCheckpoint) {
              NSString *shmPath = gpuShm ?: [[gpuCheckpoint stringByDeletingLastPathComponent]
                  stringByAppendingPathComponent:@"metal-bar4.shm"];
              kmst_stats_t *rStats = (kmst_stats_t *)calloc(1, sizeof(*rStats));
              [gMetalDevice restoreFromStatePath:gpuCheckpoint
                                         shmPath:shmPath
                                           stats:rStats
                                      completion:^(NSError *_Nullable mErr) {
                                        if (rStats) {
                                          logf_("metal restore: total=%.2fms state=%lluB lib_hits=%llu pso_hits=%llu",
                                                (double)rStats->restore_ns / 1e6,
                                                (unsigned long long)rStats->state_bytes,
                                                (unsigned long long)rStats->lib_cache_hits,
                                                (unsigned long long)rStats->pso_cache_hits);
                                          free(rStats);
                                        }
                                        if (mErr) {
                                          logf_("metal restore failed: %s", mErr.localizedDescription.UTF8String);
                                          cleanupRuntime();
                                          writeState(VZVirtualMachineStateError);
                                          exit(1);
                                        }
                                        resumeRestoredVM();
                                      }];
              return;
            }
          }
#endif
          resumeRestoredVM();
        }];
      } else {
        cleanupRuntime();
        return 2;
      }
    } else {
      [vm startWithCompletionHandler:^(NSError *err) {
        if (err) {
          logf_("start failed: %s", err.localizedDescription.UTF8String);
          cleanupRuntime();
          writeState(VZVirtualMachineStateError);
          exit(1);
        }
        logf_("started");
      }];
    }
#if defined(__MAC_27_0)
    if (@available(macOS 27.0, *)) {
      if (useDisplay && !useDisplayHeadless && gMetalDisplay) {
        KidoDisplayAppDelegate *appDelegate = [KidoDisplayAppDelegate new];
        appDelegate.vm = vm;
        appDelegate.display = gMetalDisplay;
        [NSApp setDelegate:appDelegate];
        [gMetalDisplay showWindow];
        [NSApp run];
        return 0;
      }
    }
#endif
    dispatch_main();
  }
}
