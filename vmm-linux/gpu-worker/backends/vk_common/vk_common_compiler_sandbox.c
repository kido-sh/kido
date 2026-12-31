/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#define _GNU_SOURCE

#include "vk_common_compiler_sandbox.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifdef __linux__
#include <sys/prctl.h>
#include <sys/syscall.h>
#endif

#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif

extern char **environ;

#if defined(__SANITIZE_ADDRESS__)
#define KIDO_SB_ASAN_BUILD 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define KIDO_SB_ASAN_BUILD 1
#endif
#endif

#if !defined(SYS_close_range)
#if defined(__NR_close_range)
#define SYS_close_range __NR_close_range
#elif defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))
#define SYS_close_range 436
#endif
#endif

uint64_t kido_sb_monotonic_ns(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ULL;
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

uint64_t kido_sb_deadline_from_ms(uint64_t timeout_ms) {
  uint64_t now = kido_sb_monotonic_ns();
  uint64_t add =
      (timeout_ms > UINT64_MAX / 1000000ULL) ? UINT64_MAX : (timeout_ms * 1000000ULL);
  return (add > UINT64_MAX - now) ? UINT64_MAX : (now + add);
}

void kido_sb_resolve_self_exe(char *out, size_t out_cap) {
  if (!out || out_cap == 0u) return;
  out[0] = '\0';
#if defined(__linux__)
  ssize_t n = readlink("/proc/self/exe", out, out_cap - 1u);
  if (n > 0 && (size_t)n < out_cap) {
    out[n] = '\0';
  }
#elif defined(__APPLE__)
  uint32_t sz = (out_cap > UINT32_MAX) ? UINT32_MAX : (uint32_t)out_cap;
  if (_NSGetExecutablePath(out, &sz) != 0) {
    out[0] = '\0';
  }
#endif
}

void kido_sb_resolve_executable_in_path(const char *name, char *out, size_t out_cap) {
  if (!out || out_cap == 0u) return;
  out[0] = '\0';
  if (!name || name[0] == '\0') return;
  size_t nlen = strlen(name);
  const char *path_env = getenv("PATH");
  if (!path_env || !*path_env) path_env = "/usr/local/bin:/usr/bin:/bin";
  const char *p = path_env;
  while (*p) {
    const char *colon = strchr(p, ':');
    size_t dlen = colon ? (size_t)(colon - p) : strlen(p);
    if (dlen > 0u && dlen + 1u + nlen + 1u <= out_cap) {
      memcpy(out, p, dlen);
      out[dlen] = '/';
      memcpy(out + dlen + 1u, name, nlen + 1u);
      if (access(out, X_OK) == 0) return;
    }
    if (!colon) break;
    p = colon + 1;
  }
  out[0] = '\0';
}

void kido_sb_resolve_glslang_path(char *out, size_t out_cap) {
  if (!out || out_cap == 0u) return;
  out[0] = '\0';
  const char *explicit_path = getenv("AIR2_GLSLANG_PATH");
  if (explicit_path && explicit_path[0] == '/' && strlen(explicit_path) < out_cap &&
      access(explicit_path, X_OK) == 0) {
    snprintf(out, out_cap, "%s", explicit_path);
    return;
  }
  kido_sb_resolve_executable_in_path("glslangValidator", out, out_cap);
  if (out[0] != '\0') return;
  static const char *const k_fallbacks[] = {
      "/usr/local/bin/glslangValidator",
      "/usr/bin/glslangValidator",
  };
  for (size_t i = 0u; i < sizeof(k_fallbacks) / sizeof(k_fallbacks[0]); i++) {
    if (strlen(k_fallbacks[i]) < out_cap && access(k_fallbacks[i], X_OK) == 0) {
      snprintf(out, out_cap, "%s", k_fallbacks[i]);
      return;
    }
  }
}

#if defined(__linux__) && defined(SYS_getdents64)
static bool parse_decimal_fd_name(const char *name, size_t max_len, int *out_fd) {
  if (!name || max_len == 0u || name[0] == '\0') return false;
  uint32_t val = 0u;
  size_t i = 0u;
  for (; i < max_len && name[i] != '\0'; i++) {
    unsigned char c = (unsigned char)name[i];
    if (c < '0' || c > '9') return false;
    uint32_t digit = (uint32_t)(c - '0');
    if (val > (UINT32_MAX - digit) / 10u) return false;
    val = val * 10u + digit;
  }
  if (i == 0u || i == max_len || val > (uint32_t)INT_MAX) return false;
  *out_fd = (int)val;
  return true;
}

static bool close_fds_via_proc_self_fd(int min_fd) {
  enum { DIRENT64_RECLEN_OFF = 16, DIRENT64_NAME_OFF = 19 };
  int dir_fd = open("/proc/self/fd", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (dir_fd < 0) return false;
  union {
    uint64_t align;
    unsigned char bytes[4096];
  } buf;
  bool ok = true;
  for (;;) {
    long nread = syscall(SYS_getdents64, dir_fd, buf.bytes, sizeof(buf.bytes));
    if (nread < 0) {
      if (errno == EINTR) continue;
      ok = false;
      break;
    }
    if (nread == 0) break;
    size_t total = (size_t)nread;
    if (total > sizeof(buf.bytes)) {
      ok = false;
      break;
    }
    size_t off = 0u;
    while (off + DIRENT64_NAME_OFF <= total) {
      uint16_t reclen = 0u;
      memcpy(&reclen, buf.bytes + off + DIRENT64_RECLEN_OFF, sizeof(reclen));
      if (reclen <= DIRENT64_NAME_OFF || off + reclen > total) {
        ok = false;
        break;
      }
      const char *name_ptr = (const char *)(buf.bytes + off + DIRENT64_NAME_OFF);
      size_t name_cap = (size_t)reclen - DIRENT64_NAME_OFF;
      if (memchr(name_ptr, '\0', name_cap) == NULL) {
        ok = false;
        break;
      }
      int fd = -1;
      if (parse_decimal_fd_name(name_ptr, name_cap, &fd)) {
        if (fd >= min_fd && fd != dir_fd) close(fd);
      }
      off += reclen;
    }
    if (off != total) ok = false;
    if (!ok) break;
  }
  close(dir_fd);
  return ok;
}
#endif

void kido_sb_close_fds_from(int min_fd) {
  if (min_fd < 0) min_fd = 0;
#ifdef SYS_close_range
  if (syscall(SYS_close_range, (unsigned int)min_fd, ~0U, 0U) == 0) return;
#endif
#if defined(__linux__) && defined(SYS_getdents64)
  if (close_fds_via_proc_self_fd(min_fd)) return;
#endif
  long max_fd = sysconf(_SC_OPEN_MAX);
  if (max_fd < 0 || max_fd > 65536L) max_fd = 65536L;
  for (int fd = min_fd; fd < (int)max_fd; fd++) {
    close(fd);
  }
}

int kido_sb_move_fd_above(int fd, int min_target) {
  if (fd >= min_target) return fd;
  int moved = fcntl(fd, F_DUPFD_CLOEXEC, min_target);
  if (moved < 0) _exit(126);
  close(fd);
  return moved;
}

void kido_sb_dup2_or_exit(int oldfd, int newfd) {
  for (;;) {
    if (dup2(oldfd, newfd) >= 0) return;
    if (errno != EINTR) _exit(126);
  }
}

void kido_sb_build_allowlisted_envp(const char *const *allowlist,
                                    size_t allow_count,
                                    char **out_envp,
                                    size_t out_cap) {
  if (!out_envp || out_cap == 0u) return;
  size_t out_len = 0u;
  if (environ != NULL && allowlist != NULL) {
    for (char **ep = environ; *ep != NULL && out_len + 1u < out_cap; ep++) {
      char *entry = *ep;
      for (size_t i = 0u; i < allow_count; i++) {
        const char *key = allowlist[i];
        if (!key || key[0] == '\0') continue;
        size_t klen = strlen(key);
        if (strncmp(entry, key, klen) == 0 && entry[klen] == '=') {
          bool dup = false;
          for (size_t j = 0u; j < out_len; j++) {
            if (strncmp(out_envp[j], key, klen) == 0 && out_envp[j][klen] == '=') {
              dup = true;
              break;
            }
          }
          if (!dup) out_envp[out_len++] = entry;
          break;
        }
      }
    }
  }
  out_envp[out_len] = NULL;
}

int kido_sb_read_exact_eof(int fd, void *buf, size_t len) {
  uint8_t *p = (uint8_t *)buf;
  size_t done = 0u;
  while (done < len) {
    ssize_t r = read(fd, p + done, len - done);
    if (r < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    if (r == 0) return (done == 0u) ? 0 : -1;
    done += (size_t)r;
  }
  return 1;
}

bool kido_sb_write_all(int fd, const void *buf, size_t len) {
  const uint8_t *p = (const uint8_t *)buf;
  size_t done = 0u;
  while (done < len) {
    ssize_t w = write(fd, p + done, len - done);
    if (w < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (w == 0) return false;
    done += (size_t)w;
  }
  return true;
}

bool kido_sb_send_all_deadline(int fd,
                               const void *buf,
                               size_t len,
                               bool has_deadline,
                               uint64_t deadline_ns) {
  const uint8_t *p = (const uint8_t *)buf;
  size_t done = 0u;
  int send_flags = MSG_DONTWAIT;
#ifdef MSG_NOSIGNAL
  send_flags |= MSG_NOSIGNAL;
#endif
  while (done < len) {
    int rem_ms = -1;
    if (has_deadline) {
      uint64_t now = kido_sb_monotonic_ns();
      if (now >= deadline_ns) return false;
      uint64_t diff_ms = (deadline_ns - now) / 1000000ULL;
      rem_ms = (diff_ms > (uint64_t)INT_MAX) ? INT_MAX : (int)diff_ms;
      if (rem_ms < 1) rem_ms = 1;
    }
    struct pollfd pfd = {.fd = fd, .events = POLLOUT, .revents = 0};
    int pr = poll(&pfd, 1, rem_ms);
    if (pr < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (pr == 0) {
      if (has_deadline && kido_sb_monotonic_ns() >= deadline_ns) return false;
      continue;
    }
    if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) return false;
    ssize_t n = send(fd, p + done, len - done, send_flags);
    if (n < 0) {
      if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
      return false;
    }
    if (n == 0) return false;
    done += (size_t)n;
  }
  return true;
}

bool kido_sb_recv_all_deadline(int fd,
                               void *buf,
                               size_t len,
                               bool has_deadline,
                               uint64_t deadline_ns) {
  uint8_t *p = (uint8_t *)buf;
  size_t done = 0u;
  while (done < len) {
    int rem_ms = -1;
    if (has_deadline) {
      uint64_t now = kido_sb_monotonic_ns();
      if (now >= deadline_ns) return false;
      uint64_t diff_ms = (deadline_ns - now) / 1000000ULL;
      rem_ms = (diff_ms > (uint64_t)INT_MAX) ? INT_MAX : (int)diff_ms;
      if (rem_ms < 1) rem_ms = 1;
    }
    struct pollfd pfd = {.fd = fd, .events = POLLIN, .revents = 0};
    int pr = poll(&pfd, 1, rem_ms);
    if (pr < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (pr == 0) {
      if (has_deadline && kido_sb_monotonic_ns() >= deadline_ns) return false;
      continue;
    }
    ssize_t n = recv(fd, p + done, len - done, MSG_DONTWAIT);
    if (n < 0) {
      if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
      return false;
    }
    if (n == 0) return false;
    done += (size_t)n;
  }
  return true;
}

void kido_sb_reap_child_bounded(pid_t pid, bool kill_immediately) {
  if (pid <= 0) return;
  if (kill_immediately) (void)kill(pid, SIGKILL);
  int wst = 0;
  uint64_t deadline = kido_sb_monotonic_ns() + 250000000ULL;
  for (;;) {
    pid_t r = waitpid(pid, &wst, WNOHANG);
    if (r == pid || (r < 0 && errno == ECHILD)) return;
    if (r < 0 && errno == EINTR) continue;
    if (kido_sb_monotonic_ns() >= deadline) break;
    struct timespec ts = {.tv_sec = 0, .tv_nsec = 2000000};
    (void)nanosleep(&ts, NULL);
  }
  if (!kill_immediately) {
    (void)kill(pid, SIGKILL);
    uint64_t kill_deadline = kido_sb_monotonic_ns() + 250000000ULL;
    for (;;) {
      pid_t r = waitpid(pid, &wst, WNOHANG);
      if (r == pid || (r < 0 && errno == ECHILD)) return;
      if (r < 0 && errno == EINTR) continue;
      if (kido_sb_monotonic_ns() >= kill_deadline) break;
      struct timespec ts = {.tv_sec = 0, .tv_nsec = 2000000};
      (void)nanosleep(&ts, NULL);
    }
  }
}

bool kido_sb_apply_compiler_rlimits(uint64_t as_bytes, uint64_t fsize_bytes, uint64_t nofile) {
  struct rlimit rl_fsize = {(rlim_t)fsize_bytes, (rlim_t)fsize_bytes};
  struct rlimit rl_core = {0, 0};
  struct rlimit rl_nofile = {(rlim_t)nofile, (rlim_t)nofile};
  if (setrlimit(RLIMIT_FSIZE, &rl_fsize) != 0) return false;
  if (setrlimit(RLIMIT_CORE, &rl_core) != 0) return false;
  if (setrlimit(RLIMIT_NOFILE, &rl_nofile) != 0) return false;
#if !defined(KIDO_SB_ASAN_BUILD) && defined(RLIMIT_AS)
  if (as_bytes > 0ULL) {
    struct rlimit rl_as = {(rlim_t)as_bytes, (rlim_t)as_bytes};
    if (setrlimit(RLIMIT_AS, &rl_as) != 0) return false;
  }
#else
  (void)as_bytes;
#endif
  return true;
}

static bool create_cloexec_socketpair(int sv[2]) {
#ifdef SOCK_CLOEXEC
  return socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0;
#else
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return false;
  if (fcntl(sv[0], F_SETFD, FD_CLOEXEC) != 0 || fcntl(sv[1], F_SETFD, FD_CLOEXEC) != 0) {
    close(sv[0]);
    close(sv[1]);
    return false;
  }
  return true;
#endif
}

static bool create_cloexec_pipe(int pfd[2]) {
#ifdef __linux__
  return pipe2(pfd, O_CLOEXEC) == 0;
#else
  if (pipe(pfd) != 0) return false;
  if (fcntl(pfd[0], F_SETFD, FD_CLOEXEC) != 0 || fcntl(pfd[1], F_SETFD, FD_CLOEXEC) != 0) {
    close(pfd[0]);
    close(pfd[1]);
    return false;
  }
  return true;
#endif
}

bool kido_sb_spawn_reexec_child(const char *exe_path,
                                const char *mode_flag,
                                char *const envp[],
                                bool apply_compiler_rlimits,
                                pid_t *out_pid,
                                int *out_fd) {
  if (!exe_path || exe_path[0] == '\0' || !mode_flag || !out_pid || !out_fd) return false;
  int sv[2] = {-1, -1};
  if (!create_cloexec_socketpair(sv)) return false;

  pid_t parent_pid = getpid();
  pid_t pid = fork();
  if (pid < 0) {
    close(sv[0]);
    close(sv[1]);
    return false;
  }
  if (pid == 0) {
    close(sv[0]);
#ifdef __linux__
    if (prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) != 0) _exit(126);
    if (getppid() != parent_pid) _exit(127);
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) _exit(126);
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) _exit(126);
#else
    if (getppid() != parent_pid) _exit(127);
#endif
    int sock_src = kido_sb_move_fd_above(sv[1], 4);
    int devnull = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (devnull < 0) _exit(126);
    int dn_src = kido_sb_move_fd_above(devnull, 4);
    kido_sb_dup2_or_exit(dn_src, STDIN_FILENO);
    kido_sb_dup2_or_exit(dn_src, STDOUT_FILENO);
    kido_sb_dup2_or_exit(dn_src, STDERR_FILENO);
    kido_sb_dup2_or_exit(sock_src, 3);
    if (fcntl(3, F_SETFD, 0) < 0) _exit(126);
    kido_sb_close_fds_from(4);

    if (apply_compiler_rlimits) {
      if (!kido_sb_apply_compiler_rlimits(2048ULL << 20, 0ULL, 64ULL)) _exit(126);
    }

    char *argv[] = {(char *)exe_path, (char *)mode_flag, (char *)"--sandbox-fd", (char *)"3", NULL};
    execve(exe_path, argv, envp);
    _exit(127);
  }

  close(sv[1]);
  int fl = fcntl(sv[0], F_GETFL, 0);
  if (fl >= 0) (void)fcntl(sv[0], F_SETFL, fl | O_NONBLOCK);
  *out_pid = pid;
  *out_fd = sv[0];
  return true;
}

bool kido_sb_validate_glsl_no_includes(const char *glsl, size_t len) {
  if (!glsl || len == 0u || len > KIDO_SB_MAX_GLSL_BYTES) return false;
  if (memchr(glsl, '\0', len) != NULL) return false;
  static const char *const k_bad_tokens[] = {
      "GL_GOOGLE_include_directive",
      "GL_GOOGLE_cpp_style_line_directive",
      "GL_ARB_shading_language_include",
      "include_directive",
  };
  for (size_t ti = 0u; ti < sizeof(k_bad_tokens) / sizeof(k_bad_tokens[0]); ti++) {
    const char *tok = k_bad_tokens[ti];
    size_t tlen = strlen(tok);
    if (tlen <= len) {
      for (size_t pos = 0u; pos <= len - tlen; pos++) {
        if (glsl[pos] == tok[0] && memcmp(glsl + pos, tok, tlen) == 0) return false;
      }
    }
  }
  size_t i = 0u;
  while (i < len) {
    while (i < len && (glsl[i] == ' ' || glsl[i] == '\t' || glsl[i] == '\r')) i++;
    if (i < len && glsl[i] == '#') {
      i++;
      while (i < len && (glsl[i] == ' ' || glsl[i] == '\t')) i++;
      if (len - i >= 7u && memcmp(glsl + i, "include", 7u) == 0) {
        size_t after = i + 7u;
        if (after == len || glsl[after] == ' ' || glsl[after] == '\t' ||
            glsl[after] == '"' || glsl[after] == '<' || glsl[after] == '\r' ||
            glsl[after] == '\n') {
          return false;
        }
      }
      if (len - i >= 4u && memcmp(glsl + i, "line", 4u) == 0) {
        size_t j = i + 4u;
        if (j < len && (glsl[j] == ' ' || glsl[j] == '\t')) {
          while (j < len && glsl[j] != '\n') {
            if (glsl[j] == '"') return false;
            j++;
          }
        }
      }
    }
    while (i < len && glsl[i] != '\n') i++;
    if (i < len && glsl[i] == '\n') i++;
  }
  return true;
}

static bool make_glslang_temp_dir(char *out, size_t out_cap) {
  const char *base = getenv("TMPDIR");
  if (!base || base[0] != '/') base = "/tmp";
  size_t blen = strlen(base);
  while (blen > 1u && base[blen - 1u] == '/') blen--;
  int n = (blen == 1u && base[0] == '/')
              ? snprintf(out, out_cap, "/kido-vk-XXXXXX")
              : snprintf(out, out_cap, "%.*s/kido-vk-XXXXXX", (int)blen, base);
  if (n <= 0 || (size_t)n >= out_cap) {
    errno = ENAMETOOLONG;
    return false;
  }
  return mkdtemp(out) != NULL;
}

bool kido_sb_compile_glsl_to_spirv(const char *glslang_path,
                                   const char *glsl,
                                   size_t glsl_len,
                                   uint32_t fn_type,
                                   uint64_t compile_timeout_ms,
                                   uint32_t **out_words,
                                   size_t *out_bytes,
                                   char *err_buf,
                                   size_t err_cap) {
  if (out_words) *out_words = NULL;
  if (out_bytes) *out_bytes = 0u;
  if (!out_words || !out_bytes) return false;
  if (!glslang_path || glslang_path[0] == '\0') {
    if (err_buf && err_cap) snprintf(err_buf, err_cap, "glslangValidator not found in PATH");
    return false;
  }
  if (!kido_sb_validate_glsl_no_includes(glsl, glsl_len)) {
    if (err_buf && err_cap) {
      snprintf(err_buf, err_cap, "GLSL contains forbidden preprocessor directive");
    }
    return false;
  }

  const char *stage_flag = "comp";
  const char *ext = "comp";
  if (fn_type == KIDO_SB_STAGE_VERTEX) {
    stage_flag = "vert";
    ext = "vert";
  } else if (fn_type == KIDO_SB_STAGE_FRAGMENT) {
    stage_flag = "frag";
    ext = "frag";
  }

  char tmp_dir[PATH_MAX];
  if (!make_glslang_temp_dir(tmp_dir, sizeof(tmp_dir))) {
    if (err_buf && err_cap) snprintf(err_buf, err_cap, "mkdtemp failed: %s", strerror(errno));
    return false;
  }

  char comp_path[PATH_MAX];
  char spv_path[PATH_MAX];
  int cn = snprintf(comp_path, sizeof(comp_path), "%s/in.%s", tmp_dir, ext);
  int sn = snprintf(spv_path, sizeof(spv_path), "%s/out.spv", tmp_dir);
  if (cn <= 0 || (size_t)cn >= sizeof(comp_path) || sn <= 0 || (size_t)sn >= sizeof(spv_path)) {
    rmdir(tmp_dir);
    if (err_buf && err_cap) snprintf(err_buf, err_cap, "temp shader path exceeds PATH_MAX");
    return false;
  }

  int cfd = open(comp_path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
  if (cfd < 0) {
    rmdir(tmp_dir);
    if (err_buf && err_cap) {
      snprintf(err_buf, err_cap, "open(in.%s) failed: %s", ext, strerror(errno));
    }
    return false;
  }
  bool wok = kido_sb_write_all(cfd, glsl, glsl_len);
  close(cfd);
  if (!wok) {
    unlink(comp_path);
    rmdir(tmp_dir);
    if (err_buf && err_cap) snprintf(err_buf, err_cap, "failed writing GLSL temp file");
    return false;
  }

  int pfd[2];
  if (!create_cloexec_pipe(pfd)) {
    unlink(comp_path);
    rmdir(tmp_dir);
    if (err_buf && err_cap) snprintf(err_buf, err_cap, "pipe creation failed");
    return false;
  }

  static const char *const k_glsl_env_allowlist[] = {"PATH", "TMPDIR"};
  char *glsl_envp[(sizeof(k_glsl_env_allowlist) / sizeof(k_glsl_env_allowlist[0])) + 1u];
  kido_sb_build_allowlisted_envp(k_glsl_env_allowlist,
                                 sizeof(k_glsl_env_allowlist) / sizeof(k_glsl_env_allowlist[0]),
                                 glsl_envp,
                                 sizeof(glsl_envp) / sizeof(glsl_envp[0]));

  pid_t parent_pid = getpid();
  pid_t pid = fork();
  if (pid < 0) {
    close(pfd[0]);
    close(pfd[1]);
    unlink(comp_path);
    rmdir(tmp_dir);
    if (err_buf && err_cap) snprintf(err_buf, err_cap, "fork(glslangValidator) failed");
    return false;
  }
  if (pid == 0) {
    close(pfd[0]);
#ifdef __linux__
    if (prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) != 0) _exit(126);
    if (getppid() != parent_pid) _exit(1);
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) _exit(126);
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) _exit(126);
#else
    if (getppid() != parent_pid) _exit(1);
#endif
    int out_src = kido_sb_move_fd_above(pfd[1], 3);
    int devnull = open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (devnull < 0) _exit(126);
    int dn_src = kido_sb_move_fd_above(devnull, 3);
    kido_sb_dup2_or_exit(dn_src, STDIN_FILENO);
    kido_sb_dup2_or_exit(out_src, STDOUT_FILENO);
    kido_sb_dup2_or_exit(out_src, STDERR_FILENO);
    kido_sb_close_fds_from(3);

    uint64_t eff_ms = compile_timeout_ms ? compile_timeout_ms : KIDO_SB_DEF_TIMEOUT_MS;
    uint64_t secs = (eff_ms / 1000ULL) + ((eff_ms % 1000ULL) ? 1ULL : 0ULL);
    if (secs < (uint64_t)RLIM_INFINITY) {
      struct rlimit rl_cpu = {(rlim_t)secs, (rlim_t)secs};
      if (setrlimit(RLIMIT_CPU, &rl_cpu) != 0) _exit(126);
    }
    if (!kido_sb_apply_compiler_rlimits(512ULL << 20, 32ULL << 20, 64ULL)) _exit(126);
#ifdef __linux__
    if (!kido_sb_install_glslang_confinement(glslang_path, tmp_dir)) _exit(126);
#endif
    char *argv[] = {(char *)glslang_path,
                    (char *)"-V",
                    (char *)"--target-env",
                    (char *)"vulkan1.3",
                    (char *)"-S",
                    (char *)stage_flag,
                    (char *)"-o",
                    spv_path,
                    comp_path,
                    NULL};
    execve(glslang_path, argv, glsl_envp);
    _exit(127);
  }

  close(pfd[1]);
  bool has_deadline = (compile_timeout_ms > 0ULL);
  uint64_t deadline = has_deadline ? kido_sb_deadline_from_ms(compile_timeout_ms) : 0ULL;
  bool timed_out = false;
  for (;;) {
    int rem_ms = -1;
    if (has_deadline) {
      uint64_t now = kido_sb_monotonic_ns();
      if (now >= deadline) {
        timed_out = true;
        break;
      }
      uint64_t diff_ms = (deadline - now) / 1000000ULL;
      rem_ms = (diff_ms > (uint64_t)INT_MAX) ? INT_MAX : (int)diff_ms;
      if (rem_ms < 1) rem_ms = 1;
    }
    struct pollfd p = {.fd = pfd[0], .events = POLLIN, .revents = 0};
    int pr = poll(&p, 1, rem_ms);
    if (pr < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (pr == 0 && has_deadline) {
      if (kido_sb_monotonic_ns() >= deadline) {
        timed_out = true;
        break;
      }
      continue;
    }
    char chunk[512];
    ssize_t r = read(pfd[0], chunk, sizeof(chunk));
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) break;
  }
  close(pfd[0]);

  int status = 0;
  if (timed_out) {
    kill(pid, SIGKILL);
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
  } else if (has_deadline) {
    for (;;) {
      pid_t wr = waitpid(pid, &status, WNOHANG);
      if (wr == pid) break;
      if (wr < 0) {
        if (errno == EINTR) continue;
        kill(pid, SIGKILL);
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
        break;
      }
      if (kido_sb_monotonic_ns() >= deadline) {
        timed_out = true;
        kill(pid, SIGKILL);
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
        break;
      }
      (void)poll(NULL, 0, 1);
    }
  } else {
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
  }
  unlink(comp_path);

  if (timed_out) {
    unlink(spv_path);
    rmdir(tmp_dir);
    if (err_buf && err_cap) snprintf(err_buf, err_cap, "glslangValidator timed out");
    return false;
  }
  if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
    unlink(spv_path);
    rmdir(tmp_dir);
    if (err_buf && err_cap) {
      if (WIFSIGNALED(status)) {
        snprintf(err_buf, err_cap, "glslangValidator terminated by signal %d", WTERMSIG(status));
      } else if (WIFEXITED(status)) {
        snprintf(err_buf, err_cap, "glslangValidator failed (exit %d)", WEXITSTATUS(status));
      } else {
        snprintf(err_buf, err_cap, "glslangValidator failed");
      }
    }
    return false;
  }

  int sfd = open(spv_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  unlink(spv_path);
  rmdir(tmp_dir);
  if (sfd < 0) {
    if (err_buf && err_cap) snprintf(err_buf, err_cap, "failed to open compiled SPIR-V");
    return false;
  }
  struct stat st;
  if (fstat(sfd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 20 || (st.st_size & 3) != 0 ||
      (size_t)st.st_size > KIDO_SB_MAX_SPIRV_BYTES) {
    close(sfd);
    if (err_buf && err_cap) snprintf(err_buf, err_cap, "invalid SPIR-V output size");
    return false;
  }
  uint32_t *words = (uint32_t *)malloc((size_t)st.st_size);
  if (!words || kido_sb_read_exact_eof(sfd, words, (size_t)st.st_size) != 1 ||
      words[0] != 0x07230203u) {
    free(words);
    close(sfd);
    if (err_buf && err_cap) snprintf(err_buf, err_cap, "failed reading SPIR-V bytes");
    return false;
  }
  close(sfd);
  *out_words = words;
  *out_bytes = (size_t)st.st_size;
  return true;
}
