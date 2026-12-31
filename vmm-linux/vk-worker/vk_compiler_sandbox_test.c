/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests for shared vk_common compiler sandbox seccomp-bpf W^X filters,
 * Landlock/seccomp kernel confinement, GLSL preprocessor validation, and
 * bounded-deadline IPC helpers.
 */
#define _GNU_SOURCE

#include "vk_common_compiler_sandbox.h"
#include "vk_common_compiler_seccomp.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static uint32_t ret_errno(uint32_t err) {
  return KIDO_SB_SECCOMP_RET_ERRNO_BASE | (err & KIDO_SB_SECCOMP_RET_DATA);
}

static void verify_compiler_bpf_arch(uint32_t arch,
                                     uint32_t sys_read,
                                     uint32_t sys_mmap,
                                     uint32_t sys_mprotect,
                                     uint32_t sys_openat,
                                     uint32_t sys_ioctl,
                                     uint32_t sys_socket,
                                     uint32_t sys_execve,
                                     uint32_t sys_tgkill) {
  kido_sb_bpf_insn_t prog[KIDO_SB_BPF_MAX_INSNS];
  size_t len = 0u;
  assert(kido_sb_build_compiler_bpf(arch, prog, KIDO_SB_BPF_MAX_INSNS, &len));
  assert(len > 16u && len <= KIDO_SB_BPF_MAX_INSNS);

  kido_sb_seccomp_data_t d;
  memset(&d, 0, sizeof(d));
  d.arch = arch;

  /* Allowed in-memory IPC syscall. */
  d.nr = (int32_t)sys_read;
  assert(kido_sb_eval_bpf(prog, len, &d) == KIDO_SB_SECCOMP_RET_ALLOW);

  /* mmap without PROT_EXEC allowed; any PROT_EXEC or high-32-bit prot denied with EPERM. */
  d.nr = (int32_t)sys_mmap;
  d.args[2] = KIDO_SB_PROT_READ | KIDO_SB_PROT_WRITE;
  assert(kido_sb_eval_bpf(prog, len, &d) == KIDO_SB_SECCOMP_RET_ALLOW);
  d.args[2] = KIDO_SB_PROT_EXEC;
  assert(kido_sb_eval_bpf(prog, len, &d) == ret_errno(KIDO_SB_ERRNO_EPERM));
  d.args[2] = KIDO_SB_PROT_READ | KIDO_SB_PROT_EXEC;
  assert(kido_sb_eval_bpf(prog, len, &d) == ret_errno(KIDO_SB_ERRNO_EPERM));
  d.args[2] = KIDO_SB_PROT_WRITE | KIDO_SB_PROT_EXEC;
  assert(kido_sb_eval_bpf(prog, len, &d) == ret_errno(KIDO_SB_ERRNO_EPERM));
  d.args[2] = (1ULL << 32) | KIDO_SB_PROT_READ;
  assert(kido_sb_eval_bpf(prog, len, &d) == ret_errno(KIDO_SB_ERRNO_EPERM));

  /* mprotect without PROT_EXEC allowed; any PROT_EXEC or high-32-bit prot denied with EPERM. */
  d.nr = (int32_t)sys_mprotect;
  d.args[2] = KIDO_SB_PROT_READ | KIDO_SB_PROT_WRITE;
  assert(kido_sb_eval_bpf(prog, len, &d) == KIDO_SB_SECCOMP_RET_ALLOW);
  d.args[2] = KIDO_SB_PROT_EXEC;
  assert(kido_sb_eval_bpf(prog, len, &d) == ret_errno(KIDO_SB_ERRNO_EPERM));
  d.args[2] = KIDO_SB_PROT_READ | KIDO_SB_PROT_EXEC;
  assert(kido_sb_eval_bpf(prog, len, &d) == ret_errno(KIDO_SB_ERRNO_EPERM));
  d.args[2] = (1ULL << 33) | KIDO_SB_PROT_READ;
  assert(kido_sb_eval_bpf(prog, len, &d) == ret_errno(KIDO_SB_ERRNO_EPERM));
  d.args[2] = 0ULL;

  /* Benign probes return errno; forbidden process-control syscalls kill. */
  d.nr = (int32_t)sys_openat;
  assert(kido_sb_eval_bpf(prog, len, &d) == ret_errno(KIDO_SB_ERRNO_EACCES));
  d.nr = (int32_t)sys_ioctl;
  assert(kido_sb_eval_bpf(prog, len, &d) == ret_errno(KIDO_SB_ERRNO_ENOTTY));
  d.nr = (int32_t)sys_socket;
  assert(kido_sb_eval_bpf(prog, len, &d) == ret_errno(KIDO_SB_ERRNO_EPERM));
  d.nr = (int32_t)sys_execve;
  assert(kido_sb_eval_bpf(prog, len, &d) == KIDO_SB_SECCOMP_RET_KILL_PROCESS);
  d.nr = (int32_t)sys_tgkill;
  assert(kido_sb_eval_bpf(prog, len, &d) == KIDO_SB_SECCOMP_RET_KILL_PROCESS);

  if (arch == KIDO_SB_AUDIT_ARCH_X86_64) {
    d.nr = (int32_t)(KIDO_SB_X32_SYSCALL_BIT | sys_read);
    assert(kido_sb_eval_bpf(prog, len, &d) == KIDO_SB_SECCOMP_RET_KILL_PROCESS);
  }

  /* Wrong audit arch kills unconditionally. */
  d.arch = (arch == KIDO_SB_AUDIT_ARCH_X86_64) ? KIDO_SB_AUDIT_ARCH_AARCH64
                                               : KIDO_SB_AUDIT_ARCH_X86_64;
  d.nr = (int32_t)sys_read;
  assert(kido_sb_eval_bpf(prog, len, &d) == KIDO_SB_SECCOMP_RET_KILL_PROCESS);
}

static void verify_glslang_bpf_arch(uint32_t arch,
                                    uint32_t sys_execve,
                                    uint32_t sys_mmap,
                                    uint32_t sys_mprotect,
                                    uint32_t sys_socket,
                                    uint32_t sys_clone) {
  kido_sb_bpf_insn_t prog[KIDO_SB_BPF_MAX_INSNS];
  size_t len = 0u;
  assert(kido_sb_build_glslang_bpf(arch, prog, KIDO_SB_BPF_MAX_INSNS, &len));
  assert(len > 16u && len <= KIDO_SB_BPF_MAX_INSNS);

  kido_sb_seccomp_data_t d;
  memset(&d, 0, sizeof(d));
  d.arch = arch;

  d.nr = (int32_t)sys_execve;
  assert(kido_sb_eval_bpf(prog, len, &d) == KIDO_SB_SECCOMP_RET_ALLOW);

  /* Dynamic loader needs read-only PROT_EXEC; simultaneous RWX is rejected with EPERM. */
  d.nr = (int32_t)sys_mmap;
  d.args[2] = KIDO_SB_PROT_READ | KIDO_SB_PROT_EXEC;
  assert(kido_sb_eval_bpf(prog, len, &d) == KIDO_SB_SECCOMP_RET_ALLOW);
  d.args[2] = KIDO_SB_PROT_READ | KIDO_SB_PROT_WRITE;
  assert(kido_sb_eval_bpf(prog, len, &d) == KIDO_SB_SECCOMP_RET_ALLOW);
  d.args[2] = KIDO_SB_PROT_WRITE | KIDO_SB_PROT_EXEC;
  assert(kido_sb_eval_bpf(prog, len, &d) == ret_errno(KIDO_SB_ERRNO_EPERM));
  d.args[2] = (1ULL << 32) | KIDO_SB_PROT_READ;
  assert(kido_sb_eval_bpf(prog, len, &d) == ret_errno(KIDO_SB_ERRNO_EPERM));

  d.nr = (int32_t)sys_mprotect;
  d.args[2] = KIDO_SB_PROT_READ;
  assert(kido_sb_eval_bpf(prog, len, &d) == KIDO_SB_SECCOMP_RET_ALLOW);
  d.args[2] = KIDO_SB_PROT_WRITE | KIDO_SB_PROT_EXEC;
  assert(kido_sb_eval_bpf(prog, len, &d) == ret_errno(KIDO_SB_ERRNO_EPERM));
  d.args[2] = 0ULL;

  d.nr = (int32_t)sys_clone;
  assert(kido_sb_eval_bpf(prog, len, &d) == ret_errno(KIDO_SB_ERRNO_EPERM));
  d.nr = (int32_t)sys_socket;
  assert(kido_sb_eval_bpf(prog, len, &d) == KIDO_SB_SECCOMP_RET_KILL_PROCESS);
}

static void test_seccomp_bpf_wx_filters(void) {
  verify_compiler_bpf_arch(KIDO_SB_AUDIT_ARCH_X86_64, 0u, 9u, 10u, 257u, 16u, 41u, 59u, 234u);
  verify_compiler_bpf_arch(KIDO_SB_AUDIT_ARCH_AARCH64, 63u, 222u, 226u, 56u, 29u, 198u, 221u, 131u);
  verify_glslang_bpf_arch(KIDO_SB_AUDIT_ARCH_X86_64, 59u, 9u, 10u, 41u, 56u);
  verify_glslang_bpf_arch(KIDO_SB_AUDIT_ARCH_AARCH64, 221u, 222u, 226u, 198u, 220u);

  kido_sb_bpf_insn_t prog[KIDO_SB_BPF_MAX_INSNS];
  size_t len = 0u;
  assert(!kido_sb_build_compiler_bpf(0x12345678u, prog, KIDO_SB_BPF_MAX_INSNS, &len));
  assert(!kido_sb_build_glslang_bpf(0x12345678u, prog, KIDO_SB_BPF_MAX_INSNS, &len));
  printf("[PASS] test_seccomp_bpf_wx_filters\n");
}

static void test_glsl_validation_and_ipc(void) {
  static const char k_valid_glsl[] =
      "#version 450\n"
      "layout(local_size_x = 1) in;\n"
      "layout(set = 0, binding = 0) buffer OutBuf { uint v[]; } out_buf;\n"
      "void main() { out_buf.v[gl_GlobalInvocationID.x] = 42u; }\n";
  assert(kido_sb_validate_glsl_no_includes(k_valid_glsl, sizeof(k_valid_glsl) - 1u));

  static const char k_inc_glsl[] = "#version 450\n#include \"/etc/passwd\"\nvoid main() {}\n";
  assert(!kido_sb_validate_glsl_no_includes(k_inc_glsl, sizeof(k_inc_glsl) - 1u));

  static const char k_ext_glsl[] =
      "#version 450\n#extension GL_GOOGLE_include_directive : require\nvoid main() {}\n";
  assert(!kido_sb_validate_glsl_no_includes(k_ext_glsl, sizeof(k_ext_glsl) - 1u));

  static const char k_line_glsl[] = "#version 450\n#line 1 \"/etc/shadow\"\nvoid main() {}\n";
  assert(!kido_sb_validate_glsl_no_includes(k_line_glsl, sizeof(k_line_glsl) - 1u));

  char nul_glsl[] = "#version 450\0void main() {}";
  assert(!kido_sb_validate_glsl_no_includes(nul_glsl, sizeof(nul_glsl) - 1u));

  /* Verify bounded-deadline socketpair roundtrip. */
  int sv[2] = {-1, -1};
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
  uint64_t deadline = kido_sb_deadline_from_ms(5000ULL);
  const char msg[] = "kido-compiler-sandbox-ipc";
  char rx[64] = {0};
  assert(kido_sb_send_all_deadline(sv[0], msg, sizeof(msg), true, deadline));
  assert(kido_sb_recv_all_deadline(sv[1], rx, sizeof(msg), true, deadline));
  assert(memcmp(msg, rx, sizeof(msg)) == 0);
  close(sv[0]);
  close(sv[1]);

  /* If glslangValidator is present, verify confined GLSL -> SPIR-V compile & invalid rejection. */
  char glslang[4096] = {0};
  kido_sb_resolve_glslang_path(glslang, sizeof(glslang));
  if (glslang[0] != '\0') {
    uint32_t *words = NULL;
    size_t bytes = 0u;
    char err[256] = {0};
    assert(kido_sb_compile_glsl_to_spirv(glslang, k_valid_glsl, sizeof(k_valid_glsl) - 1u,
                                         KIDO_SB_STAGE_COMPUTE, 10000ULL, &words, &bytes, err,
                                         sizeof(err)));
    assert(words != NULL && bytes >= 20u && (bytes & 3u) == 0u && words[0] == 0x07230203u);
    free(words);

    static const char k_bad_glsl[] = "#version 450\nvoid main() { syntax error @@@ }\n";
    words = NULL;
    bytes = 0u;
    assert(!kido_sb_compile_glsl_to_spirv(glslang, k_bad_glsl, sizeof(k_bad_glsl) - 1u,
                                          KIDO_SB_STAGE_COMPUTE, 10000ULL, &words, &bytes, err,
                                          sizeof(err)));
    assert(words == NULL);
  }
  printf("[PASS] test_glsl_validation_and_ipc\n");
}

#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))
static void test_linux_live_compiler_confinement(void) {
  int sv[2] = {-1, -1};
  assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0);

  pid_t pid = fork();
  assert(pid >= 0);
  if (pid == 0) {
    close(sv[0]);
    if (!kido_sb_install_compiler_confinement(true)) _exit(10);

    /* Tell parent confinement is active so it can verify Seccomp: 2 in /proc/<pid>/status. */
    uint8_t ready = 1u;
    if (!kido_sb_write_all(sv[1], &ready, 1u)) _exit(11);
    uint8_t go = 0u;
    if (kido_sb_read_exact_eof(sv[1], &go, 1u) != 1 || go != 2u) _exit(12);

    /* RW anonymous mmap must succeed. */
    void *rw = mmap(NULL, 4096u, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (rw == MAP_FAILED) _exit(13);

    /* Any PROT_EXEC mmap must be rejected with EPERM. */
    errno = 0;
    void *rx = mmap(NULL, 4096u, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (rx != MAP_FAILED || errno != EPERM) _exit(14);

    errno = 0;
    void *rwx =
        mmap(NULL, 4096u, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (rwx != MAP_FAILED || errno != EPERM) _exit(15);

    /* Any PROT_EXEC mprotect must be rejected with EPERM; non-exec mprotect succeeds. */
    errno = 0;
    if (mprotect(rw, 4096u, PROT_READ | PROT_EXEC) == 0 || errno != EPERM) _exit(16);
    if (mprotect(rw, 4096u, PROT_READ) != 0) _exit(17);
    (void)munmap(rw, 4096u);

    /* Filesystem opens and sockets must be denied cleanly. */
    errno = 0;
    if (open("/etc/passwd", O_RDONLY) >= 0 || (errno != EACCES && errno != EPERM)) _exit(18);
    errno = 0;
    if (socket(AF_UNIX, SOCK_STREAM, 0) >= 0 || errno != EPERM) _exit(19);

    uint8_t ok = 0x5Au;
    (void)kido_sb_write_all(sv[1], &ok, 1u);
    close(sv[1]);
    _exit(0);
  }

  close(sv[1]);
  uint8_t ready = 0u;
  assert(kido_sb_read_exact_eof(sv[0], &ready, 1u) == 1 && ready == 1u);

  /* Verify kernel reports Seccomp: 2 (SECCOMP_MODE_FILTER) for the live child. */
  char st_path[128];
  snprintf(st_path, sizeof(st_path), "/proc/%ld/status", (long)pid);
  int st_fd = open(st_path, O_RDONLY | O_CLOEXEC);
  assert(st_fd >= 0);
  char st_buf[4096];
  ssize_t st_n = read(st_fd, st_buf, sizeof(st_buf) - 1u);
  close(st_fd);
  assert(st_n > 0);
  st_buf[st_n] = '\0';
  assert(strstr(st_buf, "Seccomp:\t2\n") != NULL);

  uint8_t go = 2u;
  assert(kido_sb_write_all(sv[0], &go, 1u));
  uint8_t child_ok = 0u;
  assert(kido_sb_read_exact_eof(sv[0], &child_ok, 1u) == 1 && child_ok == 0x5Au);
  close(sv[0]);

  int wst = 0;
  assert(waitpid(pid, &wst, 0) == pid);
  assert(WIFEXITED(wst) && WEXITSTATUS(wst) == 0);
  printf("[PASS] test_linux_live_compiler_confinement\n");
}
#endif

int main(void) {
  test_seccomp_bpf_wx_filters();
  test_glsl_validation_and_ipc();
#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))
  test_linux_live_compiler_confinement();
#endif
  printf("vk_compiler_sandbox_test: ALL PASSED\n");
  return 0;
}
