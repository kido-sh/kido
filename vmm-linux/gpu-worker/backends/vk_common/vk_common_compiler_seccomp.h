/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Shared seccomp-bpf and Landlock confinement for isolated shader compiler
 * helper processes and glslangValidator subprocesses in KMTL GPU workers.
 */
#ifndef KIDO_VK_COMMON_COMPILER_SECCOMP_H
#define KIDO_VK_COMMON_COMPILER_SECCOMP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Binary-compatible with Linux struct sock_filter (8 bytes). */
typedef struct {
  uint16_t code;
  uint8_t jt;
  uint8_t jf;
  uint32_t k;
} kido_sb_bpf_insn_t;

_Static_assert(sizeof(kido_sb_bpf_insn_t) == 8u,
               "kido_sb_bpf_insn_t must match struct sock_filter");

/* Binary-compatible with Linux struct seccomp_data (64 bytes). */
typedef struct {
  int32_t nr;
  uint32_t arch;
  uint64_t instruction_pointer;
  uint64_t args[6];
} kido_sb_seccomp_data_t;

_Static_assert(sizeof(kido_sb_seccomp_data_t) == 64u,
               "kido_sb_seccomp_data_t must match struct seccomp_data");

/* Linux seccomp return actions (exact kernel UAPI constants). */
#define KIDO_SB_SECCOMP_RET_KILL_PROCESS 0x80000000u
#define KIDO_SB_SECCOMP_RET_KILL_THREAD  0x00000000u
#define KIDO_SB_SECCOMP_RET_ERRNO_BASE   0x00050000u
#define KIDO_SB_SECCOMP_RET_DATA         0x0000ffffu
#define KIDO_SB_SECCOMP_RET_ALLOW        0x7fff0000u

/* Linux AUDIT_ARCH_* and x32 ABI bit constants. */
#define KIDO_SB_AUDIT_ARCH_X86_64  0xC000003Eu
#define KIDO_SB_AUDIT_ARCH_AARCH64 0xC00000B7u
#define KIDO_SB_X32_SYSCALL_BIT    0x40000000u

/* Linux PROT_* constants (identical on x86_64 and aarch64). */
#define KIDO_SB_PROT_READ  0x1u
#define KIDO_SB_PROT_WRITE 0x2u
#define KIDO_SB_PROT_EXEC  0x4u

/* Linux errno values used in seccomp ERRNO actions (identical on x86_64 and aarch64). */
#define KIDO_SB_ERRNO_EPERM  1u
#define KIDO_SB_ERRNO_EACCES 13u
#define KIDO_SB_ERRNO_ENOTTY 25u
#define KIDO_SB_ERRNO_ENOSYS 38u

#define KIDO_SB_BPF_MAX_INSNS 256u

/*
 * Build the strict seccomp-bpf program for pure in-memory shader compiler
 * helper processes: verifies audit arch, rejects x32 ABI, forbids PROT_EXEC
 * on mmap and mprotect, allows only in-memory IPC/allocator syscalls, denies
 * benign runtime probes with errno, and kills on all other syscalls.
 */
bool kido_sb_build_compiler_bpf(uint32_t audit_arch,
                                kido_sb_bpf_insn_t *out_insns,
                                size_t cap,
                                size_t *out_len);

/*
 * Build the seccomp-bpf program for isolated glslangValidator subprocesses:
 * verifies audit arch, rejects x32 ABI, forbids simultaneous PROT_WRITE|PROT_EXEC
 * on mmap and mprotect, allows execve + single-threaded compile syscalls,
 * denies benign libc probes with errno, and kills on all other syscalls.
 */
bool kido_sb_build_glslang_bpf(uint32_t audit_arch,
                               kido_sb_bpf_insn_t *out_insns,
                               size_t cap,
                               size_t *out_len);

/* Host-portable cBPF evaluator for verifying generated seccomp filters in tests. */
uint32_t kido_sb_eval_bpf(const kido_sb_bpf_insn_t *insns,
                          size_t len,
                          const kido_sb_seccomp_data_t *data);

/*
 * Install a seccomp-bpf filter on Linux. When use_tsync is true, applies with
 * SECCOMP_FILTER_FLAG_TSYNC across all threads (falling back to prctl only if
 * SYS_seccomp returns ENOSYS). When retry_kill_thread is true, retries with
 * SECCOMP_RET_KILL_THREAD if the kernel rejects SECCOMP_RET_KILL_PROCESS.
 */
bool kido_sb_apply_seccomp_prog(kido_sb_bpf_insn_t *insns,
                                size_t len,
                                bool use_tsync,
                                bool retry_kill_thread);

/*
 * Install a zero-path Landlock ruleset denying all filesystem path operations.
 * Returns true on Linux when applied or when kernel lacks Landlock (ENOSYS/EOPNOTSUPP).
 */
bool kido_sb_install_deny_all_landlock(void);

/*
 * Install a scoped Landlock ruleset for glslangValidator allowing read+exec
 * on the validator binary and system library directories, read-only on loader
 * configs, and non-executable read/write inside tmp_dir.
 */
bool kido_sb_install_glslang_landlock(const char *glslang_path, const char *tmp_dir);

/*
 * Apply full confinement (PR_SET_NO_NEW_PRIVS + deny-all Landlock + strict
 * no-PROT_EXEC seccomp-bpf) inside an in-memory shader compiler helper process.
 */
bool kido_sb_install_compiler_confinement(bool use_tsync);

/*
 * Apply full confinement (PR_SET_NO_NEW_PRIVS + scoped Landlock + W^X
 * glslangValidator seccomp-bpf) before execve(glslangValidator).
 */
bool kido_sb_install_glslang_confinement(const char *glslang_path, const char *tmp_dir);

#ifdef __cplusplus
}
#endif

#endif /* KIDO_VK_COMMON_COMPILER_SECCOMP_H */
