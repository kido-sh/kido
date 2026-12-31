/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#define _GNU_SOURCE

#include "vk_common_compiler_seccomp.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#endif

/* Classic BPF instruction encodings (Linux ABI). */
#define KIDO_BPF_LD   0x00u
#define KIDO_BPF_ALU  0x04u
#define KIDO_BPF_JMP  0x05u
#define KIDO_BPF_RET  0x06u
#define KIDO_BPF_W    0x00u
#define KIDO_BPF_ABS  0x20u
#define KIDO_BPF_AND  0x50u
#define KIDO_BPF_JEQ  0x10u
#define KIDO_BPF_JGE  0x30u
#define KIDO_BPF_JSET 0x40u
#define KIDO_BPF_K    0x00u

#ifdef __linux__
_Static_assert(sizeof(kido_sb_bpf_insn_t) == sizeof(struct sock_filter),
               "sock_filter size mismatch");
_Static_assert(sizeof(kido_sb_seccomp_data_t) == sizeof(struct seccomp_data),
               "seccomp_data size mismatch");
_Static_assert(offsetof(kido_sb_seccomp_data_t, arch) == offsetof(struct seccomp_data, arch),
               "seccomp_data.arch offset mismatch");
_Static_assert(offsetof(kido_sb_seccomp_data_t, args) == offsetof(struct seccomp_data, args),
               "seccomp_data.args offset mismatch");
_Static_assert((KIDO_BPF_LD | KIDO_BPF_W | KIDO_BPF_ABS) == (BPF_LD | BPF_W | BPF_ABS),
               "BPF_LD encoding mismatch");
_Static_assert((KIDO_BPF_ALU | KIDO_BPF_AND | KIDO_BPF_K) == (BPF_ALU | BPF_AND | BPF_K),
               "BPF_AND encoding mismatch");
_Static_assert((KIDO_BPF_JMP | KIDO_BPF_JEQ | KIDO_BPF_K) == (BPF_JMP | BPF_JEQ | BPF_K),
               "BPF_JEQ encoding mismatch");
_Static_assert((KIDO_BPF_JMP | KIDO_BPF_JGE | KIDO_BPF_K) == (BPF_JMP | BPF_JGE | BPF_K),
               "BPF_JGE encoding mismatch");
_Static_assert((KIDO_BPF_JMP | KIDO_BPF_JSET | KIDO_BPF_K) == (BPF_JMP | BPF_JSET | BPF_K),
               "BPF_JSET encoding mismatch");
_Static_assert((KIDO_BPF_RET | KIDO_BPF_K) == (BPF_RET | BPF_K),
               "BPF_RET encoding mismatch");
_Static_assert(KIDO_SB_PROT_READ == PROT_READ && KIDO_SB_PROT_WRITE == PROT_WRITE &&
                   KIDO_SB_PROT_EXEC == PROT_EXEC,
               "PROT_* constant mismatch");
_Static_assert(KIDO_SB_ERRNO_EPERM == EPERM && KIDO_SB_ERRNO_EACCES == EACCES &&
                   KIDO_SB_ERRNO_ENOTTY == ENOTTY && KIDO_SB_ERRNO_ENOSYS == ENOSYS,
               "errno constant mismatch");
#endif

typedef struct {
  uint32_t nr;
  uint32_t err;
} kido_sb_errno_rule_t;

static inline kido_sb_bpf_insn_t sb_stmt(uint16_t code, uint32_t k) {
  kido_sb_bpf_insn_t insn = {.code = code, .jt = 0u, .jf = 0u, .k = k};
  return insn;
}

static inline kido_sb_bpf_insn_t sb_jump(uint16_t code, uint32_t k, uint8_t jt, uint8_t jf) {
  kido_sb_bpf_insn_t insn = {.code = code, .jt = jt, .jf = jf, .k = k};
  return insn;
}

static bool sb_emit(kido_sb_bpf_insn_t *buf, size_t cap, size_t *pos, kido_sb_bpf_insn_t insn) {
  if (*pos >= cap) return false;
  buf[(*pos)++] = insn;
  return true;
}

static inline uint32_t sb_ret_errno(uint32_t err) {
  return KIDO_SB_SECCOMP_RET_ERRNO_BASE | (err & KIDO_SB_SECCOMP_RET_DATA);
}

/*
 * Guard a syscall whose args[2] is a memory protection bitmask (mmap/mprotect):
 * verify upper 32 bits == 0 and reject any PROT_EXEC request with EPERM.
 * Assumes accumulator holds seccomp_data.nr on entry; preserves it on mismatch.
 */
static bool sb_emit_no_exec_prot_check(kido_sb_bpf_insn_t *buf,
                                       size_t cap,
                                       size_t *pos,
                                       uint32_t sys_nr) {
  const uint32_t prot_lo = (uint32_t)offsetof(kido_sb_seccomp_data_t, args[2]);
  const uint32_t prot_hi = prot_lo + 4u;
  return sb_emit(buf, cap, pos, sb_jump(KIDO_BPF_JMP | KIDO_BPF_JEQ | KIDO_BPF_K, sys_nr, 0u, 6u)) &&
         sb_emit(buf, cap, pos, sb_stmt(KIDO_BPF_LD | KIDO_BPF_W | KIDO_BPF_ABS, prot_hi)) &&
         sb_emit(buf, cap, pos, sb_jump(KIDO_BPF_JMP | KIDO_BPF_JEQ | KIDO_BPF_K, 0u, 0u, 3u)) &&
         sb_emit(buf, cap, pos, sb_stmt(KIDO_BPF_LD | KIDO_BPF_W | KIDO_BPF_ABS, prot_lo)) &&
         sb_emit(buf, cap, pos,
                 sb_jump(KIDO_BPF_JMP | KIDO_BPF_JSET | KIDO_BPF_K, KIDO_SB_PROT_EXEC, 1u, 0u)) &&
         sb_emit(buf, cap, pos, sb_stmt(KIDO_BPF_RET | KIDO_BPF_K, KIDO_SB_SECCOMP_RET_ALLOW)) &&
         sb_emit(buf, cap, pos,
                 sb_stmt(KIDO_BPF_RET | KIDO_BPF_K, sb_ret_errno(KIDO_SB_ERRNO_EPERM)));
}

/*
 * Guard a syscall whose args[2] is a memory protection bitmask (mmap/mprotect):
 * verify upper 32 bits == 0 and reject simultaneous PROT_WRITE | PROT_EXEC with EPERM,
 * while permitting read-only PROT_READ | PROT_EXEC for dynamic linker library loads.
 */
static bool sb_emit_no_rwx_prot_check(kido_sb_bpf_insn_t *buf,
                                      size_t cap,
                                      size_t *pos,
                                      uint32_t sys_nr) {
  const uint32_t prot_lo = (uint32_t)offsetof(kido_sb_seccomp_data_t, args[2]);
  const uint32_t prot_hi = prot_lo + 4u;
  const uint32_t rwx = KIDO_SB_PROT_WRITE | KIDO_SB_PROT_EXEC;
  return sb_emit(buf, cap, pos, sb_jump(KIDO_BPF_JMP | KIDO_BPF_JEQ | KIDO_BPF_K, sys_nr, 0u, 7u)) &&
         sb_emit(buf, cap, pos, sb_stmt(KIDO_BPF_LD | KIDO_BPF_W | KIDO_BPF_ABS, prot_hi)) &&
         sb_emit(buf, cap, pos, sb_jump(KIDO_BPF_JMP | KIDO_BPF_JEQ | KIDO_BPF_K, 0u, 0u, 4u)) &&
         sb_emit(buf, cap, pos, sb_stmt(KIDO_BPF_LD | KIDO_BPF_W | KIDO_BPF_ABS, prot_lo)) &&
         sb_emit(buf, cap, pos, sb_stmt(KIDO_BPF_ALU | KIDO_BPF_AND | KIDO_BPF_K, rwx)) &&
         sb_emit(buf, cap, pos, sb_jump(KIDO_BPF_JMP | KIDO_BPF_JEQ | KIDO_BPF_K, rwx, 1u, 0u)) &&
         sb_emit(buf, cap, pos, sb_stmt(KIDO_BPF_RET | KIDO_BPF_K, KIDO_SB_SECCOMP_RET_ALLOW)) &&
         sb_emit(buf, cap, pos,
                 sb_stmt(KIDO_BPF_RET | KIDO_BPF_K, sb_ret_errno(KIDO_SB_ERRNO_EPERM)));
}

static bool sb_emit_allow_list(kido_sb_bpf_insn_t *buf,
                               size_t cap,
                               size_t *pos,
                               const uint32_t *syscalls,
                               size_t count) {
  if (count == 0u || count > 255u) return false;
  for (size_t i = 0u; i < count; i++) {
    uint8_t jt = (uint8_t)(count - 1u - i);
    uint8_t jf = (i == count - 1u) ? 1u : 0u;
    if (!sb_emit(buf, cap, pos,
                 sb_jump(KIDO_BPF_JMP | KIDO_BPF_JEQ | KIDO_BPF_K, syscalls[i], jt, jf))) {
      return false;
    }
  }
  return sb_emit(buf, cap, pos, sb_stmt(KIDO_BPF_RET | KIDO_BPF_K, KIDO_SB_SECCOMP_RET_ALLOW));
}

static bool sb_emit_errno_list(kido_sb_bpf_insn_t *buf,
                               size_t cap,
                               size_t *pos,
                               const kido_sb_errno_rule_t *rules,
                               size_t count) {
  for (size_t i = 0u; i < count; i++) {
    if (!sb_emit(buf, cap, pos,
                 sb_jump(KIDO_BPF_JMP | KIDO_BPF_JEQ | KIDO_BPF_K, rules[i].nr, 0u, 1u)) ||
        !sb_emit(buf, cap, pos,
                 sb_stmt(KIDO_BPF_RET | KIDO_BPF_K, sb_ret_errno(rules[i].err)))) {
      return false;
    }
  }
  return true;
}

/* Pure in-memory shader compiler helper syscall allowlist (mmap/mprotect checked separately). */
static const uint32_t g_compiler_allow_x86_64[] = {
    0u,   /* read */
    1u,   /* write */
    19u,  /* readv */
    20u,  /* writev */
    45u,  /* recvfrom */
    44u,  /* sendto */
    7u,   /* poll */
    271u, /* ppoll */
    3u,   /* close */
    5u,   /* fstat */
    8u,   /* lseek */
    11u,  /* munmap */
    25u,  /* mremap */
    12u,  /* brk */
    28u,  /* madvise */
    202u, /* futex */
    13u,  /* rt_sigaction */
    14u,  /* rt_sigprocmask */
    15u,  /* rt_sigreturn */
    131u, /* sigaltstack */
    219u, /* restart_syscall */
    218u, /* set_tid_address */
    273u, /* set_robust_list */
    334u, /* rseq */
    39u,  /* getpid */
    186u, /* gettid */
    102u, /* getuid */
    107u, /* geteuid */
    104u, /* getgid */
    108u, /* getegid */
    24u,  /* sched_yield */
    204u, /* sched_getaffinity */
    99u,  /* sysinfo */
    63u,  /* uname */
    228u, /* clock_gettime */
    96u,  /* gettimeofday */
    35u,  /* nanosleep */
    230u, /* clock_nanosleep */
    318u, /* getrandom */
    38u,  /* setitimer */
    37u,  /* alarm */
    60u,  /* exit */
    231u, /* exit_group */
};

static const kido_sb_errno_rule_t g_compiler_errno_x86_64[] = {
    {257u, KIDO_SB_ERRNO_EACCES}, /* openat */
    {2u,   KIDO_SB_ERRNO_EACCES}, /* open */
    {437u, KIDO_SB_ERRNO_ENOSYS}, /* openat2 */
    {332u, KIDO_SB_ERRNO_EACCES}, /* statx */
    {262u, KIDO_SB_ERRNO_EACCES}, /* newfstatat */
    {4u,   KIDO_SB_ERRNO_EACCES}, /* stat */
    {6u,   KIDO_SB_ERRNO_EACCES}, /* lstat */
    {21u,  KIDO_SB_ERRNO_EACCES}, /* access */
    {269u, KIDO_SB_ERRNO_EACCES}, /* faccessat */
    {439u, KIDO_SB_ERRNO_EACCES}, /* faccessat2 */
    {89u,  KIDO_SB_ERRNO_EACCES}, /* readlink */
    {267u, KIDO_SB_ERRNO_EACCES}, /* readlinkat */
    {79u,  KIDO_SB_ERRNO_EACCES}, /* getcwd */
    {16u,  KIDO_SB_ERRNO_ENOTTY}, /* ioctl */
    {72u,  KIDO_SB_ERRNO_EPERM},  /* fcntl */
    {157u, KIDO_SB_ERRNO_EPERM},  /* prctl */
    {435u, KIDO_SB_ERRNO_ENOSYS}, /* clone3 */
    {56u,  KIDO_SB_ERRNO_EPERM},  /* clone */
    {41u,  KIDO_SB_ERRNO_EPERM},  /* socket */
    {53u,  KIDO_SB_ERRNO_EPERM},  /* socketpair */
    {42u,  KIDO_SB_ERRNO_EPERM},  /* connect */
};

static const uint32_t g_compiler_allow_aarch64[] = {
    63u,  /* read */
    64u,  /* write */
    65u,  /* readv */
    66u,  /* writev */
    207u, /* recvfrom */
    206u, /* sendto */
    73u,  /* ppoll */
    57u,  /* close */
    80u,  /* fstat */
    62u,  /* lseek */
    215u, /* munmap */
    216u, /* mremap */
    214u, /* brk */
    233u, /* madvise */
    98u,  /* futex */
    134u, /* rt_sigaction */
    135u, /* rt_sigprocmask */
    139u, /* rt_sigreturn */
    132u, /* sigaltstack */
    128u, /* restart_syscall */
    96u,  /* set_tid_address */
    99u,  /* set_robust_list */
    293u, /* rseq */
    172u, /* getpid */
    178u, /* gettid */
    174u, /* getuid */
    175u, /* geteuid */
    176u, /* getgid */
    177u, /* getegid */
    124u, /* sched_yield */
    123u, /* sched_getaffinity */
    179u, /* sysinfo */
    160u, /* uname */
    113u, /* clock_gettime */
    169u, /* gettimeofday */
    101u, /* nanosleep */
    115u, /* clock_nanosleep */
    278u, /* getrandom */
    103u, /* setitimer */
    93u,  /* exit */
    94u,  /* exit_group */
};

static const kido_sb_errno_rule_t g_compiler_errno_aarch64[] = {
    {56u,  KIDO_SB_ERRNO_EACCES}, /* openat */
    {437u, KIDO_SB_ERRNO_ENOSYS}, /* openat2 */
    {291u, KIDO_SB_ERRNO_EACCES}, /* statx */
    {79u,  KIDO_SB_ERRNO_EACCES}, /* newfstatat */
    {48u,  KIDO_SB_ERRNO_EACCES}, /* faccessat */
    {439u, KIDO_SB_ERRNO_EACCES}, /* faccessat2 */
    {78u,  KIDO_SB_ERRNO_EACCES}, /* readlinkat */
    {17u,  KIDO_SB_ERRNO_EACCES}, /* getcwd */
    {29u,  KIDO_SB_ERRNO_ENOTTY}, /* ioctl */
    {25u,  KIDO_SB_ERRNO_EPERM},  /* fcntl */
    {167u, KIDO_SB_ERRNO_EPERM},  /* prctl */
    {435u, KIDO_SB_ERRNO_ENOSYS}, /* clone3 */
    {220u, KIDO_SB_ERRNO_EPERM},  /* clone */
    {198u, KIDO_SB_ERRNO_EPERM},  /* socket */
    {199u, KIDO_SB_ERRNO_EPERM},  /* socketpair */
    {203u, KIDO_SB_ERRNO_EPERM},  /* connect */
};

/* glslangValidator subprocess syscall allowlist (mmap/mprotect W^X checked separately). */
static const uint32_t g_glslang_allow_x86_64[] = {
    59u,  /* execve */
    0u,   /* read */
    1u,   /* write */
    19u,  /* readv */
    20u,  /* writev */
    17u,  /* pread64 */
    18u,  /* pwrite64 */
    8u,   /* lseek */
    3u,   /* close */
    257u, /* openat */
    2u,   /* open */
    5u,   /* fstat */
    262u, /* newfstatat */
    332u, /* statx */
    4u,   /* stat */
    6u,   /* lstat */
    269u, /* faccessat */
    439u, /* faccessat2 */
    21u,  /* access */
    267u, /* readlinkat */
    89u,  /* readlink */
    72u,  /* fcntl */
    77u,  /* ftruncate */
    32u,  /* dup */
    33u,  /* dup2 */
    292u, /* dup3 */
    79u,  /* getcwd */
    12u,  /* brk */
    11u,  /* munmap */
    25u,  /* mremap */
    28u,  /* madvise */
    158u, /* arch_prctl */
    218u, /* set_tid_address */
    273u, /* set_robust_list */
    202u, /* futex */
    39u,  /* getpid */
    186u, /* gettid */
    102u, /* getuid */
    107u, /* geteuid */
    104u, /* getgid */
    108u, /* getegid */
    318u, /* getrandom */
    228u, /* clock_gettime */
    96u,  /* gettimeofday */
    63u,  /* uname */
    99u,  /* sysinfo */
    204u, /* sched_getaffinity */
    13u,  /* rt_sigaction */
    14u,  /* rt_sigprocmask */
    15u,  /* rt_sigreturn */
    131u, /* sigaltstack */
    60u,  /* exit */
    231u, /* exit_group */
};

static const kido_sb_errno_rule_t g_glslang_errno_x86_64[] = {
    {16u,  KIDO_SB_ERRNO_ENOTTY}, /* ioctl */
    {334u, KIDO_SB_ERRNO_ENOSYS}, /* rseq */
    {157u, KIDO_SB_ERRNO_EPERM},  /* prctl */
    {435u, KIDO_SB_ERRNO_ENOSYS}, /* clone3 */
    {56u,  KIDO_SB_ERRNO_EPERM},  /* clone */
    {302u, KIDO_SB_ERRNO_EPERM},  /* prlimit64 */
    {97u,  KIDO_SB_ERRNO_EPERM},  /* getrlimit */
    {137u, KIDO_SB_ERRNO_EACCES}, /* statfs */
    {138u, KIDO_SB_ERRNO_EACCES}, /* fstatfs */
};

static const uint32_t g_glslang_allow_aarch64[] = {
    221u, /* execve */
    63u,  /* read */
    64u,  /* write */
    65u,  /* readv */
    66u,  /* writev */
    67u,  /* pread64 */
    68u,  /* pwrite64 */
    62u,  /* lseek */
    57u,  /* close */
    56u,  /* openat */
    80u,  /* fstat */
    79u,  /* newfstatat */
    291u, /* statx */
    48u,  /* faccessat */
    439u, /* faccessat2 */
    78u,  /* readlinkat */
    25u,  /* fcntl */
    46u,  /* ftruncate */
    23u,  /* dup */
    24u,  /* dup3 */
    17u,  /* getcwd */
    214u, /* brk */
    215u, /* munmap */
    216u, /* mremap */
    233u, /* madvise */
    96u,  /* set_tid_address */
    99u,  /* set_robust_list */
    98u,  /* futex */
    172u, /* getpid */
    178u, /* gettid */
    174u, /* getuid */
    175u, /* geteuid */
    176u, /* getgid */
    177u, /* getegid */
    278u, /* getrandom */
    113u, /* clock_gettime */
    169u, /* gettimeofday */
    160u, /* uname */
    179u, /* sysinfo */
    123u, /* sched_getaffinity */
    134u, /* rt_sigaction */
    135u, /* rt_sigprocmask */
    139u, /* rt_sigreturn */
    132u, /* sigaltstack */
    93u,  /* exit */
    94u,  /* exit_group */
};

static const kido_sb_errno_rule_t g_glslang_errno_aarch64[] = {
    {29u,  KIDO_SB_ERRNO_ENOTTY}, /* ioctl */
    {293u, KIDO_SB_ERRNO_ENOSYS}, /* rseq */
    {167u, KIDO_SB_ERRNO_EPERM},  /* prctl */
    {435u, KIDO_SB_ERRNO_ENOSYS}, /* clone3 */
    {220u, KIDO_SB_ERRNO_EPERM},  /* clone */
    {261u, KIDO_SB_ERRNO_EPERM},  /* prlimit64 */
    {43u,  KIDO_SB_ERRNO_EACCES}, /* statfs */
    {44u,  KIDO_SB_ERRNO_EACCES}, /* fstatfs */
};

#if defined(__linux__) && defined(__x86_64__)
_Static_assert(__NR_read == 0 && __NR_write == 1 && __NR_open == 2 && __NR_close == 3 &&
                   __NR_stat == 4 && __NR_fstat == 5 && __NR_lstat == 6 && __NR_poll == 7 &&
                   __NR_lseek == 8 && __NR_mmap == 9 && __NR_mprotect == 10 &&
                   __NR_munmap == 11 && __NR_brk == 12 && __NR_rt_sigaction == 13 &&
                   __NR_rt_sigprocmask == 14 && __NR_rt_sigreturn == 15 && __NR_ioctl == 16 &&
                   __NR_pread64 == 17 && __NR_pwrite64 == 18 && __NR_readv == 19 &&
                   __NR_writev == 20 && __NR_access == 21 && __NR_sched_yield == 24 &&
                   __NR_mremap == 25 && __NR_madvise == 28 && __NR_dup == 32 &&
                   __NR_dup2 == 33 && __NR_nanosleep == 35 && __NR_alarm == 37 &&
                   __NR_setitimer == 38 && __NR_getpid == 39 && __NR_socket == 41 &&
                   __NR_connect == 42 && __NR_sendto == 44 && __NR_recvfrom == 45 &&
                   __NR_socketpair == 53 && __NR_clone == 56 && __NR_execve == 59 &&
                   __NR_exit == 60 && __NR_uname == 63 && __NR_fcntl == 72 &&
                   __NR_ftruncate == 77 && __NR_getcwd == 79 && __NR_readlink == 89 &&
                   __NR_gettimeofday == 96 && __NR_getrlimit == 97 && __NR_sysinfo == 99 &&
                   __NR_getuid == 102 && __NR_getgid == 104 && __NR_geteuid == 107 &&
                   __NR_getegid == 108 && __NR_sigaltstack == 131 && __NR_statfs == 137 &&
                   __NR_fstatfs == 138 && __NR_prctl == 157 && __NR_arch_prctl == 158 &&
                   __NR_gettid == 186 && __NR_futex == 202 && __NR_sched_getaffinity == 204 &&
                   __NR_set_tid_address == 218 && __NR_restart_syscall == 219 &&
                   __NR_clock_gettime == 228 && __NR_clock_nanosleep == 230 &&
                   __NR_exit_group == 231 && __NR_openat == 257 && __NR_newfstatat == 262 &&
                   __NR_readlinkat == 267 && __NR_faccessat == 269 && __NR_ppoll == 271 &&
                   __NR_set_robust_list == 273 && __NR_dup3 == 292 && __NR_prlimit64 == 302 &&
                   __NR_getrandom == 318 && __NR_statx == 332 && __NR_rseq == 334,
               "x86_64 seccomp syscall table mismatch");
#elif defined(__linux__) && defined(__aarch64__)
_Static_assert(__NR_getcwd == 17 && __NR_dup == 23 && __NR_dup3 == 24 && __NR_fcntl == 25 &&
                   __NR_ioctl == 29 && __NR_statfs == 43 && __NR_fstatfs == 44 &&
                   __NR_ftruncate == 46 && __NR_faccessat == 48 && __NR_openat == 56 &&
                   __NR_close == 57 && __NR_lseek == 62 && __NR_read == 63 && __NR_write == 64 &&
                   __NR_readv == 65 && __NR_writev == 66 && __NR_pread64 == 67 &&
                   __NR_pwrite64 == 68 && __NR_ppoll == 73 && __NR_readlinkat == 78 &&
                   __NR_newfstatat == 79 && __NR_fstat == 80 && __NR_exit == 93 &&
                   __NR_exit_group == 94 && __NR_set_tid_address == 96 && __NR_futex == 98 &&
                   __NR_set_robust_list == 99 && __NR_nanosleep == 101 &&
                   __NR_setitimer == 103 && __NR_clock_gettime == 113 &&
                   __NR_clock_nanosleep == 115 && __NR_sched_getaffinity == 123 &&
                   __NR_sched_yield == 124 && __NR_restart_syscall == 128 &&
                   __NR_sigaltstack == 132 && __NR_rt_sigaction == 134 &&
                   __NR_rt_sigprocmask == 135 && __NR_rt_sigreturn == 139 && __NR_uname == 160 &&
                   __NR_prctl == 167 && __NR_gettimeofday == 169 && __NR_getpid == 172 &&
                   __NR_getuid == 174 && __NR_geteuid == 175 && __NR_getgid == 176 &&
                   __NR_getegid == 177 && __NR_gettid == 178 && __NR_sysinfo == 179 &&
                   __NR_socket == 198 && __NR_socketpair == 199 && __NR_connect == 203 &&
                   __NR_sendto == 206 && __NR_recvfrom == 207 && __NR_brk == 214 &&
                   __NR_munmap == 215 && __NR_mremap == 216 && __NR_clone == 220 &&
                   __NR_execve == 221 && __NR_mmap == 222 && __NR_mprotect == 226 &&
                   __NR_madvise == 233 && __NR_prlimit64 == 261 && __NR_getrandom == 278 &&
                   __NR_statx == 291 && __NR_rseq == 293,
               "aarch64 seccomp syscall table mismatch");
#endif

static bool sb_emit_prologue(uint32_t audit_arch,
                             kido_sb_bpf_insn_t *out_insns,
                             size_t cap,
                             size_t *pos,
                             uint32_t *out_sys_mmap,
                             uint32_t *out_sys_mprotect) {
  bool check_x32 = false;
  if (audit_arch == KIDO_SB_AUDIT_ARCH_X86_64) {
    *out_sys_mmap = 9u;
    *out_sys_mprotect = 10u;
    check_x32 = true;
  } else if (audit_arch == KIDO_SB_AUDIT_ARCH_AARCH64) {
    *out_sys_mmap = 222u;
    *out_sys_mprotect = 226u;
  } else {
    return false;
  }

  /* Verify audit architecture; kill immediately on mismatch. */
  if (!sb_emit(out_insns, cap, pos,
               sb_stmt(KIDO_BPF_LD | KIDO_BPF_W | KIDO_BPF_ABS,
                       (uint32_t)offsetof(kido_sb_seccomp_data_t, arch))) ||
      !sb_emit(out_insns, cap, pos,
               sb_jump(KIDO_BPF_JMP | KIDO_BPF_JEQ | KIDO_BPF_K, audit_arch, 1u, 0u)) ||
      !sb_emit(out_insns, cap, pos,
               sb_stmt(KIDO_BPF_RET | KIDO_BPF_K, KIDO_SB_SECCOMP_RET_KILL_PROCESS))) {
    return false;
  }

  /* Load syscall nr and reject x32 ABI on x86_64. */
  if (!sb_emit(out_insns, cap, pos,
               sb_stmt(KIDO_BPF_LD | KIDO_BPF_W | KIDO_BPF_ABS,
                       (uint32_t)offsetof(kido_sb_seccomp_data_t, nr)))) {
    return false;
  }
  if (check_x32) {
    if (!sb_emit(out_insns, cap, pos,
                 sb_jump(KIDO_BPF_JMP | KIDO_BPF_JGE | KIDO_BPF_K, KIDO_SB_X32_SYSCALL_BIT, 0u,
                         1u)) ||
        !sb_emit(out_insns, cap, pos,
                 sb_stmt(KIDO_BPF_RET | KIDO_BPF_K, KIDO_SB_SECCOMP_RET_KILL_PROCESS))) {
      return false;
    }
  }
  return true;
}

bool kido_sb_build_compiler_bpf(uint32_t audit_arch,
                                kido_sb_bpf_insn_t *out_insns,
                                size_t cap,
                                size_t *out_len) {
  if (!out_insns || !out_len || cap < 32u) return false;
  const uint32_t *allow = NULL;
  size_t allow_n = 0u;
  const kido_sb_errno_rule_t *err_rules = NULL;
  size_t err_n = 0u;

  if (audit_arch == KIDO_SB_AUDIT_ARCH_X86_64) {
    allow = g_compiler_allow_x86_64;
    allow_n = sizeof(g_compiler_allow_x86_64) / sizeof(g_compiler_allow_x86_64[0]);
    err_rules = g_compiler_errno_x86_64;
    err_n = sizeof(g_compiler_errno_x86_64) / sizeof(g_compiler_errno_x86_64[0]);
  } else if (audit_arch == KIDO_SB_AUDIT_ARCH_AARCH64) {
    allow = g_compiler_allow_aarch64;
    allow_n = sizeof(g_compiler_allow_aarch64) / sizeof(g_compiler_allow_aarch64[0]);
    err_rules = g_compiler_errno_aarch64;
    err_n = sizeof(g_compiler_errno_aarch64) / sizeof(g_compiler_errno_aarch64[0]);
  } else {
    return false;
  }

  size_t n = 0u;
  uint32_t sys_mmap = 0u, sys_mprotect = 0u;
  if (!sb_emit_prologue(audit_arch, out_insns, cap, &n, &sys_mmap, &sys_mprotect)) return false;
  if (!sb_emit_no_exec_prot_check(out_insns, cap, &n, sys_mmap)) return false;
  if (!sb_emit_no_exec_prot_check(out_insns, cap, &n, sys_mprotect)) return false;
  if (!sb_emit_allow_list(out_insns, cap, &n, allow, allow_n)) return false;
  if (!sb_emit_errno_list(out_insns, cap, &n, err_rules, err_n)) return false;
  if (!sb_emit(out_insns, cap, &n,
               sb_stmt(KIDO_BPF_RET | KIDO_BPF_K, KIDO_SB_SECCOMP_RET_KILL_PROCESS))) {
    return false;
  }
  *out_len = n;
  return true;
}

bool kido_sb_build_glslang_bpf(uint32_t audit_arch,
                               kido_sb_bpf_insn_t *out_insns,
                               size_t cap,
                               size_t *out_len) {
  if (!out_insns || !out_len || cap < 32u) return false;
  const uint32_t *allow = NULL;
  size_t allow_n = 0u;
  const kido_sb_errno_rule_t *err_rules = NULL;
  size_t err_n = 0u;

  if (audit_arch == KIDO_SB_AUDIT_ARCH_X86_64) {
    allow = g_glslang_allow_x86_64;
    allow_n = sizeof(g_glslang_allow_x86_64) / sizeof(g_glslang_allow_x86_64[0]);
    err_rules = g_glslang_errno_x86_64;
    err_n = sizeof(g_glslang_errno_x86_64) / sizeof(g_glslang_errno_x86_64[0]);
  } else if (audit_arch == KIDO_SB_AUDIT_ARCH_AARCH64) {
    allow = g_glslang_allow_aarch64;
    allow_n = sizeof(g_glslang_allow_aarch64) / sizeof(g_glslang_allow_aarch64[0]);
    err_rules = g_glslang_errno_aarch64;
    err_n = sizeof(g_glslang_errno_aarch64) / sizeof(g_glslang_errno_aarch64[0]);
  } else {
    return false;
  }

  size_t n = 0u;
  uint32_t sys_mmap = 0u, sys_mprotect = 0u;
  if (!sb_emit_prologue(audit_arch, out_insns, cap, &n, &sys_mmap, &sys_mprotect)) return false;
  if (!sb_emit_no_rwx_prot_check(out_insns, cap, &n, sys_mmap)) return false;
  if (!sb_emit_no_rwx_prot_check(out_insns, cap, &n, sys_mprotect)) return false;
  if (!sb_emit_allow_list(out_insns, cap, &n, allow, allow_n)) return false;
  if (!sb_emit_errno_list(out_insns, cap, &n, err_rules, err_n)) return false;
  if (!sb_emit(out_insns, cap, &n,
               sb_stmt(KIDO_BPF_RET | KIDO_BPF_K, KIDO_SB_SECCOMP_RET_KILL_PROCESS))) {
    return false;
  }
  *out_len = n;
  return true;
}

uint32_t kido_sb_eval_bpf(const kido_sb_bpf_insn_t *insns,
                          size_t len,
                          const kido_sb_seccomp_data_t *data) {
  if (!insns || len == 0u || !data) return KIDO_SB_SECCOMP_RET_KILL_PROCESS;
  const uint8_t *raw = (const uint8_t *)data;
  uint32_t acc = 0u;
  size_t pc = 0u;
  size_t steps = 0u;

  while (pc < len && steps < 1024u) {
    steps++;
    kido_sb_bpf_insn_t in = insns[pc];
    if (in.code == (KIDO_BPF_LD | KIDO_BPF_W | KIDO_BPF_ABS)) {
      if ((size_t)in.k + 4u > sizeof(*data)) return KIDO_SB_SECCOMP_RET_KILL_PROCESS;
      memcpy(&acc, raw + in.k, 4u);
      pc++;
    } else if (in.code == (KIDO_BPF_ALU | KIDO_BPF_AND | KIDO_BPF_K)) {
      acc &= in.k;
      pc++;
    } else if (in.code == (KIDO_BPF_JMP | KIDO_BPF_JEQ | KIDO_BPF_K)) {
      pc += 1u + (size_t)((acc == in.k) ? in.jt : in.jf);
    } else if (in.code == (KIDO_BPF_JMP | KIDO_BPF_JGE | KIDO_BPF_K)) {
      pc += 1u + (size_t)((acc >= in.k) ? in.jt : in.jf);
    } else if (in.code == (KIDO_BPF_JMP | KIDO_BPF_JSET | KIDO_BPF_K)) {
      pc += 1u + (size_t)(((acc & in.k) != 0u) ? in.jt : in.jf);
    } else if (in.code == (KIDO_BPF_RET | KIDO_BPF_K)) {
      return in.k;
    } else {
      return KIDO_SB_SECCOMP_RET_KILL_PROCESS;
    }
  }
  return KIDO_SB_SECCOMP_RET_KILL_PROCESS;
}

bool kido_sb_apply_seccomp_prog(kido_sb_bpf_insn_t *insns,
                                size_t len,
                                bool use_tsync,
                                bool retry_kill_thread) {
#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))
  if (!insns || len == 0u || len > 0xFFFFu) return false;
  struct sock_fprog fprog = {
      .len = (unsigned short)len,
      .filter = (struct sock_filter *)insns,
  };
  for (int pass = 0; pass < 2; pass++) {
#if defined(SYS_seccomp) && defined(SECCOMP_SET_MODE_FILTER) && defined(SECCOMP_FILTER_FLAG_TSYNC)
    if (use_tsync) {
      if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &fprog) == 0) {
        return true;
      }
      if (errno == ENOSYS && prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &fprog, 0, 0) == 0) {
        return true;
      }
    } else
#else
    (void)use_tsync;
#endif
    {
      if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &fprog, 0, 0) == 0) {
        return true;
      }
    }
    if (pass == 0 && retry_kill_thread && errno == EINVAL) {
      for (size_t i = 0u; i < len; i++) {
        if (insns[i].code == (KIDO_BPF_RET | KIDO_BPF_K) &&
            insns[i].k == KIDO_SB_SECCOMP_RET_KILL_PROCESS) {
          insns[i].k = KIDO_SB_SECCOMP_RET_KILL_THREAD;
        }
      }
      continue;
    }
    break;
  }
  return false;
#else
  (void)insns;
  (void)len;
  (void)use_tsync;
  (void)retry_kill_thread;
  return false;
#endif
}

#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))
#ifndef __NR_landlock_create_ruleset
#define __NR_landlock_create_ruleset 444
#endif
#ifndef __NR_landlock_add_rule
#define __NR_landlock_add_rule 445
#endif
#ifndef __NR_landlock_restrict_self
#define __NR_landlock_restrict_self 446
#endif

typedef struct {
  uint64_t handled_access_fs;
} kido_sb_ll_ruleset_attr_t;

typedef struct __attribute__((packed)) {
  uint64_t allowed_access;
  int32_t parent_fd;
} kido_sb_ll_path_beneath_t;

static uint64_t ll_all_fs_mask(long abi) {
  uint64_t all_fs = (1ULL << 13) - 1ULL; /* ABI v1 bits 0..12 */
  if (abi >= 2) all_fs |= (1ULL << 13);  /* LANDLOCK_ACCESS_FS_REFER */
  if (abi >= 3) all_fs |= (1ULL << 14);  /* LANDLOCK_ACCESS_FS_TRUNCATE */
  if (abi >= 5) all_fs |= (1ULL << 15);  /* LANDLOCK_ACCESS_FS_IOCTL_DEV */
  return all_fs;
}

static void ll_allow_path(int ruleset_fd, const char *path, uint64_t access_mask, bool is_dir_only) {
  if (!path || path[0] == '\0' || access_mask == 0ULL) return;
  int fd = open(path, O_PATH | O_CLOEXEC);
  if (fd < 0) return;
  struct stat st;
  if (fstat(fd, &st) == 0) {
    uint64_t eff = access_mask;
    if (!S_ISDIR(st.st_mode)) {
      if (is_dir_only) {
        close(fd);
        return;
      }
      /* Strip directory-only Landlock rights for regular files (required by kernel ABI). */
      eff &= (1ULL << 0) | (1ULL << 1) | (1ULL << 2) | (1ULL << 14);
    }
    if (eff != 0ULL) {
      kido_sb_ll_path_beneath_t pb = {.allowed_access = eff, .parent_fd = fd};
      (void)syscall(__NR_landlock_add_rule, ruleset_fd, 1 /* PATH_BENEATH */, &pb, 0);
    }
  }
  close(fd);
}
#endif

bool kido_sb_install_deny_all_landlock(void) {
#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))
  long abi = syscall(__NR_landlock_create_ruleset, NULL, 0, 1u /* VERSION */);
  if (abi < 1) {
    return (errno == ENOSYS || errno == EOPNOTSUPP);
  }
  kido_sb_ll_ruleset_attr_t attr = {.handled_access_fs = ll_all_fs_mask(abi)};
  int rfd = (int)syscall(__NR_landlock_create_ruleset, &attr, sizeof(attr), 0u);
  if (rfd < 0) {
    return (errno == ENOSYS || errno == EOPNOTSUPP);
  }
  long rc = syscall(__NR_landlock_restrict_self, rfd, 0u);
  close(rfd);
  return rc == 0;
#else
  return false;
#endif
}

bool kido_sb_install_glslang_landlock(const char *glslang_path, const char *tmp_dir) {
#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))
  long abi = syscall(__NR_landlock_create_ruleset, NULL, 0, 1u /* VERSION */);
  if (abi < 1) {
    return (errno == ENOSYS || errno == EOPNOTSUPP);
  }
  kido_sb_ll_ruleset_attr_t attr = {.handled_access_fs = ll_all_fs_mask(abi)};
  int rfd = (int)syscall(__NR_landlock_create_ruleset, &attr, sizeof(attr), 0u);
  if (rfd < 0) {
    return (errno == ENOSYS || errno == EOPNOTSUPP);
  }
  uint64_t ro_exec = (1ULL << 0) | (1ULL << 2) | (1ULL << 3); /* EXEC | READ_FILE | READ_DIR */
  uint64_t rw_tmp = (1ULL << 1) | (1ULL << 2) | (1ULL << 3) | (1ULL << 5) | (1ULL << 8);
  if (abi >= 3) rw_tmp |= (1ULL << 14);

  ll_allow_path(rfd, glslang_path, ro_exec, false);
  char resolved[PATH_MAX];
  if (glslang_path && realpath(glslang_path, resolved)) {
    ll_allow_path(rfd, resolved, ro_exec, false);
  }
  static const char *const k_ro_lib_dirs[] = {
      "/lib", "/lib64", "/usr/lib", "/usr/lib64", "/usr/local/lib",
  };
  for (size_t i = 0u; i < sizeof(k_ro_lib_dirs) / sizeof(k_ro_lib_dirs[0]); i++) {
    ll_allow_path(rfd, k_ro_lib_dirs[i], ro_exec, false);
  }
  static const char *const k_ro_cfg[] = {
      "/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d",
      "/etc/ld-musl-aarch64.path", "/etc/ld-musl-x86_64.path",
  };
  for (size_t i = 0u; i < sizeof(k_ro_cfg) / sizeof(k_ro_cfg[0]); i++) {
    ll_allow_path(rfd, k_ro_cfg[i], (1ULL << 2) | (1ULL << 3), false);
  }
  ll_allow_path(rfd, "/dev/null", (1ULL << 1) | (1ULL << 2), false);
  ll_allow_path(rfd, tmp_dir, rw_tmp, true);

  long rc = syscall(__NR_landlock_restrict_self, rfd, 0u);
  close(rfd);
  return rc == 0;
#else
  (void)glslang_path;
  (void)tmp_dir;
  return false;
#endif
}

bool kido_sb_install_compiler_confinement(bool use_tsync) {
#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__)) && \
    defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
#if defined(__x86_64__)
  const uint32_t arch = KIDO_SB_AUDIT_ARCH_X86_64;
#elif defined(__aarch64__)
  const uint32_t arch = KIDO_SB_AUDIT_ARCH_AARCH64;
#endif
  kido_sb_bpf_insn_t prog[KIDO_SB_BPF_MAX_INSNS];
  size_t len = 0u;
  if (!kido_sb_build_compiler_bpf(arch, prog, KIDO_SB_BPF_MAX_INSNS, &len)) return false;
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return false;
  if (!kido_sb_install_deny_all_landlock()) return false;
  return kido_sb_apply_seccomp_prog(prog, len, use_tsync, true);
#else
  (void)use_tsync;
  return false;
#endif
}

bool kido_sb_install_glslang_confinement(const char *glslang_path, const char *tmp_dir) {
#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__)) && \
    defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
#if defined(__x86_64__)
  const uint32_t arch = KIDO_SB_AUDIT_ARCH_X86_64;
#elif defined(__aarch64__)
  const uint32_t arch = KIDO_SB_AUDIT_ARCH_AARCH64;
#endif
  kido_sb_bpf_insn_t prog[KIDO_SB_BPF_MAX_INSNS];
  size_t len = 0u;
  if (!kido_sb_build_glslang_bpf(arch, prog, KIDO_SB_BPF_MAX_INSNS, &len)) return false;
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return false;
  if (!kido_sb_install_glslang_landlock(glslang_path, tmp_dir)) return false;
  return kido_sb_apply_seccomp_prog(prog, len, false, true);
#else
  (void)glslang_path;
  (void)tmp_dir;
  return false;
#endif
}
