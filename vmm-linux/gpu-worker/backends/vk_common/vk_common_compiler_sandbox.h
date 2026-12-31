/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Shared process isolation, FD hygiene, bounded-deadline socket IPC, GLSL
 * preprocessor validation, and confined glslangValidator runner for KMTL
 * GPU worker shader compiler sandboxes.
 */
#ifndef KIDO_VK_COMMON_COMPILER_SANDBOX_H
#define KIDO_VK_COMMON_COMPILER_SANDBOX_H

#include "vk_common_compiler_seccomp.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIDO_SB_MAX_GLSL_BYTES  (8u << 20)
#define KIDO_SB_MAX_SPIRV_BYTES (8u << 20)
#define KIDO_SB_DEF_TIMEOUT_MS  15000ULL

/* Shader stage IDs matching MTLFunctionType / KMTL_FN_TYPE_*. */
#define KIDO_SB_STAGE_VERTEX   1u
#define KIDO_SB_STAGE_FRAGMENT 2u
#define KIDO_SB_STAGE_COMPUTE  3u

/* Monotonic timestamp in nanoseconds and saturating deadline computation. */
uint64_t kido_sb_monotonic_ns(void);
uint64_t kido_sb_deadline_from_ms(uint64_t timeout_ms);

/* Executable path resolution helpers. */
void kido_sb_resolve_self_exe(char *out, size_t out_cap);
void kido_sb_resolve_executable_in_path(const char *name, char *out, size_t out_cap);
void kido_sb_resolve_glslang_path(char *out, size_t out_cap);

/* Async-signal-safe FD hygiene and pre-fork environment allowlist helpers. */
void kido_sb_close_fds_from(int min_fd);
int kido_sb_move_fd_above(int fd, int min_target);
void kido_sb_dup2_or_exit(int oldfd, int newfd);
void kido_sb_build_allowlisted_envp(const char *const *allowlist,
                                    size_t allow_count,
                                    char **out_envp,
                                    size_t out_cap);

/* Blocking and bounded-deadline stream socket IPC helpers. */
int kido_sb_read_exact_eof(int fd, void *buf, size_t len);
bool kido_sb_write_all(int fd, const void *buf, size_t len);
bool kido_sb_send_all_deadline(int fd,
                               const void *buf,
                               size_t len,
                               bool has_deadline,
                               uint64_t deadline_ns);
bool kido_sb_recv_all_deadline(int fd,
                               void *buf,
                               size_t len,
                               bool has_deadline,
                               uint64_t deadline_ns);

/* Child process lifecycle and resource limits. */
void kido_sb_reap_child_bounded(pid_t pid, bool kill_immediately);
bool kido_sb_apply_compiler_rlimits(uint64_t as_bytes, uint64_t fsize_bytes, uint64_t nofile);

/*
 * Spawn a re-exec'd isolated child process wired to FD 3 over an AF_UNIX
 * socketpair, with /dev/null stdio, PDEATHSIG=SIGKILL, DUMPABLE=0,
 * NO_NEW_PRIVS=1, all FDs >= 4 closed, and optional compiler rlimits.
 */
bool kido_sb_spawn_reexec_child(const char *exe_path,
                                const char *mode_flag,
                                char *const envp[],
                                bool apply_compiler_rlimits,
                                pid_t *out_pid,
                                int *out_fd);

/* Reject NUL bytes, GLSL include extensions, #include, and quoted #line directives. */
bool kido_sb_validate_glsl_no_includes(const char *glsl, size_t len);

/*
 * Compile validated GLSL 450 source into Vulkan 1.3 SPIR-V inside a
 * Landlock + seccomp-bpf + rlimit-confined glslangValidator subprocess.
 * fn_type uses KMTL_FN_TYPE_{VERTEX=1,FRAGMENT=2,KERNEL=3}.
 */
bool kido_sb_compile_glsl_to_spirv(const char *glslang_path,
                                   const char *glsl,
                                   size_t glsl_len,
                                   uint32_t fn_type,
                                   uint64_t compile_timeout_ms,
                                   uint32_t **out_words,
                                   size_t *out_bytes,
                                   char *err_buf,
                                   size_t err_cap);

#ifdef __cplusplus
}
#endif

#endif /* KIDO_VK_COMMON_COMPILER_SANDBOX_H */
