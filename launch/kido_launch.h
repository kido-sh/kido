/* Copyright (c) 2026 The kido authors. SPDX-License-Identifier: Apache-2.0 */
#ifndef KIDO_LAUNCH_H
#define KIDO_LAUNCH_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define KIDO_LAUNCH_VERSION      "0.1.0"
#define KIDO_CLONE_INTO_CGROUP   0x0000000200000000ULL /* 1ULL << 33 (Linux 5.7+) */
#define KIDO_CGROUP2_SUPER_MAGIC 0x63677270ULL

#define KIDO_OOM_ADJ_MIN         (-1000)
#define KIDO_OOM_ADJ_MAX         1000
#define KIDO_READY_FD_MIN        3
#define KIDO_READY_FD_MAX        64
#define KIDO_DEFAULT_READY_FD    3
#define KIDO_DEFAULT_KILL_WAIT   5000
#define KIDO_MIN_KILL_WAIT       10
#define KIDO_MAX_KILL_WAIT       600000
#define KIDO_MAX_READY_LINE      4096
#define KIDO_MAX_PREFIX_LEN      64

/* Exact Linux 5.7+ struct clone_args ABI (88 bytes, 8-byte aligned). */
struct kido_clone_args {
    uint64_t flags, pidfd, child_tid, parent_tid, exit_signal;
    uint64_t stack, stack_size, tls, set_tid, set_tid_size, cgroup;
};
_Static_assert(sizeof(struct kido_clone_args) == 88, "clone_args must be 88 bytes");

struct kido_launch_opts {
    const char *cgroup_path;
    const char *chdir_path;
    const char *child_log_path;
    const char *event_prefix;
    int allow_cgroup_procs_fallback;
    int has_oom_score_adj;
    int oom_score_adj;
    int ready_fd;
    int inject_ready_arg;
    int event_fd;
    int event_fd_explicit;
    int lifeline_fd;
    int kill_wait_ms;
    int show_help;
    int show_version;
    int child_argc;
    char *const *child_argv;
};

int kido_parse_int_strict(const char *s, int min_v, int max_v, int *out);
int kido_parse_args(int argc, char *const argv[], struct kido_launch_opts *out,
                    char *errbuf, size_t errlen);
int kido_build_child_argv(const struct kido_launch_opts *opts, char ***out_argv,
                          char *ready_num_buf, size_t ready_num_len);
int kido_parse_cgroup_populated(const char *content, int *populated_out);
int kido_format_ready_event(const char *raw, size_t raw_len, const char *prefix,
                            char *out, size_t out_len, int *is_valid_out);
int kido_write_all_fd(int fd, const char *buf, size_t len);
void kido_emit_event(int event_fd, const char *prefix, const char *line);
int kido_wstatus_to_exit_code(int wstatus);

int kido_open_cgroup_dir(const char *path, char *errbuf, size_t errlen);
int kido_spawn_child(const struct kido_launch_opts *opts, int cgroup_dir_fd,
                     int ready_w_fd, int child_out_fd, int child_err_fd,
                     int sig_pipe_r, int lifeline_fd,
                     pid_t *child_pid_out, int *used_clone3_out,
                     int *exec_enoent_out, char *errbuf, size_t errlen);
int kido_kill_and_drain(pid_t child_pid, int cgroup_dir_fd, int kill_wait_ms,
                        int force_kill, int *reaped_out, int *wstatus_out);

#endif /* KIDO_LAUNCH_H */
