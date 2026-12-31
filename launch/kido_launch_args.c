/* Copyright (c) 2026 The kido authors. SPDX-License-Identifier: Apache-2.0 */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "kido_launch.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static int fail_err(char *buf, size_t len, const char *msg) {
    if (buf && len) (void)snprintf(buf, len, "%s", msg ? msg : "invalid argument");
    return -1;
}

int kido_parse_int_strict(const char *s, int min_v, int max_v, int *out) {
    if (!s || !s[0] || !out || (unsigned char)s[0] <= ' ') return -1;
    errno = 0;
    char *end = NULL;
    long val = strtol(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || val < (long)min_v || val > (long)max_v) return -1;
    *out = (int)val;
    return 0;
}

static int bad_text(const char *s, int allow_empty) {
    if (!s || (!allow_empty && !s[0])) return 1;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p < 0x20 || *p == 0x7F) return 1;
    }
    return 0;
}

int kido_parse_args(int argc, char *const argv[], struct kido_launch_opts *out,
                    char *errbuf, size_t errlen) {
    if (!out || argc < 1 || !argv) return fail_err(errbuf, errlen, "invalid argument vector");
    memset(out, 0, sizeof(*out));
    out->event_prefix = "";
    out->ready_fd = -1;
    out->inject_ready_arg = 1;
    out->event_fd = STDOUT_FILENO;
    out->lifeline_fd = STDIN_FILENO;
    out->kill_wait_ms = KIDO_DEFAULT_KILL_WAIT;

    int i = 1;
    while (i < argc) {
        const char *a = argv[i++];
        if (strcmp(a, "--") == 0) break;
        if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) { out->show_help = 1; return 0; }
        if (strcmp(a, "--version") == 0) { out->show_version = 1; return 0; }
        if (strcmp(a, "--allow-cgroup-procs-fallback") == 0) { out->allow_cgroup_procs_fallback = 1; continue; }
        if (strcmp(a, "--ready-fd-no-arg") == 0) { out->inject_ready_arg = 0; continue; }
        if (strcmp(a, "--no-lifeline") == 0) { out->lifeline_fd = -1; continue; }
        if (strcmp(a, "--cgroup") == 0) {
            if (i >= argc || bad_text(argv[i], 0) || argv[i][0] != '/')
                return fail_err(errbuf, errlen, "--cgroup requires an absolute path");
            out->cgroup_path = argv[i++];
        } else if (strcmp(a, "--chdir") == 0) {
            if (i >= argc || bad_text(argv[i], 0)) return fail_err(errbuf, errlen, "--chdir requires a path");
            out->chdir_path = argv[i++];
        } else if (strcmp(a, "--child-log") == 0) {
            if (i >= argc || bad_text(argv[i], 0)) return fail_err(errbuf, errlen, "--child-log requires a path");
            out->child_log_path = argv[i++];
        } else if (strcmp(a, "--event-prefix") == 0) {
            if (i >= argc || strlen(argv[i]) > KIDO_MAX_PREFIX_LEN || bad_text(argv[i], 1))
                return fail_err(errbuf, errlen, "--event-prefix must be <= 64 printable bytes");
            out->event_prefix = argv[i++];
        } else if (strcmp(a, "--oom-score-adj") == 0) {
            if (i >= argc || kido_parse_int_strict(argv[i++], KIDO_OOM_ADJ_MIN, KIDO_OOM_ADJ_MAX, &out->oom_score_adj) != 0)
                return fail_err(errbuf, errlen, "--oom-score-adj must be in -1000..1000");
            out->has_oom_score_adj = 1;
        } else if (strcmp(a, "--ready-fd") == 0) {
            if (i >= argc) return fail_err(errbuf, errlen, "--ready-fd requires 3..64 or 'auto'");
            const char *v = argv[i++];
            if (strcmp(v, "auto") == 0) out->ready_fd = KIDO_DEFAULT_READY_FD;
            else if (kido_parse_int_strict(v, KIDO_READY_FD_MIN, KIDO_READY_FD_MAX, &out->ready_fd) != 0)
                return fail_err(errbuf, errlen, "--ready-fd must be 'auto' or 3..64");
        } else if (strcmp(a, "--event-fd") == 0) {
            if (i >= argc || kido_parse_int_strict(argv[i++], 1, 1024, &out->event_fd) != 0)
                return fail_err(errbuf, errlen, "--event-fd must be in 1..1024");
            out->event_fd_explicit = 1;
        } else if (strcmp(a, "--lifeline-fd") == 0) {
            if (i >= argc || kido_parse_int_strict(argv[i++], 0, 1024, &out->lifeline_fd) != 0)
                return fail_err(errbuf, errlen, "--lifeline-fd must be in 0..1024");
        } else if (strcmp(a, "--kill-wait-ms") == 0) {
            if (i >= argc || kido_parse_int_strict(argv[i++], KIDO_MIN_KILL_WAIT, KIDO_MAX_KILL_WAIT, &out->kill_wait_ms) != 0)
                return fail_err(errbuf, errlen, "--kill-wait-ms must be in 10..600000");
        } else {
            if (errbuf && errlen) (void)snprintf(errbuf, errlen, "unknown option '%s' (use '-- <bin>')", a);
            return -1;
        }
    }
    if (i >= argc || !argv[i] || !argv[i][0]) return fail_err(errbuf, errlen, "missing target binary after '--'");
    if (out->lifeline_fd >= 0 && out->lifeline_fd == out->event_fd)
        return fail_err(errbuf, errlen, "--lifeline-fd and --event-fd must be distinct");
    out->child_argc = argc - i;
    out->child_argv = &argv[i];
    return 0;
}

int kido_build_child_argv(const struct kido_launch_opts *opts, char ***out_argv,
                          char *ready_num_buf, size_t ready_num_len) {
    if (!opts || !out_argv || opts->child_argc <= 0 || !opts->child_argv) return -1;
    int inject = (opts->ready_fd >= KIDO_READY_FD_MIN && opts->inject_ready_arg);
    for (int i = 1; opts->ready_fd >= KIDO_READY_FD_MIN && i < opts->child_argc; i++) {
        const char *existing_val = NULL;
        if (strcmp(opts->child_argv[i], "--ready-fd") == 0) {
            if (i + 1 >= opts->child_argc) return -1;
            existing_val = opts->child_argv[i + 1];
        } else if (strncmp(opts->child_argv[i], "--ready-fd=", 11) == 0) {
            existing_val = opts->child_argv[i] + 11;
        }
        if (existing_val) {
            int parsed = -1;
            if (kido_parse_int_strict(existing_val, KIDO_READY_FD_MIN, KIDO_READY_FD_MAX,
                                      &parsed) != 0 ||
                parsed != opts->ready_fd) {
                return -1;
            }
            inject = 0;
        }
    }
    char **vec = (char **)calloc((size_t)opts->child_argc + (inject ? 2U : 0U) + 1U, sizeof(char *));
    if (!vec) return -1;
    for (int i = 0; i < opts->child_argc; i++) vec[i] = opts->child_argv[i];
    if (inject) {
        if (!ready_num_buf || ready_num_len < 12) { free(vec); return -1; }
        (void)snprintf(ready_num_buf, ready_num_len, "%d", opts->ready_fd);
        vec[opts->child_argc] = (char *)"--ready-fd";
        vec[opts->child_argc + 1] = ready_num_buf;
    }
    *out_argv = vec;
    return 0;
}

int kido_parse_cgroup_populated(const char *content, int *populated_out) {
    if (!content || !populated_out) return -1;
    for (const char *p = content; *p; ) {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        if (len >= 11 && strncmp(p, "populated", 9) == 0 && (p[9] == ' ' || p[9] == '\t')) {
            const char *v = p + 10;
            while (v < p + len && (*v == ' ' || *v == '\t')) v++;
            if (v < p + len && (*v == '0' || *v == '1')) {
                const char *r = v + 1;
                while (r < p + len && (*r == ' ' || *r == '\t' || *r == '\r')) r++;
                if (r == p + len) { *populated_out = (*v == '1'); return 0; }
            }
        }
        if (!eol) break;
        p = eol + 1;
    }
    return -1;
}

int kido_format_ready_event(const char *raw, size_t raw_len, const char *prefix,
                            char *out, size_t out_len, int *is_valid_out) {
    if (!out || out_len < 16 || !is_valid_out) return -1;
    *is_valid_out = 0;
    while (raw_len > 0 && (raw[raw_len - 1] == '\n' || raw[raw_len - 1] == '\r')) raw_len--;
    if (raw_len == 0) return 0;
    char clean[KIDO_MAX_READY_LINE];
    size_t cap = raw_len < sizeof(clean) - 1 ? raw_len : sizeof(clean) - 1;
    for (size_t i = 0; i < cap; i++) {
        unsigned char c = (unsigned char)raw[i];
        clean[i] = (c < 0x20 || c == 0x7F) ? ' ' : (char)c;
    }
    clean[cap] = '\0';
    int ok = (strcmp(clean, "READY") == 0 || strncmp(clean, "READY ", 6) == 0 ||
              strcmp(clean, "ERR") == 0 || strncmp(clean, "ERR ", 4) == 0);
    *is_valid_out = ok;
    const char *pfx = prefix ? prefix : "";
    int n = ok ? snprintf(out, out_len, "%s%s\n", pfx, clean)
               : snprintf(out, out_len, "%sERR unexpected ready-fd message: %s\n", pfx, clean);
    return (n > 0 && (size_t)n < out_len) ? n : (int)(out_len - 1);
}

int kido_write_all_fd(int fd, const char *buf, size_t len) {
    for (size_t off = 0; off < len; ) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) { if (errno == EINTR) continue; return -1; }
        if (n == 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

void kido_emit_event(int event_fd, const char *prefix, const char *line) {
    if (event_fd < 0 || !line) return;
    char buf[KIDO_MAX_READY_LINE + KIDO_MAX_PREFIX_LEN + 8];
    int n = snprintf(buf, sizeof(buf), "%s%s\n", prefix ? prefix : "", line);
    if (n > 0) (void)kido_write_all_fd(event_fd, buf, (size_t)n < sizeof(buf) ? (size_t)n : sizeof(buf) - 1);
}

int kido_wstatus_to_exit_code(int wstatus) {
    if (WIFEXITED(wstatus)) return WEXITSTATUS(wstatus);
    return WIFSIGNALED(wstatus) ? (128 + WTERMSIG(wstatus)) : 1;
}
