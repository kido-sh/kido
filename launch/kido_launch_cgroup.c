/* Copyright (c) 2026 The kido authors. SPDX-License-Identifier: Apache-2.0 */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "kido_launch.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifdef __linux__
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#ifndef SYS_clone3
#define SYS_clone3 435
#endif
#ifndef SYS_close_range
#define SYS_close_range 436
#endif
#endif

extern char **environ;

enum { OP_NONE = 0, OP_OOM = 1, OP_PROCS = 2, OP_CHDIR = 3, OP_FD = 4, OP_EXEC = 5 };
struct child_err { int op; int err_no; };

static int make_cloexec_pipe(int fds[2]) {
#ifdef __linux__
    return pipe2(fds, O_CLOEXEC);
#else
    if (pipe(fds) != 0) return -1;
    if (fcntl(fds[0], F_SETFD, FD_CLOEXEC) != 0 || fcntl(fds[1], F_SETFD, FD_CLOEXEC) != 0) {
        int s = errno;
        close(fds[0]);
        close(fds[1]);
        errno = s;
        return -1;
    }
    return 0;
#endif
}

static uint64_t mono_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void sanitize_text(const char *src, char *dst, size_t dst_len) {
    if (!dst || dst_len == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t i = 0;
    for (; src[i] && i + 1 < dst_len; i++) {
        unsigned char c = (unsigned char)src[i];
        dst[i] = (c < 0x20 || c == 0x7F) ? ' ' : (char)c;
    }
    dst[i] = '\0';
}

static int err_msg(char *buf, size_t len, const char *ctx, int e) {
    if (buf && len) {
        char safe[256];
        sanitize_text(ctx, safe, sizeof(safe));
        (void)snprintf(buf, len, "%s: %s", safe, strerror(e));
    }
    errno = e;
    return -1;
}

int kido_open_cgroup_dir(const char *path, char *errbuf, size_t errlen) {
    if (!path) return -1;
#ifndef __linux__
    if (errbuf && errlen) (void)snprintf(errbuf, errlen, "--cgroup '%s' requires Linux", path);
    errno = ENOSYS;
    return -1;
#else
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return err_msg(errbuf, errlen, path, errno);
    struct statfs st;
    if (fstatfs(fd, &st) != 0 || (uint64_t)st.f_type != KIDO_CGROUP2_SUPER_MAGIC) {
        int s = errno ? errno : EINVAL;
        close(fd);
        errno = s;
        if (errbuf && errlen) (void)snprintf(errbuf, errlen, "'%s' is not a cgroup v2 directory", path);
        return -1;
    }
    /* Non-root cgroup v2 directories always expose cgroup.events; reject the cgroup v2 root
     * so drain/kill can never target unrelated host processes in the root cgroup. */
    if (faccessat(fd, "cgroup.events", F_OK, AT_SYMLINK_NOFOLLOW) != 0) {
        int s = errno ? errno : EINVAL;
        close(fd);
        errno = s;
        if (errbuf && errlen) {
            (void)snprintf(errbuf, errlen, "'%s' lacks cgroup.events (refusing cgroup v2 root)", path);
        }
        return -1;
    }
    return fd;
#endif
}

static void child_fail(int err_fd, int op, int err_no, int code) {
    struct child_err msg = { .op = op, .err_no = err_no };
    if (err_fd >= 0) {
        ssize_t ignored = write(err_fd, &msg, sizeof(msg));
        (void)ignored;
    }
    _exit(code);
}

static int child_move_above(int fd, int min_fd) {
    return (fd < 0 || fd >= min_fd) ? fd : fcntl(fd, F_DUPFD_CLOEXEC, min_fd);
}

static int child_dup2_keep(int src, int dst) {
    if (src == dst) {
        int fl = fcntl(dst, F_GETFD);
        return (fl < 0) ? -1 : fcntl(dst, F_SETFD, fl & ~FD_CLOEXEC);
    }
    while (dup2(src, dst) < 0) {
        if (errno != EINTR) return -1;
    }
    return 0;
}

static void child_close_extra_fds(int ready_fd, int err_slot) {
    for (int fd = 3; fd < err_slot; fd++) {
        if (fd != ready_fd) close(fd);
    }
#ifdef __linux__
    if (syscall(SYS_close_range, (unsigned int)(err_slot + 1), UINT_MAX, 0U) == 0) return;
#endif
    struct rlimit rl;
    int limit = 1024;
    if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur > 0) {
        limit = (rl.rlim_cur > 4096) ? 4096 : (int)rl.rlim_cur;
    }
    for (int fd = err_slot + 1; fd < limit; fd++) close(fd);
}

static const char *op_name(int s) {
    static const char *const names[] = {
        "child setup", "write /proc/self/oom_score_adj", "write cgroup.procs",
        "chdir", "child fd setup", "execve"
    };
    return (s >= 0 && s <= OP_EXEC) ? names[s] : names[0];
}

int kido_spawn_child(const struct kido_launch_opts *opts, int cgroup_dir_fd,
                     int ready_w_fd, int child_out_fd, int child_err_fd,
                     int sig_pipe_r, int lifeline_fd,
                     pid_t *child_pid_out, int *used_clone3_out,
                     int *exec_enoent_out, char *errbuf, size_t errlen) {
    if (!opts || !child_pid_out) return -1;
    if (exec_enoent_out) *exec_enoent_out = 0;
#ifndef __linux__
    if (opts->has_oom_score_adj) {
        if (errbuf && errlen) (void)snprintf(errbuf, errlen, "--oom-score-adj requires Linux");
        return -1;
    }
#endif
    char ready_num[16], oom_buf[24];
    char **child_argv = NULL;
    int devnull_fd = -1, procs_fd = -1, exec_pipe[2] = { -1, -1 };
    int used_clone3 = 0, saved = 0;
    pid_t parent_pid = getpid();
    pid_t pid = -1;

    if (kido_build_child_argv(opts, &child_argv, ready_num, sizeof(ready_num)) != 0) {
        if (errbuf && errlen) (void)snprintf(errbuf, errlen, "failed to prepare child argv");
        return -1;
    }
    size_t oom_len = 0;
    if (opts->has_oom_score_adj) {
        int n = snprintf(oom_buf, sizeof(oom_buf), "%d\n", opts->oom_score_adj);
        oom_len = (n > 0) ? (size_t)n : 0;
    }
    devnull_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (devnull_fd < 0 || make_cloexec_pipe(exec_pipe) != 0) {
        saved = errno;
        (void)err_msg(errbuf, errlen, "setup pipes", saved);
        goto fail;
    }

#ifdef __linux__
    if (cgroup_dir_fd >= 0) {
        struct kido_clone_args cl;
        memset(&cl, 0, sizeof(cl));
        cl.flags = KIDO_CLONE_INTO_CGROUP;
        cl.exit_signal = (uint64_t)SIGCHLD;
        cl.cgroup = (uint64_t)cgroup_dir_fd;
        long rc = -1;
        do { rc = syscall(SYS_clone3, &cl, sizeof(cl)); } while (rc < 0 && errno == EINTR);
        if (rc >= 0) {
            pid = (pid_t)rc;
            used_clone3 = 1;
        } else {
            saved = errno;
            int fb = opts->allow_cgroup_procs_fallback &&
                     (saved == ENOSYS || saved == EPERM || saved == EINVAL ||
                      saved == EOPNOTSUPP || saved == EACCES);
            if (!fb) { (void)err_msg(errbuf, errlen, "clone3(CLONE_INTO_CGROUP)", saved); goto fail; }
            procs_fd = openat(cgroup_dir_fd, "cgroup.procs", O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
            if (procs_fd < 0) { saved = errno; (void)err_msg(errbuf, errlen, "open cgroup.procs", saved); goto fail; }
            pid = fork();
        }
    } else {
        pid = fork();
    }
#else
    (void)cgroup_dir_fd;
    pid = fork();
#endif

    if (pid < 0) {
        saved = errno;
        (void)err_msg(errbuf, errlen, "fork", saved);
        goto fail;
    }

    if (pid == 0) {
        close(exec_pipe[0]);
        int err_fd = exec_pipe[1];
        signal(SIGPIPE, SIG_DFL);
        signal(SIGTERM, SIG_DFL);
        signal(SIGINT, SIG_DFL);
        signal(SIGHUP, SIG_DFL);
        signal(SIGQUIT, SIG_DFL);
        signal(SIGCHLD, SIG_DFL);
        sigset_t empty;
        sigemptyset(&empty);
        (void)sigprocmask(SIG_SETMASK, &empty, NULL);
#ifdef __linux__
        (void)prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
        if (getppid() != parent_pid) _exit(126);
#else
        (void)parent_pid;
#endif
        (void)setsid();
#ifdef __linux__
        if (opts->has_oom_score_adj) {
            int ofd = open("/proc/self/oom_score_adj", O_WRONLY | O_CLOEXEC);
            if (ofd < 0 || kido_write_all_fd(ofd, oom_buf, oom_len) != 0) {
                int s = errno;
                if (ofd >= 0) close(ofd);
                child_fail(err_fd, OP_OOM, s, 126);
            }
            close(ofd);
        }
        if (procs_fd >= 0) {
            if (kido_write_all_fd(procs_fd, "0\n", 2) != 0) {
                int s = errno;
                close(procs_fd);
                child_fail(err_fd, OP_PROCS, s, 126);
            }
            close(procs_fd);
        }
#else
        (void)oom_buf;
        (void)oom_len;
#endif
        if (opts->chdir_path && chdir(opts->chdir_path) != 0) child_fail(err_fd, OP_CHDIR, errno, 126);
        int err_slot = ((opts->ready_fd >= KIDO_READY_FD_MIN) ? opts->ready_fd : 2) + 1;
        int tmp = err_slot + 1;
        int d_fd = child_move_above(devnull_fd, tmp);
        int o_fd = child_move_above(child_out_fd, tmp);
        int e_fd = child_move_above(child_err_fd, tmp);
        int r_fd = (ready_w_fd >= 0) ? child_move_above(ready_w_fd, tmp) : -1;
        int x_fd = child_move_above(err_fd, tmp);
        if (d_fd < 0 || o_fd < 0 || e_fd < 0 || x_fd < 0 || (ready_w_fd >= 0 && r_fd < 0) ||
            dup2(x_fd, err_slot) < 0 || fcntl(err_slot, F_SETFD, FD_CLOEXEC) != 0 ||
            child_dup2_keep(d_fd, 0) != 0 || child_dup2_keep(o_fd, 1) != 0 ||
            child_dup2_keep(e_fd, 2) != 0 || (r_fd >= 0 && child_dup2_keep(r_fd, opts->ready_fd) != 0)) {
            child_fail(x_fd >= 0 ? x_fd : err_fd, OP_FD, errno, 126);
        }
        child_close_extra_fds(opts->ready_fd, err_slot);
        execve(child_argv[0], child_argv, environ);
        child_fail(err_slot, OP_EXEC, errno, errno == ENOENT ? 127 : 126);
    }

    if (procs_fd >= 0) close(procs_fd);
    close(exec_pipe[1]);
    close(devnull_fd);
    free(child_argv);

    /* Poll exec_pipe[0] alongside sig_pipe_r and lifeline_fd so a frozen cgroup
     * cannot strand the launcher if the supervisor dies or signals termination. */
    struct child_err cerr = { OP_NONE, 0 };
    size_t got = 0;
    int aborted = 0;
    while (got < sizeof(cerr)) {
        struct pollfd pfds[3];
        nfds_t nfds = 0;
        int i_ex = (int)nfds, i_sig = -1, i_life = -1;
        pfds[nfds++] = (struct pollfd){ .fd = exec_pipe[0], .events = POLLIN, .revents = 0 };
        if (sig_pipe_r >= 0) {
            i_sig = (int)nfds;
            pfds[nfds++] = (struct pollfd){ .fd = sig_pipe_r, .events = POLLIN, .revents = 0 };
        }
        if (lifeline_fd >= 0) {
            i_life = (int)nfds;
            pfds[nfds++] = (struct pollfd){ .fd = lifeline_fd, .events = POLLIN, .revents = 0 };
        }
        if (poll(pfds, nfds, -1) < 0) {
            if (errno == EINTR) continue;
            aborted = 1;
            break;
        }
        if (pfds[i_ex].revents) {
            ssize_t n = read(exec_pipe[0], ((char *)&cerr) + got, sizeof(cerr) - got);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            got += (size_t)n;
            continue;
        }
        if (i_sig >= 0 && (pfds[i_sig].revents & POLLIN)) {
            unsigned char sb[64];
            ssize_t sn = read(sig_pipe_r, sb, sizeof(sb));
            for (ssize_t k = 0; k < sn; k++) {
                if (sb[k] == (unsigned char)SIGTERM || sb[k] == (unsigned char)SIGINT ||
                    sb[k] == (unsigned char)SIGHUP || sb[k] == (unsigned char)SIGQUIT) {
                    aborted = 1;
                }
            }
            if (aborted) break;
        }
        if (i_life >= 0 && pfds[i_life].revents) {
            if (pfds[i_life].revents & (POLLERR | POLLNVAL)) {
                aborted = 1;
                break;
            }
            if (pfds[i_life].revents & POLLIN) {
                char tmp[64];
                ssize_t n = read(lifeline_fd, tmp, sizeof(tmp));
                if (n == 0 || (n < 0 && errno != EINTR)) {
                    aborted = 1;
                    break;
                }
            } else if (pfds[i_life].revents & POLLHUP) {
                aborted = 1;
                break;
            }
        }
    }
    close(exec_pipe[0]);
    if (aborted) {
        int reaped = 0, wst = 0;
        (void)kido_kill_and_drain(pid, cgroup_dir_fd, opts->kill_wait_ms, 1, &reaped, &wst);
        if (errbuf && errlen) (void)snprintf(errbuf, errlen, "spawn aborted during child exec");
        errno = EINTR;
        return -1;
    }
    if (got == sizeof(cerr) && cerr.op != OP_NONE) {
        int reaped = 0, wst = 0;
        (void)kido_kill_and_drain(pid, cgroup_dir_fd, opts->kill_wait_ms, 1, &reaped, &wst);
        if (errbuf && errlen) {
            char safe_bin[256];
            sanitize_text(opts->child_argv[0], safe_bin, sizeof(safe_bin));
            (void)snprintf(errbuf, errlen, "%s '%s': %s",
                           op_name(cerr.op), safe_bin, strerror(cerr.err_no));
        }
        if (exec_enoent_out) *exec_enoent_out = (cerr.op == OP_EXEC && cerr.err_no == ENOENT);
        errno = cerr.err_no;
        return -1;
    }
    *child_pid_out = pid;
    if (used_clone3_out) *used_clone3_out = used_clone3;
    return 0;

fail:
    if (procs_fd >= 0) close(procs_fd);
    if (exec_pipe[0] >= 0) close(exec_pipe[0]);
    if (exec_pipe[1] >= 0) close(exec_pipe[1]);
    if (devnull_fd >= 0) close(devnull_fd);
    free(child_argv);
    errno = saved;
    return -1;
}

#ifdef __linux__
static int write_cgroup_kill(int cg_fd) {
    int fd = openat(cg_fd, "cgroup.kill", O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    int rc = kido_write_all_fd(fd, "1\n", 2), s = errno;
    close(fd);
    errno = s;
    return rc;
}

static void kill_cgroup_procs_fallback(int cg_fd) {
    int fd = openat(cg_fd, "cgroup.procs", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return;
    size_t cap = 4096, len = 0;
    const size_t max_cap = 4U * 1024U * 1024U;
    char *buf = (char *)malloc(cap);
    if (!buf) {
        close(fd);
        return;
    }
    int saw_eof = 0;
    for (;;) {
        if (len + 1 >= cap) {
            if (cap >= max_cap) break;
            size_t ncap = cap * 2;
            if (ncap > max_cap) ncap = max_cap;
            char *nbuf = (char *)realloc(buf, ncap);
            if (!nbuf) break;
            buf = nbuf;
            cap = ncap;
        }
        ssize_t n = read(fd, buf + len, cap - 1 - len);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) {
            saw_eof = 1;
            break;
        }
        len += (size_t)n;
    }
    close(fd);
    if (len == 0) {
        free(buf);
        return;
    }
    /* If the read stopped before EOF (cap or read error), drop any partial final line so a
     * truncated PID prefix can never signal an unrelated host process. */
    if (!saw_eof) {
        while (len > 0 && buf[len - 1] != '\n') len--;
    }
    buf[len] = '\0';
    pid_t self = getpid();
    const char *p = buf;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (!*p) break;
        char *end = NULL;
        errno = 0;
        long v = strtol(p, &end, 10);
        if (end == p) {
            while (*p && *p != '\n') p++;
            continue;
        }
        if (errno == 0 && (*end == '\0' || *end == '\n' || *end == '\r' || *end == ' ') &&
            v > 1 && (pid_t)v != self) {
            (void)kill((pid_t)v, SIGKILL);
        }
        p = end;
    }
    free(buf);
}

static int pread_cgroup_populated(int events_fd, int *pop) {
    if (events_fd < 0) return -1;
    char buf[1024];
    ssize_t n;
    do {
        n = pread(events_fd, buf, sizeof(buf) - 1, 0);
    } while (n < 0 && errno == EINTR);
    if (n <= 0) return -1;
    buf[n] = '\0';
    return kido_parse_cgroup_populated(buf, pop);
}
#endif

static void kill_fallback_unreaped(pid_t pid, int reaped) {
    if (!reaped && pid > 1) {
        (void)kill(-pid, SIGKILL);
        (void)kill(pid, SIGKILL);
    }
}

int kido_kill_and_drain(pid_t child_pid, int cgroup_dir_fd, int kill_wait_ms,
                        int force_kill, int *reaped_out, int *wstatus_out) {
    int reaped = reaped_out ? *reaped_out : 0, wstatus = wstatus_out ? *wstatus_out : 0;
    uint64_t deadline = mono_ms() + (uint64_t)(kill_wait_ms > 0 ? kill_wait_ms : KIDO_DEFAULT_KILL_WAIT);
    uint64_t last_kill = 0;
    int use_cg_kill = 0, killed_once = 0;
    int empty = 1;
#ifdef __linux__
    int events_fd = (cgroup_dir_fd >= 0)
        ? openat(cgroup_dir_fd, "cgroup.events", O_RDONLY | O_NOFOLLOW | O_CLOEXEC) : -1;
#else
    (void)cgroup_dir_fd;
    (void)use_cg_kill;
#endif
    /* When force_kill is requested and the child is not yet reaped, signal its process
     * group BEFORE waitpid so grandchildren are killed before child_pid can be recycled. */
    if (force_kill && !reaped && child_pid > 1) {
#ifdef __linux__
        if (cgroup_dir_fd >= 0 && write_cgroup_kill(cgroup_dir_fd) == 0) {
            use_cg_kill = 1;
        } else {
            if (cgroup_dir_fd >= 0) kill_cgroup_procs_fallback(cgroup_dir_fd);
            kill_fallback_unreaped(child_pid, 0);
        }
#else
        kill_fallback_unreaped(child_pid, 0);
#endif
        killed_once = 1;
        last_kill = mono_ms();
    }

    for (;;) {
        if (!reaped && child_pid > 0) {
            pid_t r = waitpid(child_pid, &wstatus, WNOHANG);
            if (r == child_pid || (r < 0 && errno == ECHILD)) reaped = 1;
        }
        empty = 1;
#ifdef __linux__
        if (cgroup_dir_fd >= 0) {
            int pop = 1;
            if (pread_cgroup_populated(events_fd, &pop) == 0) {
                empty = (pop == 0);
            } else {
                empty = 0; /* Fail closed: never assume empty on cgroup.events read error. */
            }
        }
#endif
        if (reaped && empty) break;
        uint64_t now = mono_ms();
        if ((!killed_once && (force_kill || !reaped || !empty)) ||
            (killed_once && now >= last_kill + 50ULL)) {
#ifdef __linux__
            if (cgroup_dir_fd >= 0 && (!killed_once || use_cg_kill) &&
                write_cgroup_kill(cgroup_dir_fd) == 0) {
                use_cg_kill = 1;
            } else {
                if (cgroup_dir_fd >= 0) kill_cgroup_procs_fallback(cgroup_dir_fd);
                kill_fallback_unreaped(child_pid, reaped);
            }
#else
            kill_fallback_unreaped(child_pid, reaped);
#endif
            killed_once = 1;
            last_kill = now;
        }
        if (now >= deadline) break;
        int step = (int)((deadline - now) < 15ULL ? (deadline - now) : 15ULL);
        step = step < 1 ? 1 : step;
#ifdef __linux__
        if (events_fd >= 0) {
            struct pollfd pfd = { .fd = events_fd, .events = POLLPRI | POLLERR, .revents = 0 };
            (void)poll(&pfd, 1, step);
            continue;
        }
#endif
        struct timespec req = { .tv_sec = 0, .tv_nsec = (long)step * 1000000L };
        (void)nanosleep(&req, NULL);
    }
#ifdef __linux__
    if (events_fd >= 0) close(events_fd);
#endif
    if (reaped_out) *reaped_out = reaped;
    if (wstatus_out) *wstatus_out = wstatus;
    return (reaped && empty) ? 0 : -1;
}
