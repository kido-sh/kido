/* Copyright (c) 2026 The kido authors. SPDX-License-Identifier: Apache-2.0 */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "kido_launch.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_sig_pipe_w = -1;

static void on_signal(int sig) {
    int saved_errno = errno;
    int fd = (int)g_sig_pipe_w;
    if (fd >= 0) {
        unsigned char b = (unsigned char)sig;
        ssize_t ignored = write(fd, &b, 1);
        (void)ignored;
    }
    errno = saved_errno;
}

static uint64_t now_mono_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int setup_signal_pipe(int fds[2]) {
    if (pipe(fds) != 0) return -1;
    for (int i = 0; i < 2; i++) {
        int fl = fcntl(fds[i], F_GETFL);
        if (fl < 0 || fcntl(fds[i], F_SETFL, fl | O_NONBLOCK) != 0 ||
            fcntl(fds[i], F_SETFD, FD_CLOEXEC) != 0) {
            close(fds[0]);
            close(fds[1]);
            return -1;
        }
    }
    g_sig_pipe_w = fds[1];
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART | SA_NOCLDSTOP;
    if (sigaction(SIGCHLD, &sa, NULL) != 0) return -1;
    sa.sa_flags = SA_RESTART;
    if (sigaction(SIGTERM, &sa, NULL) != 0 || sigaction(SIGINT, &sa, NULL) != 0 ||
        sigaction(SIGQUIT, &sa, NULL) != 0) {
        return -1;
    }
    struct sigaction old_hup;
    memset(&old_hup, 0, sizeof(old_hup));
    if (sigaction(SIGHUP, NULL, &old_hup) != 0) return -1;
    if (old_hup.sa_handler != SIG_IGN && sigaction(SIGHUP, &sa, NULL) != 0) return -1;
    signal(SIGPIPE, SIG_IGN);
    sigset_t unblock;
    sigemptyset(&unblock);
    sigaddset(&unblock, SIGCHLD);
    sigaddset(&unblock, SIGTERM);
    sigaddset(&unblock, SIGINT);
    if (old_hup.sa_handler != SIG_IGN) sigaddset(&unblock, SIGHUP);
    sigaddset(&unblock, SIGQUIT);
    (void)sigprocmask(SIG_UNBLOCK, &unblock, NULL);
    return 0;
}

static int child_has_exited_unreaped(pid_t pid) {
    siginfo_t si;
    memset(&si, 0, sizeof(si));
    if (waitid(P_PID, (id_t)pid, &si, WEXITED | WNOHANG | WNOWAIT) == 0) {
        return si.si_pid == pid;
    }
    return 0;
}

static void print_usage(FILE *fp) {
    fprintf(fp,
            "usage: kido-launch [options] -- <binary> [args...]\n"
            "  --cgroup <dir>                  Linux cgroup v2 directory (clone3 CLONE_INTO_CGROUP)\n"
            "  --allow-cgroup-procs-fallback   Permit cgroup.procs fallback if clone3 fails\n"
            "  --oom-score-adj <val>           Child /proc/self/oom_score_adj (-1000..1000)\n"
            "  --ready-fd <N|auto>             Bridge ready pipe to child fd N\n"
            "  --ready-fd-no-arg               Do not append --ready-fd N to child argv\n"
            "  --event-fd <N>                  Emit READY/ERR/EXIT lines on fd N (default: 1)\n"
            "  --event-prefix <str>            Optional prefix for event lines\n"
            "  --child-log <path>              Redirect child stdout+stderr to log file\n"
            "  --chdir <dir>                   Change child working directory before execve\n"
            "  --lifeline-fd <N>               Monitor fd N for parent EOF (default: 0)\n"
            "  --no-lifeline                   Disable stdin lifeline monitoring\n"
            "  --kill-wait-ms <ms>             Wait bound for cgroup populated 0 (default: 5000)\n"
            "  --version                       Print version and exit\n");
}

static void flush_ready(int *fd, char *buf, size_t *len, int ev_fd, const char *pfx, int eof) {
    if (*fd < 0) return;
    int overflowed = 0;
    while (*len < KIDO_MAX_READY_LINE - 1) {
        ssize_t n = read(*fd, buf + *len, (KIDO_MAX_READY_LINE - 1) - *len);
        if (n > 0) {
            *len += (size_t)n;
            if (memchr(buf, '\n', *len)) { eof = 1; break; }
        } else if (n == 0) {
            eof = 1;
            break;
        } else if (errno != EINTR) {
            if (errno != EAGAIN && errno != EWOULDBLOCK) eof = 1;
            break;
        }
    }
    if (*len >= KIDO_MAX_READY_LINE - 1 && !memchr(buf, '\n', *len)) {
        overflowed = 1;
        eof = 1;
    }
    if (eof) {
        if (overflowed) {
            kido_emit_event(ev_fd, pfx, "ERR ready-fd line exceeds maximum length");
        } else if (*len > 0) {
            char *nl = (char *)memchr(buf, '\n', *len);
            char ev[KIDO_MAX_READY_LINE + KIDO_MAX_PREFIX_LEN + 64];
            int valid = 0;
            int n = kido_format_ready_event(buf, nl ? (size_t)(nl - buf) : *len,
                                            pfx, ev, sizeof(ev), &valid);
            if (n > 0) (void)kido_write_all_fd(ev_fd, ev, (size_t)n);
        }
        close(*fd);
        *fd = -1;
        *len = 0;
    }
}

/* Reads a single chunk from lifeline_fd ONLY after poll() indicated POLLIN,
 * avoiding O_NONBLOCK mutation on inherited shared file descriptions (e.g. tty). */
static int check_lifeline_revents(int fd, short revents) {
    if (revents & (POLLERR | POLLNVAL)) return 1;
    if (revents & POLLIN) {
        char tmp[256];
        ssize_t n;
        do {
            n = read(fd, tmp, sizeof(tmp));
        } while (n < 0 && errno == EINTR);
        if (n == 0) return 1;
        if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) return 1;
        return 0;
    }
    if (revents & POLLHUP) return 1;
    return 0;
}

int main(int argc, char *argv[]) {
    struct kido_launch_opts opts;
    char errbuf[512], ev[600];
    if (kido_parse_args(argc, argv, &opts, errbuf, sizeof(errbuf)) != 0) {
        fprintf(stderr, "kido-launch: %s\n", errbuf);
        print_usage(stderr);
        return 2;
    }
    if (opts.show_help) { print_usage(stdout); return 0; }
    if (opts.show_version) { printf("kido-launch %s\n", KIDO_LAUNCH_VERSION); return 0; }

    /* Validate inherited FDs BEFORE creating internal pipes so signal pipe FDs
     * can never alias an invalid --event-fd or --lifeline-fd number. */
    if (opts.event_fd_explicit) {
        int fl = fcntl(opts.event_fd, F_GETFD);
        if (fl < 0) { fprintf(stderr, "kido-launch: invalid --event-fd %d\n", opts.event_fd); return 2; }
        (void)fcntl(opts.event_fd, F_SETFD, fl | FD_CLOEXEC);
    }
    if (opts.lifeline_fd >= 0) {
        int fl = fcntl(opts.lifeline_fd, F_GETFL);
        if (fl < 0) { fprintf(stderr, "kido-launch: invalid --lifeline-fd %d\n", opts.lifeline_fd); return 2; }
    }

    int sig_pipe[2] = { -1, -1 }, ready_pipe[2] = { -1, -1 };
    int cgroup_fd = -1, log_fd = -1, rc = 1;
    if (setup_signal_pipe(sig_pipe) != 0) {
        fprintf(stderr, "kido-launch: signal setup failed: %s\n", strerror(errno));
        return 1;
    }
    if (opts.cgroup_path &&
        (cgroup_fd = kido_open_cgroup_dir(opts.cgroup_path, errbuf, sizeof(errbuf))) < 0) {
        (void)snprintf(ev, sizeof(ev), "ERR %s", errbuf);
        kido_emit_event(opts.event_fd, opts.event_prefix, ev);
        goto cleanup;
    }
    if (opts.ready_fd >= KIDO_READY_FD_MIN) {
        if (pipe(ready_pipe) != 0 || fcntl(ready_pipe[0], F_SETFD, FD_CLOEXEC) != 0 ||
            fcntl(ready_pipe[1], F_SETFD, FD_CLOEXEC) != 0) {
            kido_emit_event(opts.event_fd, opts.event_prefix, "ERR failed to create ready pipe");
            goto cleanup;
        }
        int rfl = fcntl(ready_pipe[0], F_GETFL);
        if (rfl >= 0) (void)fcntl(ready_pipe[0], F_SETFL, rfl | O_NONBLOCK);
    }

    int child_out = (opts.event_fd == STDOUT_FILENO) ? STDERR_FILENO : STDOUT_FILENO;
    int child_err = STDERR_FILENO;
    if (opts.child_log_path) {
        log_fd = open(opts.child_log_path, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (log_fd < 0) {
            (void)snprintf(ev, sizeof(ev), "ERR open child log: %s", strerror(errno));
            kido_emit_event(opts.event_fd, opts.event_prefix, ev);
            goto cleanup;
        }
        child_out = child_err = log_fd;
    }

    pid_t child_pid = -1;
    int used_clone3 = 0, exec_enoent = 0;
    if (kido_spawn_child(&opts, cgroup_fd, ready_pipe[1], child_out, child_err,
                         sig_pipe[0], opts.lifeline_fd,
                         &child_pid, &used_clone3, &exec_enoent, errbuf, sizeof(errbuf)) != 0) {
        (void)snprintf(ev, sizeof(ev), "ERR %s", errbuf);
        kido_emit_event(opts.event_fd, opts.event_prefix, ev);
        rc = exec_enoent ? 127 : 126;
        goto cleanup;
    }
    (void)used_clone3;
    if (log_fd >= 0) { close(log_fd); log_fd = -1; }
    if (ready_pipe[1] >= 0) { close(ready_pipe[1]); ready_pipe[1] = -1; }
    if (opts.ready_fd < KIDO_READY_FD_MIN) kido_emit_event(opts.event_fd, opts.event_prefix, "READY");

    char rbuf[KIDO_MAX_READY_LINE];
    size_t rlen = 0;
    int reaped = 0, wstatus = 0, should_kill = 0, term_forwarded = 0;
    uint64_t term_deadline = 0;
    while (!reaped && !should_kill) {
        struct pollfd pfds[3];
        nfds_t nfds = 0;
        int i_sig = (int)nfds, i_rdy = -1, i_life = -1;
        pfds[nfds++] = (struct pollfd){ .fd = sig_pipe[0], .events = POLLIN, .revents = 0 };
        if (ready_pipe[0] >= 0) { i_rdy = (int)nfds; pfds[nfds++] = (struct pollfd){ .fd = ready_pipe[0], .events = POLLIN, .revents = 0 }; }
        if (opts.lifeline_fd >= 0) { i_life = (int)nfds; pfds[nfds++] = (struct pollfd){ .fd = opts.lifeline_fd, .events = POLLIN, .revents = 0 }; }

        int poll_ms = -1;
        if (term_forwarded) {
            uint64_t now = now_mono_ms();
            if (now >= term_deadline) { should_kill = 1; break; }
            uint64_t rem = term_deadline - now;
            poll_ms = (rem > 1000ULL) ? 1000 : (int)rem;
        }
        int prc = poll(pfds, nfds, poll_ms);
        if (prc < 0) {
            if (errno == EINTR) continue;
            should_kill = 1;
            break;
        }
        if (prc == 0 && term_forwarded) {
            if (now_mono_ms() >= term_deadline) should_kill = 1;
            continue;
        }
        if (i_rdy >= 0 && pfds[i_rdy].revents)
            flush_ready(&ready_pipe[0], rbuf, &rlen, opts.event_fd, opts.event_prefix,
                        (pfds[i_rdy].revents & (POLLHUP | POLLERR | POLLNVAL)) != 0);
        if (pfds[i_sig].revents & POLLIN) {
            unsigned char sb[64];
            ssize_t sn = read(sig_pipe[0], sb, sizeof(sb));
            for (ssize_t k = 0; k < sn; k++) {
                int s = (int)sb[k];
                if (s == SIGTERM || s == SIGINT || s == SIGHUP || s == SIGQUIT) {
                    if (!term_forwarded) {
                        if (kill(-child_pid, s) != 0) (void)kill(child_pid, s);
                        term_forwarded = 1;
                        uint64_t grace = (uint64_t)(opts.kill_wait_ms / 2);
                        if (grace < 50ULL) grace = 50ULL;
                        if (grace > 1000ULL) grace = 1000ULL;
                        term_deadline = now_mono_ms() + grace;
                    } else {
                        should_kill = 1;
                    }
                }
            }
            if (term_forwarded) {
                /* Do not reap child_pid yet: let kido_kill_and_drain hard-kill the entire
                 * process group / cgroup while child_pid is still pinned as a zombie. */
                if (child_has_exited_unreaped(child_pid)) should_kill = 1;
            } else {
                if (waitpid(child_pid, &wstatus, WNOHANG) == child_pid) reaped = 1;
            }
        }
        if (i_life >= 0 && pfds[i_life].revents &&
            check_lifeline_revents(opts.lifeline_fd, pfds[i_life].revents)) {
            should_kill = 1;
        }
    }

    if (ready_pipe[0] >= 0) flush_ready(&ready_pipe[0], rbuf, &rlen, opts.event_fd, opts.event_prefix, 1);
    int drain_rc = 0;
    if (should_kill || term_forwarded || cgroup_fd >= 0) {
        drain_rc = kido_kill_and_drain(child_pid, cgroup_fd, opts.kill_wait_ms,
                                       should_kill || term_forwarded, &reaped, &wstatus);
    }
    if (drain_rc != 0) {
        kido_emit_event(opts.event_fd, opts.event_prefix, "ERR cgroup drain timed out");
        rc = reaped ? kido_wstatus_to_exit_code(wstatus) : 137;
        if (rc == 0) rc = 137;
    } else {
        rc = reaped ? kido_wstatus_to_exit_code(wstatus) : 137;
    }
    (void)snprintf(ev, sizeof(ev), "EXIT %d", rc);
    kido_emit_event(opts.event_fd, opts.event_prefix, ev);

cleanup:
    if (log_fd >= 0) close(log_fd);
    if (ready_pipe[0] >= 0) close(ready_pipe[0]);
    if (ready_pipe[1] >= 0) close(ready_pipe[1]);
    if (cgroup_fd >= 0) close(cgroup_fd);
    g_sig_pipe_w = -1;
    close(sig_pipe[0]);
    close(sig_pipe[1]);
    return rc;
}
