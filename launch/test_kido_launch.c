/* Copyright (c) 2026 The kido authors. SPDX-License-Identifier: Apache-2.0 */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "kido_launch.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void test_parse_and_format(void) {
    struct kido_launch_opts o;
    char err[256], rbuf[16], out[256];
    char *av[] = {
        "kido-launch", "--cgroup", "/sys/fs/cgroup/kido/vm-1",
        "--oom-score-adj", "200", "--ready-fd", "auto",
        "--kill-wait-ms", "2500", "--", "/usr/bin/true", "--flag", NULL
    };
    assert(kido_parse_args(12, av, &o, err, sizeof(err)) == 0);
    assert(strcmp(o.cgroup_path, "/sys/fs/cgroup/kido/vm-1") == 0);
    assert(o.has_oom_score_adj && o.oom_score_adj == 200 && o.ready_fd == 3);
    assert(o.kill_wait_ms == 2500 && !o.allow_cgroup_procs_fallback);

    char **cav = NULL;
    assert(kido_build_child_argv(&o, &cav, rbuf, sizeof(rbuf)) == 0);
    assert(strcmp(cav[2], "--ready-fd") == 0 && strcmp(cav[3], "3") == 0 && !cav[4]);
    free(cav);

    /* Matching existing --ready-fd in child argv is accepted without duplication;
     * mismatched --ready-fd is rejected so launcher and child never disagree. */
    char *av_match[] = {
        "kido-launch", "--ready-fd", "4", "--", "/usr/bin/true", "--ready-fd", "4", NULL
    };
    assert(kido_parse_args(7, av_match, &o, err, sizeof(err)) == 0);
    assert(kido_build_child_argv(&o, &cav, rbuf, sizeof(rbuf)) == 0);
    assert(strcmp(cav[1], "--ready-fd") == 0 && strcmp(cav[2], "4") == 0 && !cav[3]);
    free(cav);

    char *av_mismatch[] = {
        "kido-launch", "--ready-fd", "4", "--", "/usr/bin/true", "--ready-fd=5", NULL
    };
    assert(kido_parse_args(6, av_mismatch, &o, err, sizeof(err)) == 0);
    assert(kido_build_child_argv(&o, &cav, rbuf, sizeof(rbuf)) != 0);

    char *bad1[] = { "kido-launch", "--oom-score-adj", "1001", "--", "/bin/true", NULL };
    char *bad2[] = { "kido-launch", "--cgroup", "rel/dir", "--", "/bin/true", NULL };
    char *bad3[] = { "kido-launch", "--ready-fd", "2", "--", "/bin/true", NULL };
    char *bad4[] = { "kido-launch", "--no-lifeline", "--", NULL };
    char *bad5[] = { "kido-launch", "--lifeline-fd", "4", "--event-fd", "4", "--", "/bin/true", NULL };
    assert(kido_parse_args(5, bad1, &o, err, sizeof(err)) != 0);
    assert(kido_parse_args(5, bad2, &o, err, sizeof(err)) != 0);
    assert(kido_parse_args(5, bad3, &o, err, sizeof(err)) != 0);
    assert(kido_parse_args(3, bad4, &o, err, sizeof(err)) != 0);
    assert(kido_parse_args(7, bad5, &o, err, sizeof(err)) != 0);

    int pop = -1, valid = 0;
    assert(kido_parse_cgroup_populated("populated 0\nfrozen 0\n", &pop) == 0 && pop == 0);
    assert(kido_parse_cgroup_populated("frozen 0\npopulated 1\n", &pop) == 0 && pop == 1);
    assert(kido_parse_cgroup_populated("populated 2\n", &pop) != 0);
    assert(kido_format_ready_event("READY\n", 6, "", out, sizeof(out), &valid) > 0 && valid);
    assert(strcmp(out, "READY\n") == 0);
    assert(kido_format_ready_event("ERR x\r\ny\n", 9, "P:", out, sizeof(out), &valid) > 0 && valid);
    assert(strcmp(out, "P:ERR x  y\n") == 0);
    assert(kido_format_ready_event("NOPE\n", 5, "", out, sizeof(out), &valid) > 0 && !valid);
}

static size_t read_all_pipe(int fd, char *buf, size_t cap) {
    size_t got = 0;
    while (got + 1 < cap) {
        ssize_t n = read(fd, buf + got, cap - 1 - got);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            break;
        }
        got += (size_t)n;
    }
    buf[got] = '\0';
    return got;
}

static int run_launcher(char *const argv[], char *out, size_t out_cap) {
    int in_p[2], out_p[2];
    assert(pipe(in_p) == 0 && pipe(out_p) == 0);
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        dup2(in_p[0], 0);
        dup2(out_p[1], 1);
        int dn = open("/dev/null", O_WRONLY);
        if (dn >= 0) {
            dup2(dn, 2);
            close(dn);
        }
        close(in_p[0]);
        close(in_p[1]);
        close(out_p[0]);
        close(out_p[1]);
        execv(argv[0], argv);
        _exit(127);
    }
    close(in_p[0]);
    close(out_p[1]);
    read_all_pipe(out_p[0], out, out_cap);
    close(out_p[0]);
    close(in_p[1]);
    int st = 0;
    assert(waitpid(pid, &st, 0) == pid && WIFEXITED(st));
    return WEXITSTATUS(st);
}

static void test_e2e_events(const char *bin) {
    char out[512], logp[128];
    snprintf(logp, sizeof(logp), "/tmp/kido-launch-log-%ld.txt", (long)getpid());
    unlink(logp);

    char *av1[] = { (char *)bin, "--ready-fd", "3", "--ready-fd-no-arg", "--child-log", logp,
                    "--", "/bin/sh", "-c", "echo NOISY; printf 'READY\\n' >&3; exit 7", NULL };
    assert(run_launcher(av1, out, sizeof(out)) == 7);
    assert(strcmp(out, "READY\nEXIT 7\n") == 0);
    FILE *lf = fopen(logp, "r");
    assert(lf != NULL);
    char lbuf[64] = { 0 };
    assert(fgets(lbuf, sizeof(lbuf), lf) != NULL && strcmp(lbuf, "NOISY\n") == 0);
    fclose(lf);
    unlink(logp);

    char *av2[] = { (char *)bin, "--ready-fd", "4", "--ready-fd-no-arg", "--",
                    "/bin/sh", "-c", "printf 'ERR disk full\\n' >&4; exit 1", NULL };
    assert(run_launcher(av2, out, sizeof(out)) == 1);
    assert(strcmp(out, "ERR disk full\nEXIT 1\n") == 0);

    char *av3[] = { (char *)bin, "--no-lifeline", "--", "/nonexistent/kido-missing-bin", NULL };
    assert(run_launcher(av3, out, sizeof(out)) == 127);
    assert(strncmp(out, "ERR execve ", 11) == 0);

    /* Explicit --event-fd 1 must still redirect child stdout away from fd 1. */
    char *av4[] = { (char *)bin, "--event-fd", "1", "--ready-fd", "3", "--ready-fd-no-arg",
                    "--", "/bin/sh", "-c", "echo NOISY_STDOUT; printf 'READY\\n' >&3; exit 0", NULL };
    assert(run_launcher(av4, out, sizeof(out)) == 0);
    assert(strcmp(out, "READY\nEXIT 0\n") == 0);

    /* Oversized ready-fd line without newline must emit an error and never stall. */
    char *av5[] = { (char *)bin, "--ready-fd", "3", "--ready-fd-no-arg", "--",
                    "/bin/sh", "-c", "head -c 5000 /dev/zero | tr '\\0' 'A' >&3; exit 0", NULL };
    assert(run_launcher(av5, out, sizeof(out)) == 0);
    assert(strstr(out, "ERR ready-fd line exceeds maximum length\n") != NULL);
    assert(strstr(out, "EXIT 0\n") != NULL);

    /* Inherited blocked SIGCHLD must be unblocked by launcher so child reaping never hangs. */
    sigset_t blk, oldmask;
    sigemptyset(&blk);
    sigaddset(&blk, SIGCHLD);
    assert(sigprocmask(SIG_BLOCK, &blk, &oldmask) == 0);
    char *av6[] = { (char *)bin, "--no-lifeline", "--", "/bin/sh", "-c", "exit 3", NULL };
    assert(run_launcher(av6, out, sizeof(out)) == 3);
    assert(strcmp(out, "READY\nEXIT 3\n") == 0);
    assert(sigprocmask(SIG_SETMASK, &oldmask, NULL) == 0);
}

static void test_e2e_lifeline_kills_grandchild(const char *bin) {
    char pidfile[128], script[256], buf[128];
    snprintf(pidfile, sizeof(pidfile), "/tmp/kido-launch-gc-%ld.pid", (long)getpid());
    unlink(pidfile);
    snprintf(script, sizeof(script), "sleep 60 & echo $! > '%s'; printf 'READY\\n' >&3; wait", pidfile);

    int in_p[2], out_p[2];
    assert(pipe(in_p) == 0 && pipe(out_p) == 0);
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        dup2(in_p[0], 0);
        dup2(out_p[1], 1);
        int dn = open("/dev/null", O_WRONLY);
        if (dn >= 0) {
            dup2(dn, 2);
            close(dn);
        }
        close(in_p[0]);
        close(in_p[1]);
        close(out_p[0]);
        close(out_p[1]);
        execl(bin, bin, "--ready-fd", "3", "--ready-fd-no-arg", "--kill-wait-ms", "2000",
              "--", "/bin/sh", "-c", script, (char *)NULL);
        _exit(127);
    }
    close(in_p[0]);
    close(out_p[1]);

    size_t got = 0;
    while (got + 1 < sizeof(buf)) {
        ssize_t n = read(out_p[0], buf + got, 1);
        assert(n > 0);
        if (buf[got++] == '\n') {
            break;
        }
    }
    buf[got] = '\0';
    assert(strcmp(buf, "READY\n") == 0);

    FILE *fp = fopen(pidfile, "r");
    long gc_pid = 0;
    assert(fp && fscanf(fp, "%ld", &gc_pid) == 1 && gc_pid > 1);
    fclose(fp);
    unlink(pidfile);
    assert(kill((pid_t)gc_pid, 0) == 0);

    close(in_p[1]); /* Trigger lifeline EOF (simulating parent SIGKILL). */
    int st = 0;
    assert(waitpid(pid, &st, 0) == pid);
    close(out_p[0]);

    int alive = 1;
    for (int t = 0; t < 50; t++) {
        if (kill((pid_t)gc_pid, 0) != 0 && errno == ESRCH) {
            alive = 0;
            break;
        }
        struct timespec req = { .tv_sec = 0, .tv_nsec = 10000000L };
        (void)nanosleep(&req, NULL);
    }
    assert(alive == 0);
}

static void test_e2e_sigterm_kills_stubborn_grandchild(const char *bin) {
    char pidfile[128], script[256], buf[128];
    snprintf(pidfile, sizeof(pidfile), "/tmp/kido-launch-term-%ld.pid", (long)getpid());
    unlink(pidfile);
    /* Grandchild ignores SIGTERM; direct child exits immediately on SIGTERM. */
    snprintf(script, sizeof(script),
             "(trap '' TERM; sleep 60) & echo $! > '%s'; trap 'exit 0' TERM; "
             "printf 'READY\\n' >&3; while :; do sleep 1; done",
             pidfile);

    int in_p[2], out_p[2];
    assert(pipe(in_p) == 0 && pipe(out_p) == 0);
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        dup2(in_p[0], 0);
        dup2(out_p[1], 1);
        int dn = open("/dev/null", O_WRONLY);
        if (dn >= 0) {
            dup2(dn, 2);
            close(dn);
        }
        close(in_p[0]);
        close(in_p[1]);
        close(out_p[0]);
        close(out_p[1]);
        execl(bin, bin, "--ready-fd", "3", "--ready-fd-no-arg", "--kill-wait-ms", "2000",
              "--", "/bin/sh", "-c", script, (char *)NULL);
        _exit(127);
    }
    close(in_p[0]);
    close(out_p[1]);

    size_t got = 0;
    while (got + 1 < sizeof(buf)) {
        ssize_t n = read(out_p[0], buf + got, 1);
        assert(n > 0);
        if (buf[got++] == '\n') break;
    }
    buf[got] = '\0';
    assert(strcmp(buf, "READY\n") == 0);

    FILE *fp = fopen(pidfile, "r");
    long gc_pid = 0;
    assert(fp && fscanf(fp, "%ld", &gc_pid) == 1 && gc_pid > 1);
    fclose(fp);
    unlink(pidfile);
    assert(kill((pid_t)gc_pid, 0) == 0);

    /* Send SIGTERM to kido-launch; child exits promptly, launcher must still SIGKILL grandchild. */
    assert(kill(pid, SIGTERM) == 0);
    int st = 0;
    assert(waitpid(pid, &st, 0) == pid);
    close(out_p[0]);
    close(in_p[1]);

    int alive = 1;
    for (int t = 0; t < 50; t++) {
        if (kill((pid_t)gc_pid, 0) != 0 && errno == ESRCH) {
            alive = 0;
            break;
        }
        struct timespec req = { .tv_sec = 0, .tv_nsec = 10000000L };
        (void)nanosleep(&req, NULL);
    }
    assert(alive == 0);
}

static void test_e2e_sighup_ignored_preserved(const char *bin) {
    char out[256];
    struct sigaction ign = { 0 }, old_hup = { 0 };
    ign.sa_handler = SIG_IGN;
    assert(sigaction(SIGHUP, &ign, &old_hup) == 0);

    int in_p[2], out_p[2];
    assert(pipe(in_p) == 0 && pipe(out_p) == 0);
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        dup2(in_p[0], 0);
        dup2(out_p[1], 1);
        int dn = open("/dev/null", O_WRONLY);
        if (dn >= 0) {
            dup2(dn, 2);
            close(dn);
        }
        close(in_p[0]);
        close(in_p[1]);
        close(out_p[0]);
        close(out_p[1]);
        execl(bin, bin, "--no-lifeline", "--ready-fd", "3", "--ready-fd-no-arg",
              "--", "/bin/sh", "-c", "printf 'READY\\n' >&3; sleep 0.2; exit 0", (char *)NULL);
        _exit(127);
    }
    close(in_p[0]);
    close(out_p[1]);

    /* Wait for READY, deliver SIGHUP, verify child still exits cleanly with 0. */
    size_t got = 0;
    while (got + 1 < sizeof(out)) {
        ssize_t n = read(out_p[0], out + got, 1);
        assert(n > 0);
        if (out[got++] == '\n') break;
    }
    out[got] = '\0';
    assert(strcmp(out, "READY\n") == 0);
    assert(kill(pid, SIGHUP) == 0);
    read_all_pipe(out_p[0], out, sizeof(out));
    close(out_p[0]);
    close(in_p[1]);
    int st = 0;
    assert(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    assert(strcmp(out, "EXIT 0\n") == 0);
    assert(sigaction(SIGHUP, &old_hup, NULL) == 0);
}

int main(void) {
    test_parse_and_format();
    const char *bin = getenv("KIDO_LAUNCH_BIN");
    if (bin && bin[0]) {
        test_e2e_events(bin);
        test_e2e_lifeline_kills_grandchild(bin);
        test_e2e_sigterm_kills_stubborn_grandchild(bin);
        test_e2e_sighup_ignored_preserved(bin);
    }
    printf("kido-launch unit & e2e tests PASS\n");
    return 0;
}
