/* abi_regressions.c - black-box regression gate for libdagger's C ABI. */
#define _GNU_SOURCE
#include "dagger.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define QUERY "{version}"
#define BACKLOG_EVALS 65600 /* more than a default 64 KiB Linux pipe holds */
#define OVERFLOW_EVALS 4200 /* more than MAX_PENDING_EVENTS (4096) */

static int g_listen_fd = -1;
static int g_delay_ms = 0;
static char g_uri[64];

static double now_s(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

static void setup_failed(const char *what) {
    fprintf(stderr, "setup failed: %s\n", what);
    _exit(2);
}

/* A real loopback HTTP server: reads one full request, answers, closes. */
static void serve_one(int c) {
    static const char resp[] =
        "HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"data\":{}}";
    char b[4096];
    size_t n = 0;
    ssize_t k;
    while (n < sizeof b - 1 && (k = read(c, b + n, sizeof b - 1 - n)) > 0) {
        n += (size_t)k;
        b[n] = '\0';
        const char *end = strstr(b, "\r\n\r\n");
        if (end == NULL) continue;
        const char *cl = strcasestr(b, "content-length:");
        size_t body = cl ? (size_t)strtoul(cl + 15, NULL, 10) : 0;
        if (n >= (size_t)(end + 4 - b) + body) break;
    }
    if (g_delay_ms > 0) usleep((useconds_t)g_delay_ms * 1000U);
    if (write(c, resp, sizeof resp - 1) < 0) { /* client went away */ }
    close(c);
}

static void *serve(void *arg) {
    (void)arg;
    for (;;) {
        int c = accept(g_listen_fd, NULL, NULL);
        if (c >= 0) serve_one(c);
    }
    return NULL;
}

static dagger_init_options_t init_opts(void) {
    dagger_init_options_t o;
    memset(&o, 0, sizeof o);
    o.struct_size = sizeof o;
    o.crypto_profile = DAGGER_CRYPTO_CNSA2_STRICT;
    return o;
}

static dagger_client_t *open_client(void) {
    struct sockaddr_in a;
    socklen_t len = sizeof a;
    pthread_t t;
    dagger_error_t *err = NULL;
    dagger_client_t *c = NULL;

    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    g_listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (g_listen_fd < 0 || bind(g_listen_fd, (struct sockaddr *)&a, sizeof a) != 0 ||
        listen(g_listen_fd, 512) != 0 || getsockname(g_listen_fd, (struct sockaddr *)&a, &len) != 0)
        setup_failed("loopback server");
    if (pthread_create(&t, NULL, serve, NULL) != 0) setup_failed("server thread");
    snprintf(g_uri, sizeof g_uri, "http://127.0.0.1:%d/query", ntohs(a.sin_port));

    dagger_init_options_t o = init_opts();
    if (dagger_init(&o, &err) != DAGGER_OK) setup_failed("dagger_init");
    dagger_client_options_t co;
    memset(&co, 0, sizeof co);
    co.struct_size = sizeof co;
    co.engine_uri = g_uri;
    if (dagger_client_open(&co, &c, &err) != DAGGER_OK || c == NULL) setup_failed("dagger_client_open");
    return c;
}

static dagger_status_t eval(dagger_client_t *c) {
    dagger_error_t *err = NULL;
    dagger_status_t s = dagger_eval_async(c, QUERY, sizeof QUERY - 1, NULL, NULL, NULL, NULL, &err);
    dagger_error_free(err);
    return s;
}

static size_t drain_all(dagger_client_t *c) {
    dagger_event_t ev[256];
    size_t total = 0, n;
    do {
        dagger_error_t *err = NULL;
        n = 0;
        if (dagger_client_drain_events(c, ev, 256, &n, &err) != DAGGER_OK) {
            dagger_error_free(err);
            break;
        }
        for (size_t i = 0; i < n; i++) dagger_bytes_free(&ev[i].payload);
        total += n;
    } while (n > 0);
    return total;
}

static int readable(const dagger_client_t *c, int timeout_ms) {
    struct pollfd p = {dagger_client_poll_fd(c), POLLIN, 0};
    return poll(&p, 1, timeout_ms) == 1 && (p.revents & POLLIN) != 0;
}

static size_t drain_settled(dagger_client_t *c, int quiet_ms) {
    size_t total = 0, n;
    double last = now_s();
    while (now_s() - last < quiet_ms / 1000.0) {
        n = drain_all(c);
        if (n > 0) last = now_s();
        total += n;
        usleep(1000);
    }
    return total;
}

static int case_backlog_does_not_hang(void) {
    dagger_client_t *c = open_client();
    for (long i = 1; i <= BACKLOG_EVALS; i++) {
        alarm(10);
        if (eval(c) != DAGGER_OK) {
            printf("  call %ld returned an error\n", i);
            return 1;
        }
    }
    alarm(30);
    drain_settled(c, 200);
    dagger_client_close(c);
    return 0;
}

static int case_poll_fd_matches_queue(void) {
    dagger_client_t *c = open_client();
    for (long i = 0; i < OVERFLOW_EVALS; i++)
        if (eval(c) != DAGGER_OK) return 1;
    size_t n = drain_settled(c, 200);
    if (n == 0) {
        printf("  no event was delivered\n");
        return 1;
    }
    if (readable(c, 0)) {
        printf("  drained %zu events, queue empty, fd still readable\n", n);
        return 1;
    }
    if (eval(c) != DAGGER_OK || !readable(c, 2000)) {
        printf("  fd did not wake for a new event after the drain\n");
        return 1;
    }
    if (drain_settled(c, 100) != 1 || readable(c, 0)) {
        printf("  fd and queue disagree after the second drain\n");
        return 1;
    }
    dagger_client_close(c);
    return 0;
}

static int case_eval_async_is_async(void) {
    dagger_client_t *c = open_client();
    g_delay_ms = 1000;
    double t0 = now_s();
    dagger_status_t s = eval(c);
    double dt = now_s() - t0;
    if (s != DAGGER_OK || dt > 0.25) {
        printf("  status %d after %.3f s against a 1 s server\n", (int)s, dt);
        return 1;
    }
    if (!readable(c, 5000) || drain_all(c) != 1) {
        printf("  the event never arrived\n");
        return 1;
    }
    dagger_client_close(c);
    return 0;
}

static int case_struct_size_accepts_zero_tail(void) {
    struct { dagger_init_options_t o; uint64_t added; } v2;
    dagger_error_t *err = NULL;
    memset(&v2, 0, sizeof v2);
    v2.o = init_opts();
    v2.o.struct_size = sizeof v2;
    dagger_status_t s = dagger_init(&v2.o, &err);
    dagger_error_free(err);
    if (s != DAGGER_OK) printf("  +8 zero bytes: status %d\n", (int)s);
    return s != DAGGER_OK;
}

static int case_struct_size_rejects_nonzero_tail(void) {
    struct { dagger_init_options_t o; uint64_t added; } v2;
    dagger_error_t *err = NULL;
    memset(&v2, 0, sizeof v2);
    v2.o = init_opts();
    v2.o.struct_size = sizeof v2;
    v2.added = 1;
    dagger_status_t s = dagger_init(&v2.o, &err);
    dagger_error_free(err);
    return s != DAGGER_ERR_STRUCT_SIZE;
}

static int case_struct_size_rejects_short_and_absurd(void) {
    const size_t bad[] = {0, 1, sizeof(size_t), sizeof(dagger_init_options_t) - 1, (size_t)1 << 40, SIZE_MAX};
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
        dagger_init_options_t o = init_opts();
        dagger_error_t *err = NULL;
        o.struct_size = bad[i];
        dagger_status_t s = dagger_init(&o, &err);
        dagger_error_free(err);
        if (s != DAGGER_ERR_STRUCT_SIZE) {
            printf("  struct_size %zu: status %d\n", bad[i], (int)s);
            return 1;
        }
    }
    return 0;
}

static const struct { const char *name; int (*run)(void); int by_name_only; } CASES[] = {
    {"backlog_does_not_hang", case_backlog_does_not_hang, 0},
    {"poll_fd_matches_queue", case_poll_fd_matches_queue, 0},
    {"eval_async_is_async", case_eval_async_is_async, 1},
    {"struct_size_accepts_zero_tail", case_struct_size_accepts_zero_tail, 0},
    {"struct_size_rejects_nonzero_tail", case_struct_size_rejects_nonzero_tail, 0},
    {"struct_size_rejects_short_and_absurd", case_struct_size_rejects_short_and_absurd, 0},
};
#define N_CASES (sizeof CASES / sizeof *CASES)

static int run_case(size_t i) {
    int st = 0;
    fflush(stdout);
    pid_t pid = fork();
    if (pid < 0) return 2;
    if (pid == 0) {
        signal(SIGPIPE, SIG_IGN);
        alarm(120);
        int r = CASES[i].run();
        fflush(stdout);
        _exit(r);
    }
    if (waitpid(pid, &st, 0) != pid) return 2;
    int hung = WIFSIGNALED(st) && WTERMSIG(st) == SIGALRM;
    int code = WIFEXITED(st) ? WEXITSTATUS(st) : 1;
    printf("%-38s %s%s\n", CASES[i].name, code == 0 ? "PASS" : code == 2 ? "SETUP" : "FAIL",
           hung ? " (hang)" : WIFSIGNALED(st) ? " (crash)" : "");
    return code == 0 ? 0 : code == 2 ? 2 : 1;
}

int main(int argc, char **argv) {
    int worst = 0;
    if (argc == 1) {
        for (size_t i = 0; i < N_CASES; i++) {
            if (CASES[i].by_name_only) continue;
            int r = run_case(i);
            if (r > worst) worst = r;
        }
        return worst;
    }
    for (int a = 1; a < argc; a++) {
        size_t i = 0;
        while (i < N_CASES && strcmp(argv[a], CASES[i].name) != 0) i++;
        if (i == N_CASES) {
            fprintf(stderr, "unknown case: %s\n", argv[a]);
            return 2;
        }
        int r = run_case(i);
        if (r > worst) worst = r;
    }
    return worst;
}
