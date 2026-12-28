/* abi_1_2_regressions.c - black-box regression gate for LIBDAGGER_1.2 (D1a, D2a, D3a). */
#define _GNU_SOURCE
#include "dagger.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define QUERY "{version}"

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
    if (write(c, resp, sizeof resp - 1) < 0) { /* client closed */ }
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

static void init_lib(void) {
    dagger_init_options_t o;
    dagger_error_t *err = NULL;
    memset(&o, 0, sizeof o);
    o.struct_size = sizeof o;
    o.crypto_profile = DAGGER_CRYPTO_CNSA2_STRICT;
    if (dagger_init(&o, &err) != DAGGER_OK) setup_failed("dagger_init");
    dagger_error_free(err);
}

static dagger_client_t *open_loopback_client(int delay_ms) {
    struct sockaddr_in a;
    socklen_t len = sizeof a;
    pthread_t t;
    dagger_error_t *err = NULL;
    dagger_client_t *c = NULL;

    g_delay_ms = delay_ms;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    g_listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (g_listen_fd < 0 || bind(g_listen_fd, (struct sockaddr *)&a, sizeof a) != 0 ||
        listen(g_listen_fd, 64) != 0 || getsockname(g_listen_fd, (struct sockaddr *)&a, &len) != 0)
        setup_failed("loopback server");
    if (pthread_create(&t, NULL, serve, NULL) != 0) setup_failed("server thread");
    snprintf(g_uri, sizeof g_uri, "http://127.0.0.1:%d/query", ntohs(a.sin_port));

    init_lib();
    dagger_client_options_t co;
    memset(&co, 0, sizeof co);
    co.struct_size = sizeof co;
    co.engine_uri = g_uri;
    if (dagger_client_open(&co, &c, &err) != DAGGER_OK || c == NULL) setup_failed("dagger_client_open");
    dagger_error_free(err);
    return c;
}

static int readable(const dagger_client_t *c, int timeout_ms) {
    struct pollfd p = {dagger_client_poll_fd(c), POLLIN, 0};
    return poll(&p, 1, timeout_ms) == 1 && (p.revents & POLLIN) != 0;
}

static int case_eval_submit_is_async(void) {
    dagger_client_t *c = open_loopback_client(1000);
    dagger_error_t *err = NULL;
    uint64_t req_id = 0;
    double t0 = now_s();
    dagger_status_t s = dagger_eval_submit(c, QUERY, sizeof QUERY - 1, NULL, &req_id, &err);
    double dt = now_s() - t0;
    dagger_error_free(err);
    if (s != DAGGER_OK || req_id == 0 || dt > 0.25) {
        printf("  status %d req_id %llu after %.3f s\n", (int)s, (unsigned long long)req_id, dt);
        return 1;
    }
    if (!readable(c, 5000)) {
        printf("  poll_fd never woke\n");
        return 1;
    }
    dagger_event_t ev = {0};
    size_t n = 0;
    if (dagger_client_drain_events(c, &ev, 1, &n, &err) != DAGGER_OK || n != 1 ||
        ev.request_id != req_id || ev.status != DAGGER_OK) {
        printf("  drain mismatch: n=%zu req_id=%llu status=%d\n", n,
               n > 0 ? (unsigned long long)ev.request_id : 0ULL,
               n > 0 ? (int)ev.status : -1);
        return 1;
    }
    dagger_bytes_free(&ev.payload);
    dagger_error_free(err);
    dagger_client_close(c);
    return 0;
}

static int case_eval_submit_queues_failure_event(void) {
    init_lib();
    dagger_error_t *err = NULL;
    dagger_client_options_t co;
    memset(&co, 0, sizeof co);
    co.struct_size = sizeof co;
    co.engine_uri = "http://127.0.0.1:1/query";
    dagger_client_t *c = NULL;
    if (dagger_client_open(&co, &c, &err) != DAGGER_OK || c == NULL) setup_failed("open port 1");
    uint64_t req_id = 0;
    if (dagger_eval_submit(c, QUERY, sizeof QUERY - 1, NULL, &req_id, &err) != DAGGER_OK || req_id == 0)
        return 1;
    if (!readable(c, 3000)) {
        printf("  failure did not wake poll_fd\n");
        return 1;
    }
    dagger_event_t ev = {0};
    size_t n = 0;
    if (dagger_client_drain_events(c, &ev, 1, &n, &err) != DAGGER_OK || n != 1 ||
        ev.request_id != req_id || ev.status == DAGGER_OK) {
        printf("  expected failure event, got n=%zu status=%d\n", n,
               n > 0 ? (int)ev.status : -1);
        return 1;
    }
    dagger_bytes_free(&ev.payload);
    dagger_error_free(err);
    dagger_client_close(c);
    return 0;
}

static int case_eval_submit_cancelled_and_freed_token(void) {
    init_lib();
    dagger_error_t *err = NULL;
    dagger_client_options_t co;
    memset(&co, 0, sizeof co);
    co.struct_size = sizeof co;
    co.engine_uri = "http://127.0.0.1:1/query";
    dagger_client_t *c = NULL;
    if (dagger_client_open(&co, &c, &err) != DAGGER_OK || c == NULL) setup_failed("open");
    dagger_cancel_token_t *tok = NULL;
    if (dagger_cancel_token_new(&tok, &err) != DAGGER_OK || tok == NULL) setup_failed("cancel token");
    dagger_cancel_token_cancel(tok);
    uint64_t req_id = 0;
    if (dagger_eval_submit(c, QUERY, sizeof QUERY - 1, tok, &req_id, &err) != DAGGER_OK) return 1;
    dagger_cancel_token_free(tok);
    if (!readable(c, 2000)) return 1;
    dagger_event_t ev = {0};
    size_t n = 0;
    if (dagger_client_drain_events(c, &ev, 1, &n, &err) != DAGGER_OK || n != 1 ||
        ev.request_id != req_id || ev.status != DAGGER_ERR_CANCELLED) {
        printf("  expected DAGGER_ERR_CANCELLED, got n=%zu status=%d\n", n,
               n > 0 ? (int)ev.status : -1);
        return 1;
    }
    dagger_bytes_free(&ev.payload);
    dagger_error_free(err);
    dagger_client_close(c);
    return 0;
}

static int case_wait_handle_contract(void) {
    init_lib();
    if (dagger_client_wait_handle(NULL) != NULL) return 1;
    dagger_error_t *err = NULL;
    dagger_client_options_t co;
    memset(&co, 0, sizeof co);
    co.struct_size = sizeof co;
    co.engine_uri = "unix:///tmp/unused-wait-handle.sock";
    dagger_client_t *c = NULL;
    if (dagger_client_open(&co, &c, &err) != DAGGER_OK || c == NULL) setup_failed("open");
#ifndef _WIN32
    if (dagger_client_wait_handle(c) != NULL) return 1;
#endif
    dagger_error_free(err);
    dagger_client_close(c);
    return 0;
}

static int case_extensible_struct_size_cap(void) {
    struct { dagger_init_options_t o; uint8_t pad[DAGGER_OPTIONS_MAX_STRUCT_SIZE]; } huge;
    dagger_error_t *err = NULL;
    memset(&huge, 0, sizeof huge);
    huge.o.struct_size = DAGGER_OPTIONS_MAX_STRUCT_SIZE + 1U;
    huge.o.crypto_profile = DAGGER_CRYPTO_CNSA2_STRICT;
    dagger_status_t s = dagger_init(&huge.o, &err);
    dagger_error_free(err);
    return s != DAGGER_ERR_STRUCT_SIZE;
}

static int case_eval_submit_mid_flight_cancel(void) {
    dagger_client_t *c = open_loopback_client(1000);
    dagger_error_t *err = NULL;
    dagger_cancel_token_t *tok = NULL;
    if (dagger_cancel_token_new(&tok, &err) != DAGGER_OK || tok == NULL) {
        dagger_error_free(err);
        dagger_client_close(c);
        setup_failed("cancel token");
    }
    dagger_error_free(err);
    err = NULL;

    uint64_t req_id = 0;
    dagger_status_t s = dagger_eval_submit(c, QUERY, sizeof QUERY - 1, tok, &req_id, &err);
    dagger_error_free(err);
    err = NULL;
    if (s != DAGGER_OK || req_id == 0) {
        printf("  submit failed: status=%d req_id=%llu\n", (int)s, (unsigned long long)req_id);
        dagger_cancel_token_free(tok);
        dagger_client_close(c);
        return 1;
    }

    usleep(50000U);
    double t0 = now_s();
    dagger_cancel_token_cancel(tok);
    if (!readable(c, 500)) {
        printf("  mid-flight cancel did not complete within 500 ms\n");
        dagger_cancel_token_free(tok);
        dagger_client_close(c);
        return 1;
    }
    double dt = now_s() - t0;

    dagger_event_t ev = {0};
    size_t n = 0;
    s = dagger_client_drain_events(c, &ev, 1, &n, &err);
    dagger_error_free(err);
    if (s != DAGGER_OK || n != 1 || ev.request_id != req_id ||
        ev.status != DAGGER_ERR_CANCELLED || dt >= 0.5) {
        printf("  mid-flight cancel mismatch: s=%d n=%zu req_id=%llu (want %llu) ev.status=%d dt=%.3fs\n",
               (int)s, n, n > 0 ? (unsigned long long)ev.request_id : 0ULL,
               (unsigned long long)req_id, n > 0 ? (int)ev.status : -1, dt);
        if (n == 1) dagger_bytes_free(&ev.payload);
        dagger_cancel_token_free(tok);
        dagger_client_close(c);
        return 1;
    }
    dagger_bytes_free(&ev.payload);
    dagger_cancel_token_free(tok);
    dagger_client_close(c);
    return 0;
}

struct hammer_ctx {
    dagger_client_t *client;
    atomic_int stop;
};

static void *hammer_submit_worker(void *arg) {
    struct hammer_ctx *ctx = (struct hammer_ctx *)arg;
    while (atomic_load_explicit(&ctx->stop, memory_order_relaxed) == 0) {
        dagger_error_t *err = NULL;
        uint64_t req_id = 0;
        dagger_status_t s = dagger_eval_submit(ctx->client, QUERY, sizeof QUERY - 1, NULL, &req_id, &err);
        dagger_error_free(err);
        if (s != DAGGER_OK) {
            break;
        }
    }
    return NULL;
}

static int case_concurrent_close_vs_submit_hammer(void) {
    dagger_client_t *warmup = open_loopback_client(0);
    dagger_client_close(warmup);

    for (int iter = 0; iter < 50; iter++) {
        dagger_error_t *err = NULL;
        dagger_client_options_t co;
        memset(&co, 0, sizeof co);
        co.struct_size = sizeof co;
        co.engine_uri = g_uri;
        dagger_client_t *c = NULL;
        if (dagger_client_open(&co, &c, &err) != DAGGER_OK || c == NULL) {
            dagger_error_free(err);
            setup_failed("dagger_client_open hammer");
        }
        dagger_error_free(err);

        struct hammer_ctx ctx;
        ctx.client = c;
        atomic_init(&ctx.stop, 0);

        pthread_t threads[4];
        int created[4] = {0};
        for (int t = 0; t < 4; t++) {
            if (pthread_create(&threads[t], NULL, hammer_submit_worker, &ctx) == 0) {
                created[t] = 1;
            }
        }
        sched_yield();
        usleep(1000U);
        atomic_store_explicit(&ctx.stop, 1, memory_order_relaxed);
        dagger_client_close(c);
        for (int t = 0; t < 4; t++) {
            if (created[t] == 1) {
                pthread_join(threads[t], NULL);
            }
        }
    }
    return 0;
}

static int case_short_alloc_struct_size_rejected(void) {
    size_t *p = (size_t *)malloc(sizeof(size_t));
    if (p == NULL) {
        setup_failed("malloc");
    }
    *p = sizeof(size_t);
    dagger_error_t *err = NULL;
    dagger_status_t s = dagger_init((const dagger_init_options_t *)p, &err);
    dagger_error_free(err);
    free(p);
    if (s != DAGGER_ERR_STRUCT_SIZE) {
        printf("  short alloc struct_size returned %d (want %d)\n",
               (int)s, (int)DAGGER_ERR_STRUCT_SIZE);
        return 1;
    }
    return 0;
}

static void *serve_blocked(void *arg) {
    int lfd = *(int *)arg;
    for (;;) {
        int c = accept(lfd, NULL, NULL);
        if (c < 0) break;
        /* Hold connection open briefly without replying to induce backpressure. */
        usleep(500000U);
        close(c);
    }
    return NULL;
}

static int case_eval_submit_backpressure_no_eviction(void) {
    struct sockaddr_in a;
    socklen_t len = sizeof a;
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (lfd < 0 || bind(lfd, (struct sockaddr *)&a, sizeof a) != 0 ||
        listen(lfd, 512) != 0 || getsockname(lfd, (struct sockaddr *)&a, &len) != 0) {
        if (lfd >= 0) close(lfd);
        setup_failed("blocked loopback server");
    }
    pthread_t t;
    if (pthread_create(&t, NULL, serve_blocked, &lfd) != 0) {
        close(lfd);
        setup_failed("blocked server thread");
    }
    char uri[64];
    snprintf(uri, sizeof uri, "http://127.0.0.1:%d/query", ntohs(a.sin_port));

    init_lib();
    dagger_error_t *err = NULL;
    dagger_client_options_t co;
    memset(&co, 0, sizeof co);
    co.struct_size = sizeof co;
    co.engine_uri = uri;
    dagger_client_t *c = NULL;
    if (dagger_client_open(&co, &c, &err) != DAGGER_OK || c == NULL) {
        dagger_error_free(err);
        close(lfd);
        setup_failed("dagger_client_open blocked");
    }
    dagger_error_free(err);

    const size_t max_attempts = 16384U;
    size_t accepted = 0;
    uint64_t prev_id = 0;
    dagger_status_t stop_status = DAGGER_OK;
    double t0 = now_s();

    for (size_t i = 0; i < max_attempts; i++) {
        if (now_s() - t0 > 3.5) {
            break;
        }
        uint64_t req_id = 0;
        err = NULL;
        dagger_status_t s = dagger_eval_submit(c, QUERY, sizeof QUERY - 1, NULL, &req_id, &err);
        dagger_error_free(err);
        if (s != DAGGER_OK) {
            stop_status = s;
            break;
        }
        if (req_id == 0 || req_id <= prev_id) {
            printf("  invalid or non-monotonic req_id=%llu after prev=%llu\n",
                   (unsigned long long)req_id, (unsigned long long)prev_id);
            dagger_client_close(c);
            close(lfd);
            return 1;
        }
        prev_id = req_id;
        accepted++;
    }

    /* Drain any accepted events that completed while inducing backpressure. */
    dagger_event_t ev[64] = {0};
    for (int pass = 0; pass < 32; pass++) {
        size_t n = 0;
        err = NULL;
        dagger_status_t ds = dagger_client_drain_events(c, ev, 64, &n, &err);
        dagger_error_free(err);
        if (ds != DAGGER_OK) {
            printf("  drain_events failed during backpressure cleanup: status=%d\n", (int)ds);
            dagger_client_close(c);
            close(lfd);
            return 1;
        }
        if (n == 0) {
            break;
        }
        for (size_t j = 0; j < n; j++) {
            dagger_bytes_free(&ev[j].payload);
        }
    }

    dagger_client_close(c);
    close(lfd);

    if (stop_status == DAGGER_OK) {
        printf("  did not observe backpressure after %zu accepted submits\n", accepted);
        return 1;
    }
    if (accepted == 0) {
        printf("  zero submits accepted before status=%d\n", (int)stop_status);
        return 1;
    }
    if (stop_status != DAGGER_ERR_IO) {
        printf("  expected backpressure status DAGGER_ERR_IO (%d), got %d after %zu accepted submits\n",
               (int)DAGGER_ERR_IO, (int)stop_status, accepted);
        return 1;
    }
    return 0;
}

static int case_distinct_cancel_tokens_do_not_collide(void) {
    dagger_client_t *c = open_loopback_client(0);
    dagger_error_t *err = NULL;
    dagger_cancel_token_t *t1 = NULL;
    dagger_cancel_token_t *t2 = NULL;

    if (dagger_cancel_token_new(&t1, &err) != DAGGER_OK || t1 == NULL) {
        dagger_error_free(err);
        dagger_client_close(c);
        setup_failed("cancel token t1");
    }
    dagger_error_free(err);
    err = NULL;

    if (dagger_cancel_token_new(&t2, &err) != DAGGER_OK || t2 == NULL) {
        dagger_error_free(err);
        dagger_cancel_token_free(t1);
        dagger_client_close(c);
        setup_failed("cancel token t2");
    }
    dagger_error_free(err);
    err = NULL;

    if (t1 == t2) {
        printf("  distinct live cancel tokens collided at %p\n", (void *)t1);
        dagger_cancel_token_free(t1);
        dagger_cancel_token_free(t2);
        dagger_client_close(c);
        return 1;
    }

    dagger_cancel_token_cancel(t1);

    /* Submit with live token t2: must complete with DAGGER_OK. */
    uint64_t req_id2 = 0;
    dagger_status_t s = dagger_eval_submit(c, QUERY, sizeof QUERY - 1, t2, &req_id2, &err);
    dagger_error_free(err);
    err = NULL;
    if (s != DAGGER_OK || req_id2 == 0) {
        printf("  submit with t2 failed: status=%d req_id=%llu\n",
               (int)s, (unsigned long long)req_id2);
        dagger_cancel_token_free(t1);
        dagger_cancel_token_free(t2);
        dagger_client_close(c);
        return 1;
    }
    if (!readable(c, 5000)) {
        printf("  poll_fd never woke for t2 request\n");
        dagger_cancel_token_free(t1);
        dagger_cancel_token_free(t2);
        dagger_client_close(c);
        return 1;
    }
    dagger_event_t ev = {0};
    size_t n = 0;
    s = dagger_client_drain_events(c, &ev, 1, &n, &err);
    dagger_error_free(err);
    err = NULL;
    if (s != DAGGER_OK || n != 1 || ev.request_id != req_id2 || ev.status != DAGGER_OK) {
        printf("  t2 event mismatch: s=%d n=%zu req_id=%llu (want %llu) ev.status=%d\n",
               (int)s, n, n > 0 ? (unsigned long long)ev.request_id : 0ULL,
               (unsigned long long)req_id2, n > 0 ? (int)ev.status : -1);
        if (n > 0) dagger_bytes_free(&ev.payload);
        dagger_cancel_token_free(t1);
        dagger_cancel_token_free(t2);
        dagger_client_close(c);
        return 1;
    }
    dagger_bytes_free(&ev.payload);

    /* Submit with cancelled token t1: event must have DAGGER_ERR_CANCELLED. */
    uint64_t req_id1 = 0;
    s = dagger_eval_submit(c, QUERY, sizeof QUERY - 1, t1, &req_id1, &err);
    dagger_error_free(err);
    err = NULL;
    if (s != DAGGER_OK || req_id1 == 0) {
        printf("  submit with t1 failed: status=%d req_id=%llu\n",
               (int)s, (unsigned long long)req_id1);
        dagger_cancel_token_free(t1);
        dagger_cancel_token_free(t2);
        dagger_client_close(c);
        return 1;
    }
    if (!readable(c, 2000)) {
        printf("  poll_fd never woke for cancelled t1 request\n");
        dagger_cancel_token_free(t1);
        dagger_cancel_token_free(t2);
        dagger_client_close(c);
        return 1;
    }
    memset(&ev, 0, sizeof ev);
    n = 0;
    s = dagger_client_drain_events(c, &ev, 1, &n, &err);
    dagger_error_free(err);
    err = NULL;
    if (s != DAGGER_OK || n != 1 || ev.request_id != req_id1 ||
        ev.status != DAGGER_ERR_CANCELLED) {
        printf("  t1 event mismatch: s=%d n=%zu req_id=%llu (want %llu) ev.status=%d\n",
               (int)s, n, n > 0 ? (unsigned long long)ev.request_id : 0ULL,
               (unsigned long long)req_id1, n > 0 ? (int)ev.status : -1);
        if (n > 0) dagger_bytes_free(&ev.payload);
        dagger_cancel_token_free(t1);
        dagger_cancel_token_free(t2);
        dagger_client_close(c);
        return 1;
    }
    dagger_bytes_free(&ev.payload);

    /* Free t1 and verify t2 remains unaffected. */
    dagger_cancel_token_free(t1);

    uint64_t req_id3 = 0;
    s = dagger_eval_submit(c, QUERY, sizeof QUERY - 1, t2, &req_id3, &err);
    dagger_error_free(err);
    err = NULL;
    if (s != DAGGER_OK || req_id3 == 0) {
        printf("  submit with t2 after freeing t1 failed: status=%d req_id=%llu\n",
               (int)s, (unsigned long long)req_id3);
        dagger_cancel_token_free(t2);
        dagger_client_close(c);
        return 1;
    }
    if (!readable(c, 5000)) {
        printf("  poll_fd never woke for second t2 request\n");
        dagger_cancel_token_free(t2);
        dagger_client_close(c);
        return 1;
    }
    memset(&ev, 0, sizeof ev);
    n = 0;
    s = dagger_client_drain_events(c, &ev, 1, &n, &err);
    dagger_error_free(err);
    err = NULL;
    if (s != DAGGER_OK || n != 1 || ev.request_id != req_id3 || ev.status != DAGGER_OK) {
        printf("  second t2 event mismatch: s=%d n=%zu req_id=%llu (want %llu) ev.status=%d\n",
               (int)s, n, n > 0 ? (unsigned long long)ev.request_id : 0ULL,
               (unsigned long long)req_id3, n > 0 ? (int)ev.status : -1);
        if (n > 0) dagger_bytes_free(&ev.payload);
        dagger_cancel_token_free(t2);
        dagger_client_close(c);
        return 1;
    }
    dagger_bytes_free(&ev.payload);

    dagger_cancel_token_free(t2);
    dagger_client_close(c);
    return 0;
}

static const struct { const char *name; int (*run)(void); } CASES[] = {
    {"eval_submit_is_async", case_eval_submit_is_async},
    {"eval_submit_queues_failure_event", case_eval_submit_queues_failure_event},
    {"eval_submit_cancelled_and_freed_token", case_eval_submit_cancelled_and_freed_token},
    {"wait_handle_contract", case_wait_handle_contract},
    {"extensible_struct_size_cap", case_extensible_struct_size_cap},
    {"eval_submit_mid_flight_cancel", case_eval_submit_mid_flight_cancel},
    {"concurrent_close_vs_submit_hammer", case_concurrent_close_vs_submit_hammer},
    {"short_alloc_struct_size_rejected", case_short_alloc_struct_size_rejected},
    {"eval_submit_backpressure_no_eviction", case_eval_submit_backpressure_no_eviction},
    {"distinct_cancel_tokens_do_not_collide", case_distinct_cancel_tokens_do_not_collide},
};
#define N_CASES (sizeof CASES / sizeof *CASES)

int main(void) {
    int worst = 0;
    for (size_t i = 0; i < N_CASES; i++) {
        int st = 0;
        fflush(stdout);
        pid_t pid = fork();
        if (pid < 0) return 2;
        if (pid == 0) {
            signal(SIGPIPE, SIG_IGN);
            alarm(30);
            int r = CASES[i].run();
            fflush(stdout);
            _exit(r);
        }
        if (waitpid(pid, &st, 0) != pid) return 2;
        int code = WIFEXITED(st) ? WEXITSTATUS(st) : 1;
        printf("%-40s %s\n", CASES[i].name, code == 0 ? "PASS" : code == 2 ? "SETUP" : "FAIL");
        if (code > worst) worst = code;
    }
    return worst;
}
