#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "../../specs/abi/dagger.h"

#define MAX_WARMUP  10000000UL
#define MAX_SAMPLES 10000000UL

typedef uint32_t (*fn_abi_version_t)(void);
typedef dagger_status_t (*fn_init_t)(const dagger_init_options_t *, dagger_error_t **);
typedef dagger_status_t (*fn_fips_status_t)(dagger_fips_info_t *, dagger_error_t **);
typedef dagger_status_t (*fn_client_open_t)(const dagger_client_options_t *, dagger_client_t **, dagger_error_t **);
typedef void (*fn_client_close_t)(dagger_client_t *);
typedef int (*fn_client_poll_fd_t)(const dagger_client_t *);
typedef dagger_status_t (*fn_client_drain_events_t)(dagger_client_t *, dagger_event_t *, size_t, size_t *, dagger_error_t **);
typedef dagger_status_t (*fn_eval_submit_t)(dagger_client_t *, const char *, size_t, const dagger_cancel_token_t *, uint64_t *, dagger_error_t **);
typedef dagger_status_t (*fn_client_set_secret_t)(dagger_client_t *, const dagger_secret_options_t *, dagger_handle_t **, dagger_error_t **);
typedef void (*fn_handle_release_t)(dagger_handle_t *);
typedef dagger_status_t (*fn_qb_new_t)(dagger_query_builder_t **, dagger_error_t **);
typedef dagger_status_t (*fn_qb_select_t)(dagger_query_builder_t *, const char *, dagger_error_t **);
typedef dagger_status_t (*fn_qb_arg_str_t)(dagger_query_builder_t *, const char *, const char *, dagger_error_t **);
typedef dagger_status_t (*fn_qb_build_t)(const dagger_query_builder_t *, dagger_bytes_t *, dagger_error_t **);
typedef void (*fn_qb_free_t)(dagger_query_builder_t *);
typedef dagger_status_t (*fn_ct_new_t)(dagger_cancel_token_t **, dagger_error_t **);
typedef void (*fn_ct_cancel_t)(dagger_cancel_token_t *);
typedef void (*fn_ct_free_t)(dagger_cancel_token_t *);
typedef dagger_status_t (*fn_scope_boot_t)(const dagger_scope_options_t *, dagger_scope_t **, dagger_bytes_t *, dagger_error_t **);
typedef dagger_status_t (*fn_scope_status_t)(const dagger_scope_t *, dagger_scope_status_t *, dagger_error_t **);
typedef dagger_status_t (*fn_scope_shutdown_t)(dagger_scope_t *, const dagger_scope_shutdown_options_t *, dagger_bytes_t *, dagger_error_t **);
typedef void (*fn_scope_free_t)(dagger_scope_t *);
typedef void (*fn_bytes_free_t)(dagger_bytes_t *);
typedef void (*fn_error_free_t)(dagger_error_t *);
typedef const char *(*fn_error_message_t)(const dagger_error_t *);

static uint64_t now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static void fail_op(
    const char *op,
    dagger_status_t st,
    fn_error_message_t f_err_msg,
    fn_error_free_t f_error_free,
    dagger_error_t **err
) {
    const char *msg = (err && *err && f_err_msg) ? f_err_msg(*err) : "";
    fprintf(stderr, "cabi_bench: %s failed (status=%d%s%s)\n", op, (int)st, msg && msg[0] ? ": " : "", msg ? msg : "");
    if (err && *err && f_error_free) {
        f_error_free(*err);
        *err = NULL;
    }
    exit(1);
}

static void clear_err(fn_error_free_t f_error_free, dagger_error_t **err) {
    if (err && *err) {
        f_error_free(*err);
        *err = NULL;
    }
}

typedef struct {
    int listen_fd;
    uint16_t port;
    atomic_bool stop;
    pthread_t thread;
} loopback_srv_t;

static void serve_one_http(int conn_fd) {
    static const char resp[] =
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: 29\r\n"
        "Connection: close\r\n\r\n"
        "{\"data\":{\"version\":\"v1.0.1\"}}";
    char buf[4096];
    size_t used = 0;
    while (used < sizeof(buf) - 1U) {
        ssize_t n = read(conn_fd, buf + used, sizeof(buf) - 1U - used);
        if (n <= 0) {
            break;
        }
        used += (size_t)n;
        buf[used] = '\0';
        const char *hdr_end = strstr(buf, "\r\n\r\n");
        if (hdr_end != NULL) {
            const char *cl = strstr(buf, "Content-Length:");
            if (cl == NULL) {
                cl = strstr(buf, "content-length:");
            }
            size_t body_len = cl ? (size_t)strtoul(cl + 15, NULL, 10) : 0U;
            size_t hdr_len = (size_t)((hdr_end + 4) - buf);
            if (used >= hdr_len + body_len) {
                break;
            }
        }
    }
    size_t sent = 0;
    size_t total = sizeof(resp) - 1U;
    while (sent < total) {
        ssize_t w = write(conn_fd, resp + sent, total - sent);
        if (w <= 0) {
            break;
        }
        sent += (size_t)w;
    }
    close(conn_fd);
}

static void *loopback_srv_thread(void *arg) {
    loopback_srv_t *srv = (loopback_srv_t *)arg;
    while (!atomic_load(&srv->stop)) {
        struct pollfd pfd;
        pfd.fd = srv->listen_fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int rc = poll(&pfd, 1, 50);
        if (rc > 0 && (pfd.revents & POLLIN) != 0) {
            int conn_fd = accept(srv->listen_fd, NULL, NULL);
            if (conn_fd >= 0) {
                serve_one_http(conn_fd);
            }
        }
    }
    return NULL;
}

static int loopback_srv_start(loopback_srv_t *srv) {
    memset(srv, 0, sizeof(*srv));
    srv->listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (srv->listen_fd < 0) {
        return 0;
    }
    int one = 1;
    (void)setsockopt(srv->listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(0x7f000001U);
    addr.sin_port = 0;
    if (bind(srv->listen_fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(srv->listen_fd);
        srv->listen_fd = -1;
        return 0;
    }
    if (listen(srv->listen_fd, 128) != 0) {
        close(srv->listen_fd);
        srv->listen_fd = -1;
        return 0;
    }
    socklen_t len = sizeof(addr);
    if (getsockname(srv->listen_fd, (struct sockaddr *)&addr, &len) != 0) {
        close(srv->listen_fd);
        srv->listen_fd = -1;
        return 0;
    }
    srv->port = ntohs(addr.sin_port);
    atomic_init(&srv->stop, false);
    if (pthread_create(&srv->thread, NULL, loopback_srv_thread, srv) != 0) {
        close(srv->listen_fd);
        srv->listen_fd = -1;
        return 0;
    }
    return 1;
}

static void loopback_srv_stop(loopback_srv_t *srv) {
    if (srv->listen_fd < 0) {
        return;
    }
    atomic_store(&srv->stop, true);
    (void)pthread_join(srv->thread, NULL);
    close(srv->listen_fd);
    srv->listen_fd = -1;
}

static size_t percentile_index(size_t n, size_t pct) {
    size_t m = n - 1;
    return (m / 100) * pct + ((m % 100) * pct) / 100;
}

static int parse_bounded_size(const char *s, size_t max_val, size_t *out) {
    if (!s || s[0] < '0' || s[0] > '9') {
        return 0;
    }
    errno = 0;
    char *end = NULL;
    unsigned long long v = strtoull(s, &end, 10);
    if (errno == ERANGE || end == s || *end != '\0' || v > (unsigned long long)max_val) {
        return 0;
    }
    *out = (size_t)v;
    return 1;
}

static void print_json_string(const char *s) {
    putchar('"');
    for (const unsigned char *p = (const unsigned char *)s; p && *p; p++) {
        switch (*p) {
            case '"':
                fputs("\\\"", stdout);
                break;
            case '\\':
                fputs("\\\\", stdout);
                break;
            case '\b':
                fputs("\\b", stdout);
                break;
            case '\f':
                fputs("\\f", stdout);
                break;
            case '\n':
                fputs("\\n", stdout);
                break;
            case '\r':
                fputs("\\r", stdout);
                break;
            case '\t':
                fputs("\\t", stdout);
                break;
            default:
                if (*p < 0x20U) {
                    printf("\\u%04x", (unsigned int)*p);
                } else {
                    putchar((int)*p);
                }
                break;
        }
    }
    putchar('"');
}

static void print_stats(const char *backend, const char *op, uint64_t *samples, size_t n, int first) {
    qsort(samples, n, sizeof(uint64_t), cmp_u64);
    double sum = 0.0;
    for (size_t i = 0; i < n; i++) {
        sum += (double)samples[i];
    }
    double mean_us = (sum / (double)n) / 1000.0;
    double p50_us = (double)samples[percentile_index(n, 50)] / 1000.0;
    double p95_us = (double)samples[percentile_index(n, 95)] / 1000.0;
    double p99_us = (double)samples[percentile_index(n, 99)] / 1000.0;
    double min_us = (double)samples[0] / 1000.0;
    double max_us = (double)samples[n - 1] / 1000.0;
    double ops_per_sec = mean_us > 0.0 ? (1000000.0 / mean_us) : 0.0;

    if (!first) {
        printf(",\n");
    }
    fputs("    {\"backend\":", stdout);
    print_json_string(backend);
    fputs(",\"sdk\":\"c11\",\"operation\":", stdout);
    print_json_string(op);
    printf(
        ",\"samples\":%zu,"
        "\"p50_us\":%.3f,\"p95_us\":%.3f,\"p99_us\":%.3f,"
        "\"min_us\":%.3f,\"max_us\":%.3f,\"mean_us\":%.3f,\"ops_per_sec\":%.1f}",
        n, p50_us, p95_us, p99_us, min_us, max_us, mean_us, ops_per_sec
    );
}

static int load_sym_ptr(void *h, const char *name, void *dst, size_t dst_size) {
    (void)dlerror();
    void *p = dlsym(h, name);
    const char *sym_err = dlerror();
    if (!p || sym_err != NULL || dst_size != sizeof(void *)) {
        fprintf(stderr, "missing symbol %s: %s\n", name, sym_err ? sym_err : "null");
        return 0;
    }
    memcpy(dst, &p, sizeof(void *));
    return 1;
}

#define LOAD_SYM(dst, handle, name) \
    do { \
        if (!load_sym_ptr((handle), (name), &(dst), sizeof(dst))) { \
            dlclose(handle); \
            return 2; \
        } \
    } while (0)

int main(int argc, char **argv) {
    const char *lib_path = NULL;
    const char *backend = "unknown";
    size_t warmup = 100;
    size_t n_samples = 1000;
    bool allow_non_fips_dev = false;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--lib") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "missing value for --lib\n");
                return 1;
            }
            lib_path = argv[++i];
        } else if (strcmp(argv[i], "--backend") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "missing value for --backend\n");
                return 1;
            }
            backend = argv[++i];
        } else if (strcmp(argv[i], "--warmup") == 0) {
            if (i + 1 >= argc || !parse_bounded_size(argv[++i], MAX_WARMUP, &warmup)) {
                fprintf(stderr, "invalid --warmup value (expected integer in 0..%lu)\n", (unsigned long)MAX_WARMUP);
                return 1;
            }
        } else if (strcmp(argv[i], "--samples") == 0) {
            if (i + 1 >= argc || !parse_bounded_size(argv[++i], MAX_SAMPLES, &n_samples)) {
                fprintf(stderr, "invalid --samples value (expected integer in 1..%lu)\n", (unsigned long)MAX_SAMPLES);
                return 1;
            }
        } else if (strcmp(argv[i], "--non-fips-dev") == 0) {
            allow_non_fips_dev = true;
        } else {
            fprintf(stderr, "unknown argument: %s\n", argv[i]);
            return 1;
        }
    }

    if (!lib_path || n_samples == 0 || warmup > SIZE_MAX - n_samples) {
        fprintf(stderr, "usage: cabi_bench --lib <path> --backend <name> [--warmup N] [--samples M] [--non-fips-dev]\n");
        return 1;
    }

    void *lib = dlopen(lib_path, RTLD_NOW);
    if (!lib) {
        fprintf(stderr, "dlopen(%s) failed: %s\n", lib_path, dlerror());
        return 1;
    }

    fn_abi_version_t f_abi_version = NULL;
    fn_init_t f_init = NULL;
    fn_fips_status_t f_fips_status = NULL;
    fn_client_open_t f_client_open = NULL;
    fn_client_close_t f_client_close = NULL;
    fn_client_poll_fd_t f_client_poll_fd = NULL;
    fn_client_drain_events_t f_client_drain_events = NULL;
    fn_eval_submit_t f_eval_submit = NULL;
    fn_client_set_secret_t f_set_secret = NULL;
    fn_handle_release_t f_handle_release = NULL;
    fn_qb_new_t f_qb_new = NULL;
    fn_qb_select_t f_qb_select = NULL;
    fn_qb_arg_str_t f_qb_arg_str = NULL;
    fn_qb_build_t f_qb_build = NULL;
    fn_qb_free_t f_qb_free = NULL;
    fn_ct_new_t f_ct_new = NULL;
    fn_ct_cancel_t f_ct_cancel = NULL;
    fn_ct_free_t f_ct_free = NULL;
    fn_scope_boot_t f_scope_boot = NULL;
    fn_scope_status_t f_scope_status = NULL;
    fn_scope_shutdown_t f_scope_shutdown = NULL;
    fn_scope_free_t f_scope_free = NULL;
    fn_bytes_free_t f_bytes_free = NULL;
    fn_error_free_t f_error_free = NULL;
    fn_error_message_t f_error_message = NULL;

    LOAD_SYM(f_abi_version, lib, "dagger_abi_version");
    LOAD_SYM(f_init, lib, "dagger_init");
    LOAD_SYM(f_fips_status, lib, "dagger_fips_status");
    LOAD_SYM(f_client_open, lib, "dagger_client_open");
    LOAD_SYM(f_client_close, lib, "dagger_client_close");
    LOAD_SYM(f_client_poll_fd, lib, "dagger_client_poll_fd");
    LOAD_SYM(f_client_drain_events, lib, "dagger_client_drain_events");
    LOAD_SYM(f_eval_submit, lib, "dagger_eval_submit");
    LOAD_SYM(f_set_secret, lib, "dagger_client_set_secret");
    LOAD_SYM(f_handle_release, lib, "dagger_handle_release");
    LOAD_SYM(f_qb_new, lib, "dagger_query_builder_new");
    LOAD_SYM(f_qb_select, lib, "dagger_query_builder_select");
    LOAD_SYM(f_qb_arg_str, lib, "dagger_query_builder_arg_str");
    LOAD_SYM(f_qb_build, lib, "dagger_query_builder_build");
    LOAD_SYM(f_qb_free, lib, "dagger_query_builder_free");
    LOAD_SYM(f_ct_new, lib, "dagger_cancel_token_new");
    LOAD_SYM(f_ct_cancel, lib, "dagger_cancel_token_cancel");
    LOAD_SYM(f_ct_free, lib, "dagger_cancel_token_free");
    LOAD_SYM(f_scope_boot, lib, "dagger_scope_boot");
    LOAD_SYM(f_scope_status, lib, "dagger_scope_status");
    LOAD_SYM(f_scope_shutdown, lib, "dagger_scope_shutdown");
    LOAD_SYM(f_scope_free, lib, "dagger_scope_free");
    LOAD_SYM(f_bytes_free, lib, "dagger_bytes_free");
    LOAD_SYM(f_error_free, lib, "dagger_error_free");
    LOAD_SYM(f_error_message, lib, "dagger_error_message");

    dagger_error_t *err = NULL;
    dagger_init_options_t init_opts;
    memset(&init_opts, 0, sizeof(init_opts));
    init_opts.struct_size = sizeof(init_opts);
    init_opts.crypto_profile = DAGGER_CRYPTO_CNSA2_STRICT;
#ifdef CKX_BENCH_FIPS
    (void)allow_non_fips_dev;
    init_opts.require_fips_post = true;
#else
    if (!allow_non_fips_dev) {
        fprintf(stderr, "cabi_bench: refusing non-FIPS run without --non-fips-dev (or build with -DCKX_BENCH_FIPS=1)\n");
        dlclose(lib);
        return 2;
    }
    fprintf(stderr, "WARNING: NON-FIPS DEV BENCHMARK (NOT PRODUCTION ELIGIBLE)\n");
    init_opts.require_fips_post = false;
#endif
    dagger_status_t init_st = f_init(&init_opts, &err);
    if (init_st != DAGGER_OK) {
        fail_op("dagger_init", init_st, f_error_message, f_error_free, &err);
    }
    clear_err(f_error_free, &err);

    uint64_t *samples = (uint64_t *)calloc(n_samples, sizeof(uint64_t));
    if (!samples) {
        fprintf(stderr, "cabi_bench: out of memory allocating %zu samples\n", n_samples);
        dlclose(lib);
        return 1;
    }

    size_t total_iters = warmup + n_samples;
    printf("[\n");

    /* 1. abi_version */
    for (size_t i = 0; i < total_iters; i++) {
        uint64_t t0 = now_ns();
        volatile uint32_t v = f_abi_version();
        uint64_t t1 = now_ns();
        if (v == 0U) {
            fprintf(stderr, "cabi_bench: abi_version returned 0\n");
            free(samples);
            dlclose(lib);
            return 1;
        }
        if (i >= warmup) {
            samples[i - warmup] = t1 - t0;
        }
    }
    print_stats(backend, "abi_version", samples, n_samples, 1);

    /* 2. fips_status */
    for (size_t i = 0; i < total_iters; i++) {
        dagger_fips_info_t info;
        memset(&info, 0, sizeof(info));
        uint64_t t0 = now_ns();
        dagger_status_t st = f_fips_status(&info, &err);
        uint64_t t1 = now_ns();
        if (st != DAGGER_OK || info.module_name[0] == '\0') {
            fail_op("fips_status", st, f_error_message, f_error_free, &err);
        }
        clear_err(f_error_free, &err);
        if (i >= warmup) {
            samples[i - warmup] = t1 - t0;
        }
    }
    print_stats(backend, "fips_status", samples, n_samples, 0);

    /* 3. query_builder_roundtrip */
    for (size_t i = 0; i < total_iters; i++) {
        uint64_t t0 = now_ns();
        dagger_query_builder_t *qb = NULL;
        dagger_status_t st = f_qb_new(&qb, &err);
        if (st != DAGGER_OK || !qb) {
            fail_op("query_builder_new", st, f_error_message, f_error_free, &err);
        }
        clear_err(f_error_free, &err);
        st = f_qb_select(qb, "container", &err);
        if (st != DAGGER_OK) {
            fail_op("query_builder_select", st, f_error_message, f_error_free, &err);
        }
        clear_err(f_error_free, &err);
        st = f_qb_arg_str(qb, "platform", "linux/arm64", &err);
        if (st != DAGGER_OK) {
            fail_op("query_builder_arg_str", st, f_error_message, f_error_free, &err);
        }
        clear_err(f_error_free, &err);
        dagger_bytes_t out = {NULL, 0};
        st = f_qb_build(qb, &out, &err);
        if (st != DAGGER_OK || !out.data || out.len == 0U) {
            fail_op("query_builder_build", st, f_error_message, f_error_free, &err);
        }
        clear_err(f_error_free, &err);
        f_bytes_free(&out);
        f_qb_free(qb);
        uint64_t t1 = now_ns();
        if (i >= warmup) {
            samples[i - warmup] = t1 - t0;
        }
    }
    print_stats(backend, "query_builder_roundtrip", samples, n_samples, 0);

    /* 4. cancel_token_lifecycle */
    for (size_t i = 0; i < total_iters; i++) {
        uint64_t t0 = now_ns();
        dagger_cancel_token_t *ct = NULL;
        dagger_status_t st = f_ct_new(&ct, &err);
        if (st != DAGGER_OK || !ct) {
            fail_op("cancel_token_new", st, f_error_message, f_error_free, &err);
        }
        clear_err(f_error_free, &err);
        f_ct_cancel(ct);
        f_ct_free(ct);
        uint64_t t1 = now_ns();
        if (i >= warmup) {
            samples[i - warmup] = t1 - t0;
        }
    }
    print_stats(backend, "cancel_token_lifecycle", samples, n_samples, 0);

    /* 5. scope_boot_status_shutdown */
    for (size_t i = 0; i < total_iters; i++) {
        dagger_scope_options_t sopts;
        memset(&sopts, 0, sizeof(sopts));
        sopts.struct_size = sizeof(sopts);
        sopts.lease_id = "bench-lease-001";
        sopts.scope_urn = "urn:ckodex:bench:root";
        sopts.deadline_ms = 60000;
        sopts.evidence_deadline_ms = 65000;
        sopts.heartbeat_interval_ms = 5000;
        sopts.budget_wall_ms = 60000;
        sopts.budget_output_bytes = 1048576;
        sopts.budget_steps = 100;
        sopts.budget_checkpoints = 10;
        sopts.budget_branches = 4;
        sopts.allowed_pool = DAGGER_POOL_ISOLATED_PR_RO;
        sopts.allow_network = false;

        dagger_scope_shutdown_options_t sh;
        memset(&sh, 0, sizeof(sh));
        sh.struct_size = sizeof(sh);
        sh.shutdown_deadline_ms = 5000;
        sh.settle_ms = 100;
        sh.cancel_ms = 100;
        sh.abort_ms = 100;
        sh.finalize_ms = 100;
        sh.release_ms = 100;

        uint64_t t0 = now_ns();
        dagger_scope_t *sc = NULL;
        dagger_bytes_t boot_rcpt = {NULL, 0};
        dagger_status_t st = f_scope_boot(&sopts, &sc, &boot_rcpt, &err);
        if (st != DAGGER_OK || !sc) {
            fail_op("scope_boot", st, f_error_message, f_error_free, &err);
        }
        clear_err(f_error_free, &err);
        dagger_scope_status_t status_out;
        memset(&status_out, 0, sizeof(status_out));
        st = f_scope_status(sc, &status_out, &err);
        if (st != DAGGER_OK) {
            fail_op("scope_status", st, f_error_message, f_error_free, &err);
        }
        clear_err(f_error_free, &err);
        dagger_bytes_t end_rcpt = {NULL, 0};
        st = f_scope_shutdown(sc, &sh, &end_rcpt, &err);
        if (st != DAGGER_OK) {
            fail_op("scope_shutdown", st, f_error_message, f_error_free, &err);
        }
        clear_err(f_error_free, &err);
        f_bytes_free(&end_rcpt);
        f_bytes_free(&boot_rcpt);
        f_scope_free(sc);
        uint64_t t1 = now_ns();
        if (i >= warmup) {
            samples[i - warmup] = t1 - t0;
        }
    }
    print_stats(backend, "scope_boot_status_shutdown", samples, n_samples, 0);

    /* 6. secret_set_release */
    dagger_client_options_t copts;
    memset(&copts, 0, sizeof(copts));
    copts.struct_size = sizeof(copts);
    copts.engine_uri = "tls://bench.internal:1234";
    dagger_client_t *client = NULL;
    dagger_status_t cst = f_client_open(&copts, &client, &err);
    if (cst != DAGGER_OK || !client) {
        fail_op("client_open(secret_bench)", cst, f_error_message, f_error_free, &err);
    }
    clear_err(f_error_free, &err);
    const uint8_t secret_data[] = "benchmark-secret-payload-32bytes";
    for (size_t i = 0; i < total_iters; i++) {
        dagger_secret_options_t sec;
        memset(&sec, 0, sizeof(sec));
        sec.struct_size = sizeof(sec);
        sec.provider_uri = "vault://secret/bench";
        sec.cache_key = "bench-sec-1";
        sec.plaintext = secret_data;
        sec.plaintext_len = sizeof(secret_data) - 1;

        uint64_t t0 = now_ns();
        dagger_handle_t *h = NULL;
        dagger_status_t sst = f_set_secret(client, &sec, &h, &err);
        if (sst != DAGGER_OK || !h) {
            fail_op("client_set_secret", sst, f_error_message, f_error_free, &err);
        }
        clear_err(f_error_free, &err);
        f_handle_release(h);
        uint64_t t1 = now_ns();
        if (i >= warmup) {
            samples[i - warmup] = t1 - t0;
        }
    }
    print_stats(backend, "secret_set_release", samples, n_samples, 0);
    f_client_close(client);

    /* 7. eval_submit_loopback_roundtrip (LIBDAGGER_1.2 async queue + POSIX poll_fd) */
    loopback_srv_t srv;
    if (!loopback_srv_start(&srv)) {
        fprintf(stderr, "cabi_bench: failed to start loopback HTTP server\n");
        free(samples);
        dlclose(lib);
        return 1;
    }
    char loopback_uri[128];
    snprintf(loopback_uri, sizeof(loopback_uri), "http://127.0.0.1:%u/query", (unsigned)srv.port);
    memset(&copts, 0, sizeof(copts));
    copts.struct_size = sizeof(copts);
    copts.engine_uri = loopback_uri;
    dagger_client_t *lb_client = NULL;
    cst = f_client_open(&copts, &lb_client, &err);
    if (cst != DAGGER_OK || !lb_client) {
        loopback_srv_stop(&srv);
        fail_op("client_open(loopback)", cst, f_error_message, f_error_free, &err);
    }
    clear_err(f_error_free, &err);
    int poll_fd = f_client_poll_fd(lb_client);
    if (poll_fd < 0) {
        f_client_close(lb_client);
        loopback_srv_stop(&srv);
        fprintf(stderr, "cabi_bench: invalid poll_fd (%d)\n", poll_fd);
        free(samples);
        dlclose(lib);
        return 1;
    }

    size_t lb_warmup = warmup < 20U ? warmup : 20U;
    size_t lb_samples = n_samples < 200U ? n_samples : 200U;
    size_t lb_total = lb_warmup + lb_samples;
    static const char query[] = "{version}";
    for (size_t i = 0; i < lb_total; i++) {
        uint64_t t0 = now_ns();
        uint64_t req_id = 0U;
        dagger_status_t st = f_eval_submit(lb_client, query, sizeof(query) - 1U, NULL, &req_id, &err);
        if (st != DAGGER_OK || req_id == 0U) {
            f_client_close(lb_client);
            loopback_srv_stop(&srv);
            fail_op("eval_submit", st, f_error_message, f_error_free, &err);
        }
        clear_err(f_error_free, &err);

        int got_event = 0;
        for (int round = 0; round < 20 && !got_event; round++) {
            struct pollfd pfd;
            pfd.fd = poll_fd;
            pfd.events = POLLIN;
            pfd.revents = 0;
            int prc = poll(&pfd, 1, 5000);
            if (prc <= 0) {
                f_client_close(lb_client);
                loopback_srv_stop(&srv);
                fprintf(stderr, "cabi_bench: poll timed out waiting for eval_submit event (req_id=%llu)\n", (unsigned long long)req_id);
                free(samples);
                dlclose(lib);
                return 1;
            }
            dagger_event_t ev[4];
            size_t count = 0U;
            st = f_client_drain_events(lb_client, ev, 4U, &count, &err);
            if (st != DAGGER_OK) {
                f_client_close(lb_client);
                loopback_srv_stop(&srv);
                fail_op("client_drain_events", st, f_error_message, f_error_free, &err);
            }
            clear_err(f_error_free, &err);
            for (size_t j = 0; j < count; j++) {
                if (ev[j].status != DAGGER_OK || !ev[j].payload.data || ev[j].payload.len == 0U) {
                    dagger_status_t bad_st = ev[j].status;
                    f_bytes_free(&ev[j].payload);
                    f_client_close(lb_client);
                    loopback_srv_stop(&srv);
                    fprintf(stderr, "cabi_bench: eval_submit event failed (status=%d)\n", (int)bad_st);
                    free(samples);
                    dlclose(lib);
                    return 1;
                }
                if (ev[j].request_id == req_id) {
                    got_event = 1;
                }
                f_bytes_free(&ev[j].payload);
            }
        }
        if (!got_event) {
            f_client_close(lb_client);
            loopback_srv_stop(&srv);
            fprintf(stderr, "cabi_bench: missing eval_submit event for req_id=%llu\n", (unsigned long long)req_id);
            free(samples);
            dlclose(lib);
            return 1;
        }
        uint64_t t1 = now_ns();
        if (i >= lb_warmup) {
            samples[i - lb_warmup] = t1 - t0;
        }
    }
    print_stats(backend, "eval_submit_loopback_roundtrip", samples, lb_samples, 0);
    f_client_close(lb_client);
    loopback_srv_stop(&srv);

    printf("\n]\n");
    free(samples);
    dlclose(lib);
    return 0;
}
