#define _POSIX_C_SOURCE 200809L

#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "../../specs/abi/dagger.h"

typedef uint32_t (*fn_abi_version_t)(void);
typedef dagger_status_t (*fn_init_t)(const dagger_init_options_t *, dagger_error_t **);
typedef dagger_status_t (*fn_fips_status_t)(dagger_fips_info_t *, dagger_error_t **);
typedef dagger_status_t (*fn_client_open_t)(const dagger_client_options_t *, dagger_client_t **, dagger_error_t **);
typedef void (*fn_client_close_t)(dagger_client_t *);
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

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static void print_stats(const char *backend, const char *op, uint64_t *samples, size_t n, int first) {
    qsort(samples, n, sizeof(uint64_t), cmp_u64);
    double sum = 0.0;
    for (size_t i = 0; i < n; i++) {
        sum += (double)samples[i];
    }
    double mean_us = (sum / (double)n) / 1000.0;
    double p50_us = (double)samples[n / 2] / 1000.0;
    double p95_us = (double)samples[(n * 95) / 100] / 1000.0;
    double p99_us = (double)samples[(n * 99) / 100] / 1000.0;
    double min_us = (double)samples[0] / 1000.0;
    double max_us = (double)samples[n - 1] / 1000.0;
    double ops_per_sec = mean_us > 0.0 ? (1000000.0 / mean_us) : 0.0;

    if (!first) {
        printf(",\n");
    }
    printf(
        "    {\"backend\":\"%s\",\"sdk\":\"c11\",\"operation\":\"%s\",\"samples\":%zu,"
        "\"p50_us\":%.3f,\"p95_us\":%.3f,\"p99_us\":%.3f,"
        "\"min_us\":%.3f,\"max_us\":%.3f,\"mean_us\":%.3f,\"ops_per_sec\":%.1f}",
        backend, op, n, p50_us, p95_us, p99_us, min_us, max_us, mean_us, ops_per_sec
    );
}

static void *load_sym(void *h, const char *name) {
    void *p = dlsym(h, name);
    if (!p) {
        fprintf(stderr, "missing symbol %s: %s\n", name, dlerror());
        exit(2);
    }
    return p;
}

int main(int argc, char **argv) {
    const char *lib_path = NULL;
    const char *backend = "unknown";
    size_t warmup = 100;
    size_t n_samples = 1000;
    bool allow_non_fips_dev = false;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--lib") == 0 && i + 1 < argc) {
            lib_path = argv[++i];
        } else if (strcmp(argv[i], "--backend") == 0 && i + 1 < argc) {
            backend = argv[++i];
        } else if (strcmp(argv[i], "--warmup") == 0 && i + 1 < argc) {
            warmup = (size_t)strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--samples") == 0 && i + 1 < argc) {
            n_samples = (size_t)strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--non-fips-dev") == 0) {
            allow_non_fips_dev = true;
        }
    }

    if (!lib_path || n_samples == 0) {
        fprintf(stderr, "usage: cabi_bench --lib <path> --backend <name> [--warmup N] [--samples M] [--non-fips-dev]\n");
        return 1;
    }

    void *lib = dlopen(lib_path, RTLD_NOW);
    if (!lib) {
        fprintf(stderr, "dlopen(%s) failed: %s\n", lib_path, dlerror());
        return 1;
    }

    fn_abi_version_t f_abi_version = (fn_abi_version_t)load_sym(lib, "dagger_abi_version");
    fn_init_t f_init = (fn_init_t)load_sym(lib, "dagger_init");
    fn_fips_status_t f_fips_status = (fn_fips_status_t)load_sym(lib, "dagger_fips_status");
    fn_client_open_t f_client_open = (fn_client_open_t)load_sym(lib, "dagger_client_open");
    fn_client_close_t f_client_close = (fn_client_close_t)load_sym(lib, "dagger_client_close");
    fn_client_set_secret_t f_set_secret = (fn_client_set_secret_t)load_sym(lib, "dagger_client_set_secret");
    fn_handle_release_t f_handle_release = (fn_handle_release_t)load_sym(lib, "dagger_handle_release");
    fn_qb_new_t f_qb_new = (fn_qb_new_t)load_sym(lib, "dagger_query_builder_new");
    fn_qb_select_t f_qb_select = (fn_qb_select_t)load_sym(lib, "dagger_query_builder_select");
    fn_qb_arg_str_t f_qb_arg_str = (fn_qb_arg_str_t)load_sym(lib, "dagger_query_builder_arg_str");
    fn_qb_build_t f_qb_build = (fn_qb_build_t)load_sym(lib, "dagger_query_builder_build");
    fn_qb_free_t f_qb_free = (fn_qb_free_t)load_sym(lib, "dagger_query_builder_free");
    fn_ct_new_t f_ct_new = (fn_ct_new_t)load_sym(lib, "dagger_cancel_token_new");
    fn_ct_cancel_t f_ct_cancel = (fn_ct_cancel_t)load_sym(lib, "dagger_cancel_token_cancel");
    fn_ct_free_t f_ct_free = (fn_ct_free_t)load_sym(lib, "dagger_cancel_token_free");
    fn_scope_boot_t f_scope_boot = (fn_scope_boot_t)load_sym(lib, "dagger_scope_boot");
    fn_scope_status_t f_scope_status = (fn_scope_status_t)load_sym(lib, "dagger_scope_status");
    fn_scope_shutdown_t f_scope_shutdown = (fn_scope_shutdown_t)load_sym(lib, "dagger_scope_shutdown");
    fn_scope_free_t f_scope_free = (fn_scope_free_t)load_sym(lib, "dagger_scope_free");
    fn_bytes_free_t f_bytes_free = (fn_bytes_free_t)load_sym(lib, "dagger_bytes_free");
    fn_error_free_t f_error_free = (fn_error_free_t)load_sym(lib, "dagger_error_free");

    dagger_error_t *err = NULL;
    dagger_init_options_t init_opts;
    memset(&init_opts, 0, sizeof(init_opts));
    init_opts.struct_size = sizeof(init_opts);
    init_opts.crypto_profile = DAGGER_CRYPTO_CNSA2_STRICT;
#ifdef CKX_BENCH_FIPS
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
    if (f_init(&init_opts, &err) != 0) {
        fprintf(stderr, "cabi_bench: dagger_init failed\n");
        if (err) f_error_free(err);
        dlclose(lib);
        return 1;
    }

    uint64_t *samples = (uint64_t *)calloc(n_samples, sizeof(uint64_t));
    if (!samples) {
        dlclose(lib);
        return 1;
    }

    printf("[\n");

    /* 1. abi_version */
    for (size_t i = 0; i < warmup + n_samples; i++) {
        uint64_t t0 = now_ns();
        volatile uint32_t v = f_abi_version();
        (void)v;
        uint64_t t1 = now_ns();
        if (i >= warmup) {
            samples[i - warmup] = t1 - t0;
        }
    }
    print_stats(backend, "abi_version", samples, n_samples, 1);

    /* 2. fips_status */
    for (size_t i = 0; i < warmup + n_samples; i++) {
        dagger_fips_info_t info;
        memset(&info, 0, sizeof(info));
        uint64_t t0 = now_ns();
        (void)f_fips_status(&info, &err);
        uint64_t t1 = now_ns();
        if (err) {
            f_error_free(err);
            err = NULL;
        }
        if (i >= warmup) {
            samples[i - warmup] = t1 - t0;
        }
    }
    print_stats(backend, "fips_status", samples, n_samples, 0);

    /* 3. query_builder_roundtrip */
    for (size_t i = 0; i < warmup + n_samples; i++) {
        uint64_t t0 = now_ns();
        dagger_query_builder_t *qb = NULL;
        if (f_qb_new(&qb, &err) == DAGGER_OK && qb) {
            (void)f_qb_select(qb, "container", &err);
            (void)f_qb_arg_str(qb, "platform", "linux/arm64", &err);
            dagger_bytes_t out = {NULL, 0};
            if (f_qb_build(qb, &out, &err) == DAGGER_OK) {
                f_bytes_free(&out);
            }
            f_qb_free(qb);
        }
        uint64_t t1 = now_ns();
        if (err) {
            f_error_free(err);
            err = NULL;
        }
        if (i >= warmup) {
            samples[i - warmup] = t1 - t0;
        }
    }
    print_stats(backend, "query_builder_roundtrip", samples, n_samples, 0);

    /* 4. cancel_token_lifecycle */
    for (size_t i = 0; i < warmup + n_samples; i++) {
        uint64_t t0 = now_ns();
        dagger_cancel_token_t *ct = NULL;
        if (f_ct_new(&ct, &err) == DAGGER_OK && ct) {
            f_ct_cancel(ct);
            f_ct_free(ct);
        }
        uint64_t t1 = now_ns();
        if (err) {
            f_error_free(err);
            err = NULL;
        }
        if (i >= warmup) {
            samples[i - warmup] = t1 - t0;
        }
    }
    print_stats(backend, "cancel_token_lifecycle", samples, n_samples, 0);

    /* 5. scope_boot_status_shutdown */
    for (size_t i = 0; i < warmup + n_samples; i++) {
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
        if (f_scope_boot(&sopts, &sc, &boot_rcpt, &err) == DAGGER_OK && sc) {
            dagger_scope_status_t st;
            memset(&st, 0, sizeof(st));
            (void)f_scope_status(sc, &st, &err);
            dagger_bytes_t end_rcpt = {NULL, 0};
            (void)f_scope_shutdown(sc, &sh, &end_rcpt, &err);
            f_bytes_free(&end_rcpt);
            f_bytes_free(&boot_rcpt);
            f_scope_free(sc);
        }
        uint64_t t1 = now_ns();
        if (err) {
            f_error_free(err);
            err = NULL;
        }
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
    if (f_client_open(&copts, &client, &err) == DAGGER_OK && client) {
        const uint8_t secret_data[] = "benchmark-secret-payload-32bytes";
        for (size_t i = 0; i < warmup + n_samples; i++) {
            dagger_secret_options_t sec;
            memset(&sec, 0, sizeof(sec));
            sec.struct_size = sizeof(sec);
            sec.provider_uri = "vault://secret/bench";
            sec.cache_key = "bench-sec-1";
            sec.plaintext = secret_data;
            sec.plaintext_len = sizeof(secret_data) - 1;

            uint64_t t0 = now_ns();
            dagger_handle_t *h = NULL;
            if (f_set_secret(client, &sec, &h, &err) == DAGGER_OK && h) {
                f_handle_release(h);
            }
            uint64_t t1 = now_ns();
            if (err) {
                f_error_free(err);
                err = NULL;
            }
            if (i >= warmup) {
                samples[i - warmup] = t1 - t0;
            }
        }
        print_stats(backend, "secret_set_release", samples, n_samples, 0);
        f_client_close(client);
    } else if (err) {
        f_error_free(err);
        err = NULL;
    }

    printf("\n]\n");
    free(samples);
    dlclose(lib);
    return 0;
}
