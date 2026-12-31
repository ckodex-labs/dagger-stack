#define _POSIX_C_SOURCE 200809L

#include "dagger.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static bool bytes_contains(const uint8_t *data, size_t len, const char *needle) {
    if (!data || !needle) {
        return false;
    }
    size_t nlen = strlen(needle);
    if (nlen == 0U || nlen > len) {
        return false;
    }
    for (size_t i = 0U; i + nlen <= len; ++i) {
        if (memcmp(data + i, needle, nlen) == 0) {
            return true;
        }
    }
    return false;
}

static bool bytes_contains_ci(const uint8_t *data, size_t len, const char *needle) {
    if (!data || !needle) {
        return false;
    }
    size_t nlen = strlen(needle);
    if (nlen == 0U || nlen > len) {
        return false;
    }
    for (size_t i = 0U; i + nlen <= len; ++i) {
        bool matched = true;
        for (size_t j = 0U; j < nlen; ++j) {
            if (tolower((unsigned char)data[i + j]) != tolower((unsigned char)needle[j])) {
                matched = false;
                break;
            }
        }
        if (matched) {
            return true;
        }
    }
    return false;
}

static void clear_err(dagger_error_t **errp) {
    if (errp && *errp) {
        dagger_error_free(*errp);
        *errp = NULL;
    }
}

typedef struct loopback_srv {
    int listen_fd;
    uint16_t port;
    atomic_bool stop;
    atomic_bool saw_traceparent;
    atomic_bool saw_lease_id;
    atomic_bool saw_lease_token;
    pthread_t thread;
} loopback_srv_t;

static void *loopback_srv_run(void *arg) {
    loopback_srv_t *srv = (loopback_srv_t *)arg;
    static const char body[] = "{\"data\":{\"status\":\"loopback-ok\"}}";
    char resp[512];
    int resp_len = snprintf(
        resp,
        sizeof(resp),
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n"
        "\r\n"
        "%s",
        sizeof(body) - 1U,
        body
    );
    if (resp_len <= 0 || (size_t)resp_len >= sizeof(resp)) {
        return NULL;
    }
    while (!atomic_load(&srv->stop)) {
        struct pollfd pfd = {srv->listen_fd, POLLIN, 0};
        int rc = poll(&pfd, 1, 20);
        if (rc <= 0 || (pfd.revents & POLLIN) == 0) {
            continue;
        }
        int conn = accept(srv->listen_fd, NULL, NULL);
        if (conn < 0) {
            continue;
        }
        char buf[32768];
        size_t total = 0U;
        while (total + 1U < sizeof(buf)) {
            ssize_t n = recv(conn, buf + total, sizeof(buf) - 1U - total, 0);
            if (n <= 0) break;
            total += (size_t)n;
            buf[total] = '\0';
            if (bytes_contains((const uint8_t *)buf, total, "\r\n\r\n")) break;
        }
        if (total > 0U) {
            const uint8_t *ubuf = (const uint8_t *)buf;
            if (bytes_contains_ci(ubuf, total, "traceparent:")) atomic_store(&srv->saw_traceparent, true);
            if (bytes_contains_ci(ubuf, total, "x-ckx-lease-id:")) atomic_store(&srv->saw_lease_id, true);
            if (bytes_contains_ci(ubuf, total, "x-ckx-lease-token:")) atomic_store(&srv->saw_lease_token, true);
        }
        (void)send(conn, resp, (size_t)resp_len, 0);
        close(conn);
    }
    return NULL;
}

static bool loopback_srv_start(loopback_srv_t *srv) {
    memset(srv, 0, sizeof(*srv));
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return false;
    }
    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = 0;
    addr.sin_addr.s_addr = htonl(0x7f000001U);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(fd, 8) != 0) {
        close(fd);
        return false;
    }
    socklen_t alen = sizeof(addr);
    if (getsockname(fd, (struct sockaddr *)&addr, &alen) != 0) {
        close(fd);
        return false;
    }
    srv->listen_fd = fd;
    srv->port = ntohs(addr.sin_port);
    atomic_store(&srv->stop, false);
    if (pthread_create(&srv->thread, NULL, loopback_srv_run, srv) != 0) {
        close(fd);
        return false;
    }
    return true;
}

static void loopback_srv_stop(loopback_srv_t *srv) {
    atomic_store(&srv->stop, true);
    pthread_join(srv->thread, NULL);
    close(srv->listen_fd);
}

static int g_passed = 0;
static int g_failed = 0;

#define ASSERT_TRUE(cond, label)                                                     \
    do {                                                                             \
        if (cond) {                                                                  \
            g_passed++;                                                              \
        } else {                                                                     \
            fprintf(stderr, "FAIL: %s (line %d)\n", (label), __LINE__);              \
            g_failed++;                                                              \
        }                                                                            \
    } while (0)

typedef struct async_ctx {
    bool completed;
    bool logged;
    dagger_status_t status;
} async_ctx_t;

static void on_eval_done(
    void *userdata,
    dagger_status_t status,
    dagger_bytes_t result,
    dagger_error_t *err
) {
    (void)result;
    (void)err;
    async_ctx_t *ctx = (async_ctx_t *)userdata;
    ctx->completed = true;
    ctx->status = status;
}

static void on_eval_log(void *userdata, const uint8_t *line, size_t line_len) {
    async_ctx_t *ctx = (async_ctx_t *)userdata;
    if (line && line_len > 0U) {
        ctx->logged = true;
    }
}

int main(void) {
    dagger_error_t *err = NULL;

    /* 1. ABI version check */
    ASSERT_TRUE(dagger_abi_version() == ((1U << 16U) | (2U << 8U) | 0U), "abi version 1.2.0");

    /* 2. Negative: bad struct_size and unknown flags */
    dagger_init_options_t bad_init = {0};
    bad_init.struct_size = sizeof(bad_init) - 1U;
    bad_init.crypto_profile = DAGGER_CRYPTO_CNSA2_STRICT;
    ASSERT_TRUE(dagger_init(&bad_init, &err) == DAGGER_ERR_STRUCT_SIZE, "reject bad struct_size");
    clear_err(&err);

    bad_init.struct_size = sizeof(bad_init);
    bad_init.flags = 0x1U;
    ASSERT_TRUE(dagger_init(&bad_init, &err) == DAGGER_ERR_UNKNOWN_FLAGS, "reject unknown flags");
    clear_err(&err);

    /* 3. Negative: invalid crypto profile (simulating forbidden 256-bit ECC profile) */
    bad_init.flags = 0U;
    bad_init.crypto_profile = (dagger_crypto_profile_t)99;
    ASSERT_TRUE(
        dagger_init(&bad_init, &err) == DAGGER_ERR_CRYPTO_POLICY_VIOLATION,
        "reject non-CNSA2 crypto profile"
    );
    clear_err(&err);

    /* 4. Negative: FIPS POST failure must fail closed */
    dagger_init_options_t fail_post = {0};
    fail_post.struct_size = sizeof(fail_post);
    fail_post.crypto_profile = DAGGER_CRYPTO_CNSA2_STRICT;
    fail_post.require_fips_post = true;
    fail_post.simulate_post_failure = true;
    ASSERT_TRUE(dagger_init(&fail_post, &err) == DAGGER_ERR_FIPS_POST_FAILED, "fail closed on FIPS POST failure");
    clear_err(&err);

    /* 5. Positive: strict CNSA 2.0 init + extensible zero-tail struct_size + truthful fips_status */
    struct {
        dagger_init_options_t base;
        uint64_t future_field;
    } init_v2;
    memset(&init_v2, 0, sizeof(init_v2));
    init_v2.base.struct_size = sizeof(init_v2);
    init_v2.base.crypto_profile = DAGGER_CRYPTO_CNSA2_STRICT;
    ASSERT_TRUE(dagger_init(&init_v2.base, &err) == DAGGER_OK, "extensible zero-tail init accepted");
    clear_err(&err);

    init_v2.future_field = 1U;
    ASSERT_TRUE(dagger_init(&init_v2.base, &err) == DAGGER_ERR_STRUCT_SIZE, "extensible nonzero-tail init rejected");
    clear_err(&err);

    dagger_init_options_t good_init = {0};
    good_init.struct_size = sizeof(good_init);
    good_init.crypto_profile = DAGGER_CRYPTO_CNSA2_STRICT;
    good_init.require_fips_post = false;
    ASSERT_TRUE(dagger_init(&good_init, &err) == DAGGER_OK, "strict CNSA 2.0 init succeeds");
    clear_err(&err);

    dagger_fips_info_t fips_info = {0};
    ASSERT_TRUE(dagger_fips_status(&fips_info, &err) == DAGGER_OK, "fips status succeeds");
    ASSERT_TRUE(fips_info.module_name != NULL && fips_info.module_name[0] != '\0', "fips module name non-empty");
    if (fips_info.post_verified) {
        ASSERT_TRUE(fips_info.fips_version > 0U, "live fips version > 0");
    } else {
        ASSERT_TRUE(fips_info.fips_version == 0U, "non-FIPS debug fips_version == 0");
    }
    clear_err(&err);

    /* 6. Negative: plaintext tcp:// transport forbidden */
    dagger_client_options_t copts = {0};
    copts.struct_size = sizeof(copts);
    copts.engine_uri = "tcp://10.0.0.5:1234";
    dagger_client_t *client = NULL;
    ASSERT_TRUE(
        dagger_client_open(&copts, &client, &err) == DAGGER_ERR_CRYPTO_POLICY_VIOLATION,
        "reject plaintext tcp:// engine URI"
    );
    clear_err(&err);

    /* 7. Negative tls:// missing ca_path fails closed; Positive loopback HTTP client open + poll_fd */
    copts.engine_uri = "tls://127.0.0.1:9?ca_path=/nonexistent/ckx-ca.pem";
    ASSERT_TRUE(dagger_client_open(&copts, &client, &err) == DAGGER_OK, "open mTLS client");
    ASSERT_TRUE(client != NULL && dagger_client_poll_fd(client) >= 0, "valid poll_fd");
    clear_err(&err);
    dagger_bytes_t fail_resp = {0};
    ASSERT_TRUE(
        dagger_execute_graphql(client, "{version}", 9U, NULL, &fail_resp, &err) == DAGGER_ERR_IO,
        "tls:// missing ca_path fails closed"
    );
    clear_err(&err);
    dagger_client_close(client);
    client = NULL;

    loopback_srv_t srv;
    bool srv_ok = loopback_srv_start(&srv);
    ASSERT_TRUE(srv_ok, "start loopback http server");
    if (!srv_ok) {
        printf("cabi-harness: %d passed, %d failed\n", g_passed, g_failed);
        return 1;
    }
    char http_uri[128];
    snprintf(http_uri, sizeof(http_uri), "http://127.0.0.1:%u/query", (unsigned)srv.port);
    copts.engine_uri = http_uri;
    ASSERT_TRUE(dagger_client_open(&copts, &client, &err) == DAGGER_OK, "open loopback http client");
    ASSERT_TRUE(client != NULL && dagger_client_poll_fd(client) >= 0, "valid poll_fd on loopback client");
    clear_err(&err);

    /* 8. Secret validation: reject bare name, reject > 128000 bytes, accept vault:// */
    dagger_handle_t *sec_handle = NULL;
    dagger_secret_options_t sopts = {0};
    sopts.struct_size = sizeof(sopts);
    sopts.provider_uri = "env:LEGACY_SHORTHAND";
    ASSERT_TRUE(
        dagger_client_set_secret(client, &sopts, &sec_handle, &err) == DAGGER_ERR_SECRET_URI_INVALID,
        "reject legacy env: shorthand"
    );
    clear_err(&err);

    static const uint8_t oversized_byte = 0x41U;
    sopts.provider_uri = "vault://secret/ci/release.token";
    sopts.plaintext = &oversized_byte;
    sopts.plaintext_len = DAGGER_SECRET_MAX_BYTES + 1U;
    ASSERT_TRUE(
        dagger_client_set_secret(client, &sopts, &sec_handle, &err) == DAGGER_ERR_SECRET_TOO_LARGE,
        "reject secret > 128000 bytes"
    );
    clear_err(&err);

    static const uint8_t secret_val[] = "ephemeral-secret";
    sopts.plaintext = secret_val;
    sopts.plaintext_len = sizeof(secret_val) - 1U;
    ASSERT_TRUE(
        dagger_client_set_secret(client, &sopts, &sec_handle, &err) == DAGGER_OK,
        "accept valid vault:// secret"
    );
    dagger_handle_release(sec_handle);
    clear_err(&err);

    /* 9. Query builder + sync + cancellation */
    dagger_query_builder_t *qb = NULL;
    ASSERT_TRUE(dagger_query_builder_new(&qb, &err) == DAGGER_OK, "query builder new");
    ASSERT_TRUE(dagger_query_builder_select(qb, "container", &err) == DAGGER_OK, "select container");
    ASSERT_TRUE(dagger_query_builder_select(qb, "from", &err) == DAGGER_OK, "select from");
    ASSERT_TRUE(
        dagger_query_builder_arg_str(qb, "address", "registry.internal.corp/rust@sha256:abcd", &err) == DAGGER_OK,
        "arg address"
    );
    dagger_bytes_t gql = {0};
    ASSERT_TRUE(dagger_query_builder_build(qb, &gql, &err) == DAGGER_OK, "build graphql");
    dagger_query_builder_free(qb);

    dagger_cancel_token_t *tok = NULL;
    ASSERT_TRUE(dagger_cancel_token_new(&tok, &err) == DAGGER_OK, "cancel token new");

    dagger_bytes_t resp = {0};
    ASSERT_TRUE(
        dagger_execute_graphql(client, (const char *)gql.data, gql.len, tok, &resp, &err) == DAGGER_OK,
        "sync graphql execute"
    );
    dagger_bytes_free(&resp);

    dagger_cancel_token_cancel(tok);
    ASSERT_TRUE(
        dagger_execute_graphql(client, (const char *)gql.data, gql.len, tok, &resp, &err) == DAGGER_ERR_CANCELLED,
        "cancelled graphql fails closed"
    );
    clear_err(&err);
    dagger_cancel_token_free(tok);

    /* 10. Async eval + poll_fd + drain_events */
    async_ctx_t actx = {0};
    ASSERT_TRUE(
        dagger_eval_async(client, (const char *)gql.data, gql.len, NULL, on_eval_done, on_eval_log, &actx, &err) == DAGGER_OK,
        "async eval"
    );
    ASSERT_TRUE(actx.completed && actx.logged && actx.status == DAGGER_OK, "async callbacks invoked");

    struct pollfd pfd = {dagger_client_poll_fd(client), POLLIN, 0};
    ASSERT_TRUE(poll(&pfd, 1, 100) == 1 && (pfd.revents & POLLIN) != 0, "poll_fd readable");

    dagger_event_t events[4] = {0};
    size_t count = 0U;
    ASSERT_TRUE(dagger_client_drain_events(client, events, 4U, &count, &err) == DAGGER_OK, "drain events");
    ASSERT_TRUE(count == 1U && events[0].status == DAGGER_OK, "drained 1 event");
    dagger_bytes_free(&events[0].payload);

    /* 10b. LIBDAGGER_1.2: dagger_eval_submit + dagger_client_wait_handle */
    ASSERT_TRUE(dagger_client_wait_handle(NULL) == NULL, "wait_handle NULL client returns NULL");
    ASSERT_TRUE(dagger_client_wait_handle(client) == NULL, "wait_handle POSIX returns NULL");
    uint64_t submit_req_id = 0U;
    ASSERT_TRUE(
        dagger_eval_submit(client, (const char *)gql.data, gql.len, NULL, &submit_req_id, &err) == DAGGER_OK,
        "eval_submit ok"
    );
    ASSERT_TRUE(submit_req_id > 0U, "eval_submit returned request_id > 0");
    struct pollfd spfd = {dagger_client_poll_fd(client), POLLIN, 0};
    ASSERT_TRUE(poll(&spfd, 1, 2000) == 1 && (spfd.revents & POLLIN) != 0, "eval_submit wakes poll_fd");
    count = 0U;
    ASSERT_TRUE(dagger_client_drain_events(client, events, 4U, &count, &err) == DAGGER_OK, "drain eval_submit event");
    ASSERT_TRUE(count == 1U && events[0].request_id == submit_req_id && events[0].status == DAGGER_OK, "eval_submit event matched");
    dagger_bytes_free(&events[0].payload);

    /* 10c. D-11: Mixed multi-event FIFO queue (2x eval_submit + 1x eval_async before drain) */
    uint64_t fifo_id1 = 0U;
    uint64_t fifo_id2 = 0U;
    async_ctx_t fifo_ctx = {0};
    ASSERT_TRUE(
        dagger_eval_submit(client, (const char *)gql.data, gql.len, NULL, &fifo_id1, &err) == DAGGER_OK,
        "fifo submit 1 ok"
    );
    ASSERT_TRUE(
        dagger_eval_submit(client, (const char *)gql.data, gql.len, NULL, &fifo_id2, &err) == DAGGER_OK,
        "fifo submit 2 ok"
    );
    ASSERT_TRUE(fifo_id2 > fifo_id1, "fifo submit ids strictly monotonic");
    ASSERT_TRUE(
        dagger_eval_async(client, (const char *)gql.data, gql.len, NULL, on_eval_done, on_eval_log, &fifo_ctx, &err) == DAGGER_OK,
        "fifo async 3 ok"
    );
    ASSERT_TRUE(fifo_ctx.completed && fifo_ctx.logged && fifo_ctx.status == DAGGER_OK, "fifo async 3 callbacks invoked");

    struct pollfd fpfd = {dagger_client_poll_fd(client), POLLIN, 0};
    ASSERT_TRUE(poll(&fpfd, 1, 2000) == 1 && (fpfd.revents & POLLIN) != 0, "fifo poll_fd readable before drain");

    dagger_event_t fifo_events[4] = {0};
    size_t fifo_total = 0U;
    bool seen_id1 = false;
    bool seen_id2 = false;
    bool seen_async = false;
    for (int round = 0; round < 10 && fifo_total < 3U; ++round) {
        if (round > 0 && poll(&fpfd, 1, 2000) != 1) {
            break;
        }
        count = 0U;
        ASSERT_TRUE(dagger_client_drain_events(client, fifo_events, 4U, &count, &err) == DAGGER_OK, "fifo drain events");
        for (size_t i = 0U; i < count; ++i) {
            ASSERT_TRUE(fifo_events[i].status == DAGGER_OK, "fifo event status DAGGER_OK");
            if (fifo_events[i].request_id == fifo_id1) {
                seen_id1 = true;
            } else if (fifo_events[i].request_id == fifo_id2) {
                seen_id2 = true;
            } else if (fifo_events[i].request_id > fifo_id2) {
                seen_async = true;
            }
            dagger_bytes_free(&fifo_events[i].payload);
        }
        fifo_total += count;
    }
    ASSERT_TRUE(fifo_total == 3U, "fifo drained exact count 3");
    ASSERT_TRUE(seen_id1 && seen_id2 && seen_async, "fifo delivered both submit events and async event");

    struct pollfd idle_pfd = {dagger_client_poll_fd(client), POLLIN, 0};
    ASSERT_TRUE(poll(&idle_pfd, 1, 0) == 0, "fifo poll_fd idle after full drain");
    dagger_bytes_free(&gql);

    /* 11. Offline SLSA L3 / @sha256: verification */
    dagger_verify_options_t vopts = {0};
    vopts.struct_size = sizeof(vopts);
    vopts.artifact_digest_ref = "registry.internal.corp/dagger/engine:v1.0.0";
    vopts.bundle_path = "specs/conformance/airgap-fixtures/signed-bundle-mldsa87.json";
    vopts.trusted_root_path = "specs/conformance/airgap-fixtures/trusted-root.json";
    vopts.require_offline = true;
    ASSERT_TRUE(
        dagger_verify_artifact(client, &vopts, &err) == DAGGER_ERR_SLSA_UNVERIFIED,
        "reject mutable tag without @sha256:"
    );
    clear_err(&err);

    /* Resolve fixture path relative to either repo root or cabi-harness cwd */
    const char *bundle_fix = access("../airgap-fixtures/signed-bundle-mldsa87.json", R_OK) == 0
        ? "../airgap-fixtures/signed-bundle-mldsa87.json"
        : "specs/conformance/airgap-fixtures/signed-bundle-mldsa87.json";
    const char *root_fix = access("../airgap-fixtures/trusted-root.json", R_OK) == 0
        ? "../airgap-fixtures/trusted-root.json"
        : "specs/conformance/airgap-fixtures/trusted-root.json";

    const char *valid_digest = "registry.internal.corp/dagger/engine@sha256:64e8673bad6ae20eea413f1ad5a19f4c048c2e99942afbe87fa27591b227deb6";
    vopts.artifact_digest_ref = valid_digest;
    vopts.bundle_path = "/nonexistent/bundle.json";
    vopts.trusted_root_path = root_fix;
    ASSERT_TRUE(
        dagger_verify_artifact(client, &vopts, &err) == DAGGER_ERR_SLSA_UNVERIFIED,
        "reject missing bundle_path"
    );
    clear_err(&err);

    vopts.bundle_path = bundle_fix;
    vopts.trusted_root_path = "/nonexistent/trusted-root.json";
    ASSERT_TRUE(
        dagger_verify_artifact(client, &vopts, &err) == DAGGER_ERR_SLSA_UNVERIFIED,
        "reject missing trusted_root_path"
    );
    clear_err(&err);

    vopts.bundle_path = bundle_fix;
    vopts.trusted_root_path = root_fix;
    vopts.artifact_digest_ref = "registry.internal.corp/dagger/engine@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    ASSERT_TRUE(
        dagger_verify_artifact(client, &vopts, &err) == DAGGER_ERR_SLSA_UNVERIFIED,
        "reject digest mismatch against signed bundle"
    );
    clear_err(&err);

    vopts.artifact_digest_ref = valid_digest;
    ASSERT_TRUE(dagger_verify_artifact(client, &vopts, &err) == DAGGER_OK, "accept signed ML-DSA-87 offline verify");
    clear_err(&err);

    /* 12. LIBDAGGER_1.1: Leased Scope conformance (I1-I12) */
    dagger_scope_options_t sopts_l = {0};
    sopts_l.struct_size = sizeof(sopts_l);
    sopts_l.lease_id = "cabi-root";
    sopts_l.scope_urn = "urn:ckx:scope:cabi-harness";
    sopts_l.deadline_ms = 10000U;
    sopts_l.evidence_deadline_ms = 500U;
    sopts_l.heartbeat_interval_ms = 500U;
    sopts_l.budget_wall_ms = 10000U;
    sopts_l.budget_output_bytes = 4096U;
    sopts_l.budget_steps = 10U;
    sopts_l.budget_checkpoints = 4U;
    sopts_l.budget_branches = 2U;
    sopts_l.allowed_pool = DAGGER_POOL_ISOLATED_PR_RO;
    sopts_l.last_shutdown_cause = DAGGER_CANCEL_CAUSE_NONE;
    sopts_l.allow_network = false;

    dagger_scope_t *bad_scope = NULL;
    dagger_bytes_t receipt = {0};

    sopts_l.struct_size = sizeof(sopts_l) - 1U;
    ASSERT_TRUE(
        dagger_scope_boot(&sopts_l, &bad_scope, &receipt, &err) == DAGGER_ERR_STRUCT_SIZE,
        "scope boot rejects bad struct_size"
    );
    clear_err(&err);
    sopts_l.struct_size = sizeof(sopts_l);
    sopts_l.flags = 1U;
    ASSERT_TRUE(
        dagger_scope_boot(&sopts_l, &bad_scope, &receipt, &err) == DAGGER_ERR_UNKNOWN_FLAGS,
        "scope boot rejects unknown flags"
    );
    clear_err(&err);
    sopts_l.flags = 0U;
    ASSERT_TRUE(
        dagger_scope_boot(NULL, &bad_scope, &receipt, &err) == DAGGER_ERR_INVALID_ARG,
        "scope boot rejects NULL opts"
    );
    clear_err(&err);

    /* I9: Quarantine boot without reset refused with init_failed receipt */
    sopts_l.last_shutdown_cause = DAGGER_CANCEL_CAUSE_QUARANTINE;
    ASSERT_TRUE(
        dagger_scope_boot(&sopts_l, &bad_scope, &receipt, &err) == DAGGER_ERR_SCOPE_QUARANTINED,
        "I9 quarantine boot without reset rejected"
    );
    ASSERT_TRUE(
        bytes_contains(receipt.data, receipt.len, "init_failed"),
        "I9 emits init_failed receipt"
    );
    dagger_bytes_free(&receipt);
    clear_err(&err);

    /* I9: Non-ML-DSA-87 reset rejected with crypto policy violation */
    sopts_l.reset_evidence_json = "{\"algorithm\":\"ML-DSA-44\",\"scope_urn\":\"urn:ckx:scope:cabi-harness\"}";
    ASSERT_TRUE(
        dagger_scope_boot(&sopts_l, &bad_scope, &receipt, &err) == DAGGER_ERR_CRYPTO_POLICY_VIOLATION,
        "I9 rejects non-ML-DSA-87 reset evidence"
    );
    dagger_bytes_free(&receipt);
    clear_err(&err);

    /* I10: Normal boot emits readiness receipt and reaches SERVING */
    sopts_l.last_shutdown_cause = DAGGER_CANCEL_CAUSE_NONE;
    sopts_l.reset_evidence_json = NULL;
    dagger_scope_t *root_scope = NULL;
    ASSERT_TRUE(
        dagger_scope_boot(&sopts_l, &root_scope, &receipt, &err) == DAGGER_OK && root_scope != NULL,
        "I10 scope boot succeeds"
    );
    ASSERT_TRUE(
        bytes_contains(receipt.data, receipt.len, "readiness"),
        "I10 emits readiness receipt"
    );
    dagger_bytes_free(&receipt);
    clear_err(&err);

    dagger_scope_status_t sst = {0};
    ASSERT_TRUE(dagger_scope_status(NULL, &sst, &err) == DAGGER_ERR_INVALID_ARG, "scope status rejects NULL scope");
    clear_err(&err);
    ASSERT_TRUE(dagger_scope_status(root_scope, NULL, &err) == DAGGER_ERR_INVALID_ARG, "scope status rejects NULL out");
    clear_err(&err);
    ASSERT_TRUE(dagger_scope_status(root_scope, &sst, &err) == DAGGER_OK && sst.phase == DAGGER_SCOPE_PHASE_SERVING, "scope phase is SERVING");

    /* I1: Pool escalation rejected; derive struct_size/flags/NULL edge checks */
    dagger_scope_derive_options_t dopts = {0};
    dopts.struct_size = sizeof(dopts) - 1U;
    dopts.child_lease_id = "cabi-child-1";
    dopts.child_scope_urn = "urn:ckx:scope:cabi-child-1";
    dopts.deadline_ms = 5000U;
    dopts.evidence_deadline_ms = 250U;
    dopts.budget_wall_ms = 5000U;
    dopts.budget_output_bytes = 2048U;
    dopts.budget_steps = 6U;
    dopts.budget_checkpoints = 2U;
    dopts.budget_branches = 1U;
    dopts.allowed_pool = DAGGER_POOL_PROTECTED_RW;
    dopts.allow_network = false;
    dagger_scope_t *child_scope = NULL;
    ASSERT_TRUE(
        dagger_scope_derive(root_scope, &dopts, &child_scope, &err) == DAGGER_ERR_STRUCT_SIZE,
        "scope derive rejects bad struct_size"
    );
    clear_err(&err);
    dopts.struct_size = sizeof(dopts);
    dopts.flags = 1U;
    ASSERT_TRUE(
        dagger_scope_derive(root_scope, &dopts, &child_scope, &err) == DAGGER_ERR_UNKNOWN_FLAGS,
        "scope derive rejects unknown flags"
    );
    clear_err(&err);
    dopts.flags = 0U;
    ASSERT_TRUE(
        dagger_scope_derive(NULL, &dopts, &child_scope, &err) == DAGGER_ERR_INVALID_ARG,
        "scope derive rejects NULL parent"
    );
    clear_err(&err);
    ASSERT_TRUE(
        dagger_scope_derive(root_scope, NULL, &child_scope, &err) == DAGGER_ERR_INVALID_ARG,
        "scope derive rejects NULL opts"
    );
    clear_err(&err);
    ASSERT_TRUE(
        dagger_scope_derive(root_scope, &dopts, &child_scope, &err) == DAGGER_ERR_SCOPE_AUTHORITY_VIOLATION,
        "I1 rejects pool escalation"
    );
    clear_err(&err);

    /* I2: Deadline extension rejected */
    dopts.allowed_pool = DAGGER_POOL_ISOLATED_PR_RO;
    dopts.deadline_ms = 20000U;
    ASSERT_TRUE(
        dagger_scope_derive(root_scope, &dopts, &child_scope, &err) == DAGGER_ERR_SCOPE_AUTHORITY_VIOLATION,
        "I2 rejects deadline extension"
    );
    clear_err(&err);

    /* I3: Valid carve succeeds; overdraw rejected */
    dopts.deadline_ms = 5000U;
    ASSERT_TRUE(
        dagger_scope_derive(root_scope, &dopts, &child_scope, &err) == DAGGER_OK && child_scope != NULL,
        "I3 valid child derive succeeds"
    );
    dagger_scope_t *child_over = NULL;
    dopts.child_lease_id = "cabi-child-over";
    dopts.child_scope_urn = "urn:ckx:scope:cabi-child-over";
    ASSERT_TRUE(
        dagger_scope_derive(root_scope, &dopts, &child_over, &err) == DAGGER_ERR_SCOPE_BUDGET_EXHAUSTED,
        "I3 rejects budget overdraw"
    );
    clear_err(&err);

    /* Wire header propagation across loopback HTTP */
    dagger_bytes_t scoped_resp = {0};
    dagger_bytes_t cancel_rcpt = {0};
    ASSERT_TRUE(
        dagger_execute_graphql_scoped(NULL, child_scope, "{version}", 9U, &scoped_resp, &cancel_rcpt, &err) == DAGGER_ERR_INVALID_ARG,
        "scoped execute rejects NULL client"
    );
    clear_err(&err);
    ASSERT_TRUE(
        dagger_execute_graphql_scoped(client, NULL, "{version}", 9U, &scoped_resp, &cancel_rcpt, &err) == DAGGER_ERR_INVALID_ARG,
        "scoped execute rejects NULL scope"
    );
    clear_err(&err);
    atomic_store(&srv.saw_traceparent, false);
    atomic_store(&srv.saw_lease_id, false);
    atomic_store(&srv.saw_lease_token, false);
    ASSERT_TRUE(
        dagger_execute_graphql_scoped(client, child_scope, "{version}", 9U, &scoped_resp, &cancel_rcpt, &err) == DAGGER_OK,
        "scoped graphql execute succeeds"
    );
    if (bytes_contains(scoped_resp.data, scoped_resp.len, "loopback-ok")) {
        ASSERT_TRUE(atomic_load(&srv.saw_traceparent), "scoped execute sent traceparent header");
        ASSERT_TRUE(atomic_load(&srv.saw_lease_id), "scoped execute sent x-ckx-lease-id header");
        ASSERT_TRUE(atomic_load(&srv.saw_lease_token), "scoped execute sent x-ckx-lease-token header");
    }
    dagger_bytes_free(&scoped_resp);
    dagger_bytes_free(&cancel_rcpt);
    clear_err(&err);

    /* I5: 3 missed heartbeats do not cancel; 4th missed cancels */
    ASSERT_TRUE(dagger_scope_heartbeat(NULL, false, false, &err) == DAGGER_ERR_INVALID_ARG, "heartbeat rejects NULL scope");
    clear_err(&err);
    ASSERT_TRUE(dagger_scope_heartbeat(child_scope, false, false, &err) == DAGGER_OK, "hb miss 1");
    ASSERT_TRUE(dagger_scope_heartbeat(child_scope, false, false, &err) == DAGGER_OK, "hb miss 2");
    ASSERT_TRUE(dagger_scope_heartbeat(child_scope, false, false, &err) == DAGGER_OK, "hb miss 3");
    ASSERT_TRUE(dagger_scope_status(child_scope, &sst, &err) == DAGGER_OK && !sst.cancelled, "I5 3 misses not yet cancelled");
    ASSERT_TRUE(dagger_scope_heartbeat(child_scope, false, false, &err) == DAGGER_OK, "hb miss 4");
    ASSERT_TRUE(dagger_scope_status(child_scope, &sst, &err) == DAGGER_OK && sst.cancelled, "I5 4th miss cancels child");

    /* I6: Dual-cause Quarantine escalation */
    ASSERT_TRUE(dagger_scope_cancel(NULL, DAGGER_CANCEL_CAUSE_DEADLINE, DAGGER_CANCEL_LEVEL_SOFT, "t", &err) == DAGGER_ERR_INVALID_ARG, "cancel rejects NULL scope");
    clear_err(&err);
    ASSERT_TRUE(dagger_scope_cancel(root_scope, DAGGER_CANCEL_CAUSE_DEADLINE, DAGGER_CANCEL_LEVEL_SOFT, "t", &err) == DAGGER_OK, "cancel deadline");
    ASSERT_TRUE(dagger_scope_cancel(root_scope, DAGGER_CANCEL_CAUSE_QUARANTINE, DAGGER_CANCEL_LEVEL_HARD, "q", &err) == DAGGER_OK, "cancel quarantine");
    ASSERT_TRUE(dagger_scope_status(root_scope, &sst, &err) == DAGGER_OK, "status after dual cancel");
    ASSERT_TRUE(sst.first_cause == DAGGER_CANCEL_CAUSE_DEADLINE && sst.effective_cause == DAGGER_CANCEL_CAUSE_QUARANTINE, "I6 dual-cause escalation");

    /* I7-I8: Cancelled action returns DAGGER_ERR_CANCELLED and emits receipt */
    ASSERT_TRUE(
        dagger_execute_graphql_scoped(client, root_scope, "{version}", 9U, &scoped_resp, &cancel_rcpt, &err) == DAGGER_ERR_CANCELLED,
        "I8 cancelled scoped execute returns CANCELLED"
    );
    ASSERT_TRUE(
        bytes_contains(cancel_rcpt.data, cancel_rcpt.len, "cancelled_action"),
        "I8 emits cancelled_action receipt"
    );
    dagger_bytes_free(&cancel_rcpt);
    clear_err(&err);

    /* Four Truth Channels observability JSON export */
    dagger_bytes_t obs = {0};
    ASSERT_TRUE(dagger_scope_export_observability(NULL, &obs, &err) == DAGGER_ERR_INVALID_ARG, "observability rejects NULL scope");
    clear_err(&err);
    ASSERT_TRUE(dagger_scope_export_observability(root_scope, NULL, &err) == DAGGER_ERR_INVALID_ARG, "observability rejects NULL out");
    clear_err(&err);
    ASSERT_TRUE(dagger_scope_export_observability(root_scope, &obs, &err) == DAGGER_OK, "export observability");
    ASSERT_TRUE(
        bytes_contains(obs.data, obs.len, "telemetry") &&
        bytes_contains(obs.data, obs.len, "execution") &&
        bytes_contains(obs.data, obs.len, "decision") &&
        bytes_contains(obs.data, obs.len, "evidence"),
        "observability includes all 4 channels"
    );
    dagger_bytes_free(&obs);

    /* I12: Invalid shutdown plans, struct_size, flags, NULL ptrs, and sum overflow rejected */
    dagger_scope_shutdown_options_t sd = {0};
    sd.struct_size = sizeof(sd) - 1U;
    ASSERT_TRUE(
        dagger_scope_shutdown(root_scope, &sd, &receipt, &err) == DAGGER_ERR_STRUCT_SIZE,
        "scope shutdown rejects bad struct_size"
    );
    clear_err(&err);
    sd.struct_size = sizeof(sd);
    sd.flags = 1U;
    ASSERT_TRUE(
        dagger_scope_shutdown(root_scope, &sd, &receipt, &err) == DAGGER_ERR_UNKNOWN_FLAGS,
        "scope shutdown rejects unknown flags"
    );
    clear_err(&err);
    sd.flags = 0U;
    ASSERT_TRUE(
        dagger_scope_shutdown(NULL, &sd, &receipt, &err) == DAGGER_ERR_INVALID_ARG,
        "scope shutdown rejects NULL scope"
    );
    clear_err(&err);
    ASSERT_TRUE(
        dagger_scope_shutdown(root_scope, NULL, &receipt, &err) == DAGGER_ERR_INVALID_ARG,
        "scope shutdown rejects NULL opts"
    );
    clear_err(&err);

    sd.shutdown_deadline_ms = 1000U;
    sd.settle_ms = 500U;
    sd.finalize_ms = 0U;
    ASSERT_TRUE(
        dagger_scope_shutdown(root_scope, &sd, &receipt, &err) == DAGGER_ERR_SCOPE_AUTHORITY_VIOLATION,
        "I12 rejects zero finalize_ms"
    );
    clear_err(&err);

    sd.shutdown_deadline_ms = UINT64_MAX;
    sd.settle_ms = 10U;
    sd.cancel_ms = UINT64_MAX;
    sd.abort_ms = 5U;
    sd.finalize_ms = 1U;
    sd.release_ms = 0U;
    ASSERT_TRUE(
        dagger_scope_shutdown(root_scope, &sd, &receipt, &err) == DAGGER_ERR_SCOPE_AUTHORITY_VIOLATION,
        "I12 rejects shutdown plan sum overflow"
    );
    clear_err(&err);

    /* I11: Valid shutdown closes root and child, emits shutdown receipt */
    sd.shutdown_deadline_ms = 1000U;
    sd.settle_ms = 300U;
    sd.cancel_ms = 200U;
    sd.abort_ms = 200U;
    sd.finalize_ms = 200U;
    sd.release_ms = 100U;
    ASSERT_TRUE(dagger_scope_shutdown(root_scope, &sd, &receipt, &err) == DAGGER_OK, "I11 shutdown succeeds");
    ASSERT_TRUE(
        bytes_contains(receipt.data, receipt.len, "shutdown"),
        "I11 emits shutdown receipt"
    );
    dagger_bytes_free(&receipt);
    ASSERT_TRUE(dagger_scope_status(root_scope, &sst, &err) == DAGGER_OK && sst.phase == DAGGER_SCOPE_PHASE_CLOSED && sst.open_children == 0U, "I11 zero orphans after close");

    /* Double shutdown must remain safe (idempotent OK or draining error) with zero orphans */
    {
        int rc2 = dagger_scope_shutdown(root_scope, &sd, &receipt, &err);
        ASSERT_TRUE(rc2 == DAGGER_OK || rc2 == DAGGER_ERR_SCOPE_DRAINING, "double shutdown stays safe");
        dagger_bytes_free(&receipt);
        clear_err(&err);
    }
    ASSERT_TRUE(dagger_scope_status(root_scope, &sst, &err) == DAGGER_OK && sst.phase == DAGGER_SCOPE_PHASE_CLOSED && sst.open_children == 0U, "double shutdown keeps closed with zero orphans");

    /* I4: Derive after shutdown rejected */
    ASSERT_TRUE(
        dagger_scope_derive(root_scope, &dopts, &child_over, &err) == DAGGER_ERR_SCOPE_DRAINING,
        "I4 rejects derive after shutdown"
    );
    clear_err(&err);

    dagger_scope_free(NULL);
    dagger_scope_free(child_scope);
    dagger_scope_free(root_scope);

    dagger_client_close(client);
    loopback_srv_stop(&srv);

    printf("cabi-harness: %d passed, %d failed\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
