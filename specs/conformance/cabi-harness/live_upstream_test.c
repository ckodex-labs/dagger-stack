#define _POSIX_C_SOURCE 200809L

#include "dagger.h"

#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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
    const char *port = getenv("DAGGER_SESSION_PORT");
    const char *token = getenv("DAGGER_SESSION_TOKEN");
    ASSERT_TRUE(port != NULL && port[0] != '\0', "DAGGER_SESSION_PORT present");
    ASSERT_TRUE(token != NULL && token[0] != '\0', "DAGGER_SESSION_TOKEN present");
    if (!port || !token) {
        return 1;
    }

    dagger_error_t *err = NULL;
    dagger_init_options_t iopts = {0};
    iopts.struct_size = sizeof(iopts);
    iopts.crypto_profile = DAGGER_CRYPTO_CNSA2_STRICT;
    iopts.require_fips_post = false;
    ASSERT_TRUE(dagger_init(&iopts, &err) == DAGGER_OK, "dagger_init ok");
    dagger_error_free(err);

    char uri[256];
    snprintf(uri, sizeof(uri), "http://127.0.0.1:%s/query", port);

    dagger_client_options_t copts = {0};
    copts.struct_size = sizeof(copts);
    copts.engine_uri = uri;
    dagger_client_t *client = NULL;
    ASSERT_TRUE(dagger_client_open(&copts, &client, &err) == DAGGER_OK, "open live session client");
    dagger_error_free(err);

    /* 1. Live {version} query */
    const char *expected_ver = getenv("EXPECTED_DAGGER_VERSION");
    if (!expected_ver || expected_ver[0] == '\0') {
        expected_ver = "v1.0.0";
    }
    static const char q_ver[] = "{version}";
    dagger_bytes_t resp_ver = {0};
    ASSERT_TRUE(
        dagger_execute_graphql(client, q_ver, sizeof(q_ver) - 1U, NULL, &resp_ver, &err) == DAGGER_OK,
        "live {version} query"
    );
    ASSERT_TRUE(
        resp_ver.data != NULL && strstr((const char *)resp_ver.data, expected_ver) != NULL,
        "live engine reports expected Dagger v1.0.0 version"
    );
    dagger_bytes_free(&resp_ver);
    dagger_error_free(err);

    /* 2. Live {__schema{queryType{name}}} query */
    static const char q_schema[] = "{__schema{queryType{name}}}";
    dagger_bytes_t resp_schema = {0};
    ASSERT_TRUE(
        dagger_execute_graphql(client, q_schema, sizeof(q_schema) - 1U, NULL, &resp_schema, &err) == DAGGER_OK,
        "live schema queryType"
    );
    ASSERT_TRUE(
        resp_schema.data != NULL && strstr((const char *)resp_schema.data, "\"Query\"") != NULL,
        "live schema root type is Query"
    );
    dagger_bytes_free(&resp_schema);
    dagger_error_free(err);

    /* 3. Live Directory.withNewFile + File.contents sync AND async + poll_fd */
    static const char q_dir[] =
        "{directory{withNewFile(path:\"parity.txt\",contents:\"ckodex-v1-live-verified\"){file(path:\"parity.txt\"){contents}}}}";
    dagger_bytes_t resp_dir = {0};
    ASSERT_TRUE(
        dagger_execute_graphql(client, q_dir, sizeof(q_dir) - 1U, NULL, &resp_dir, &err) == DAGGER_OK,
        "live directory.withNewFile sync"
    );
    ASSERT_TRUE(
        resp_dir.data != NULL && strstr((const char *)resp_dir.data, "ckodex-v1-live-verified") != NULL,
        "live directory roundtrip content verified"
    );
    dagger_bytes_free(&resp_dir);
    dagger_error_free(err);

    async_ctx_t actx = {0};
    ASSERT_TRUE(
        dagger_eval_async(client, q_dir, sizeof(q_dir) - 1U, NULL, on_eval_done, on_eval_log, &actx, &err) == DAGGER_OK,
        "live async eval"
    );
    ASSERT_TRUE(actx.completed && actx.logged && actx.status == DAGGER_OK, "live async callbacks ok");

    struct pollfd pfd = {dagger_client_poll_fd(client), POLLIN, 0};
    ASSERT_TRUE(poll(&pfd, 1, 1000) == 1 && (pfd.revents & POLLIN) != 0, "live poll_fd signaled");

    dagger_event_t events[4] = {0};
    size_t count = 0U;
    ASSERT_TRUE(dagger_client_drain_events(client, events, 4U, &count, &err) == DAGGER_OK, "live drain events");
    ASSERT_TRUE(
        count == 1U && events[0].payload.data != NULL &&
        strstr((const char *)events[0].payload.data, "ckodex-v1-live-verified") != NULL,
        "live drained event matches engine output"
    );
    dagger_bytes_free(&events[0].payload);
    dagger_error_free(err);

    /* 4. Secret URI parity (including upstream llmconfig:// scheme) */
    dagger_secret_options_t sopts = {0};
    sopts.struct_size = sizeof(sopts);
    sopts.provider_uri = "llmconfig://default";
    dagger_handle_t *h_llm = NULL;
    ASSERT_TRUE(
        dagger_client_set_secret(client, &sopts, &h_llm, &err) == DAGGER_OK,
        "accept upstream llmconfig:// secret scheme"
    );
    dagger_handle_release(h_llm);
    dagger_error_free(err);

    /* 5. Cancellation token blocks query */
    dagger_cancel_token_t *tok = NULL;
    ASSERT_TRUE(dagger_cancel_token_new(&tok, &err) == DAGGER_OK, "cancel token new");
    dagger_cancel_token_cancel(tok);
    dagger_bytes_t resp_cancel = {0};
    ASSERT_TRUE(
        dagger_execute_graphql(client, q_ver, sizeof(q_ver) - 1U, tok, &resp_cancel, &err) == DAGGER_ERR_CANCELLED,
        "cancelled live query fails closed"
    );
    dagger_error_free(err);
    dagger_cancel_token_free(tok);

    dagger_client_close(client);
    printf("live-upstream-test: %d passed, %d failed\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
