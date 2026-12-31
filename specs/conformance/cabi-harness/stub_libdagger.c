#define _POSIX_C_SOURCE 200809L

#include "dagger.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct dagger_error {
    char *msg;
};

struct dagger_cancel_token {
    bool cancelled;
};

struct dagger_handle {
    uint64_t id;
};

struct dagger_query_builder {
    char buffer[2048];
    size_t len;
    size_t depth;
};

#define STUB_MAX_PENDING_EVENTS 64U
#define STUB_MAX_CANCEL_TOKENS 1024U
#define STUB_MAX_CLIENTS 256U

struct dagger_client {
    pthread_mutex_t mu;
    int pipe_fds[2];
    uint64_t next_request_id;
    dagger_event_t pending_events[STUB_MAX_PENDING_EVENTS];
    size_t event_head;
    size_t event_count;
    char engine_uri[512];
    size_t refs;
    bool closing;
};

static pthread_mutex_t g_client_mu = PTHREAD_MUTEX_INITIALIZER;
static dagger_client_t *g_live_clients[STUB_MAX_CLIENTS];

static bool client_register_locked(dagger_client_t *c) {
    for (size_t i = 0; i < STUB_MAX_CLIENTS; ++i) {
        if (g_live_clients[i] == NULL) {
            g_live_clients[i] = c;
            return true;
        }
    }
    return false;
}

static dagger_client_t *stub_acquire_client(const dagger_client_t *client) {
    if (!client) {
        return NULL;
    }
    pthread_mutex_lock(&g_client_mu);
    for (size_t i = 0; i < STUB_MAX_CLIENTS; ++i) {
        if (g_live_clients[i] == client && !g_live_clients[i]->closing) {
            g_live_clients[i]->refs++;
            dagger_client_t *c = g_live_clients[i];
            pthread_mutex_unlock(&g_client_mu);
            return c;
        }
    }
    pthread_mutex_unlock(&g_client_mu);
    return NULL;
}

static void stub_release_client(dagger_client_t *c) {
    if (!c) {
        return;
    }
    bool destroy = false;
    pthread_mutex_lock(&g_client_mu);
    if (c->refs > 0U) {
        c->refs--;
        if (c->refs == 0U && c->closing) {
            destroy = true;
        }
    }
    pthread_mutex_unlock(&g_client_mu);
    if (!destroy) {
        return;
    }
    pthread_mutex_lock(&c->mu);
    while (c->event_count > 0U) {
        dagger_bytes_free(&c->pending_events[c->event_head].payload);
        c->event_head = (c->event_head + 1U) % STUB_MAX_PENDING_EVENTS;
        c->event_count--;
    }
    if (c->pipe_fds[0] >= 0) {
        close(c->pipe_fds[0]);
        c->pipe_fds[0] = -1;
    }
    if (c->pipe_fds[1] >= 0) {
        close(c->pipe_fds[1]);
        c->pipe_fds[1] = -1;
    }
    pthread_mutex_unlock(&c->mu);
    pthread_mutex_destroy(&c->mu);
    free(c);
}

static pthread_mutex_t g_token_mu = PTHREAD_MUTEX_INITIALIZER;
static dagger_cancel_token_t *g_live_tokens[STUB_MAX_CANCEL_TOKENS];

static bool token_register_locked(dagger_cancel_token_t *t) {
    for (size_t i = 0; i < STUB_MAX_CANCEL_TOKENS; ++i) {
        if (g_live_tokens[i] == NULL) {
            g_live_tokens[i] = t;
            return true;
        }
    }
    return false;
}

static bool token_is_live_locked(const dagger_cancel_token_t *t) {
    if (!t) {
        return false;
    }
    for (size_t i = 0; i < STUB_MAX_CANCEL_TOKENS; ++i) {
        if (g_live_tokens[i] == t) {
            return true;
        }
    }
    return false;
}

static bool token_unregister_locked(const dagger_cancel_token_t *t) {
    if (!t) {
        return false;
    }
    for (size_t i = 0; i < STUB_MAX_CANCEL_TOKENS; ++i) {
        if (g_live_tokens[i] == t) {
            g_live_tokens[i] = NULL;
            return true;
        }
    }
    return false;
}

static bool token_check_cancelled(const dagger_cancel_token_t *cancel_token, bool *out_cancelled) {
    if (!cancel_token) {
        *out_cancelled = false;
        return true;
    }
    pthread_mutex_lock(&g_token_mu);
    bool live = token_is_live_locked(cancel_token);
    if (live) {
        *out_cancelled = cancel_token->cancelled;
    }
    pthread_mutex_unlock(&g_token_mu);
    return live;
}

static bool set_fd_nonblock(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return false;
    }
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

static void clear_wake_pipe(int fd) {
    uint8_t buf[64];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n > 0) {
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        break;
    }
}

static bool signal_wake_pipe(int fd) {
    const uint8_t wake = 1U;
    for (;;) {
        ssize_t n = write(fd, &wake, 1U);
        if (n == 1) {
            return true;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            return true;
        }
        return false;
    }
}

static bool g_initialized = false;
static dagger_fips_info_t g_fips_info = {0, false, DAGGER_CRYPTO_CNSA2_STRICT, "AWS-LC FIPS"};

static void set_err(dagger_error_t **err_out, const char *msg) {
    if (!err_out) {
        return;
    }
    dagger_error_t *err = calloc(1, sizeof(*err));
    if (!err) {
        *err_out = NULL;
        return;
    }
    size_t n = strlen(msg);
    err->msg = malloc(n + 1U);
    if (err->msg) {
        memcpy(err->msg, msg, n + 1U);
    }
    *err_out = err;
}

static bool valid_secret_scheme(const char *uri) {
    static const char *const schemes[] = {
        "env://",
        "file://",
        "cmd://",
        "vault://",
        "op://",
        "doppler://",
        "aws+sm://",
        "aws+ps://",
        "gcp://",
        "libsecret://",
        "llmconfig://"
    };
    if (!uri) {
        return false;
    }
    for (size_t i = 0; i < sizeof(schemes) / sizeof(schemes[0]); ++i) {
        size_t slen = strlen(schemes[i]);
        if (strncmp(uri, schemes[i], slen) == 0 && uri[slen] != '\0') {
            return true;
        }
    }
    return false;
}

static bool validate_extensible_struct_size(const void *ptr, size_t known, size_t struct_size) {
    if (!ptr || struct_size < known || struct_size > DAGGER_OPTIONS_MAX_STRUCT_SIZE) {
        return false;
    }
    if (struct_size > known) {
        const uint8_t *raw = (const uint8_t *)ptr;
        for (size_t i = known; i < struct_size; ++i) {
            if (raw[i] != 0U) {
                return false;
            }
        }
    }
    return true;
}

static bool is_supported_profile(dagger_crypto_profile_t p) {
    return p == DAGGER_CRYPTO_CNSA2_STRICT || p == DAGGER_CRYPTO_CNSA2_TRANSITIONAL_X509;
}

uint32_t dagger_abi_version(void) {
    return (DAGGER_ABI_MAJOR << 16U) | (DAGGER_ABI_MINOR << 8U) | DAGGER_ABI_PATCH;
}

dagger_status_t dagger_init(
    const dagger_init_options_t *opts,
    dagger_error_t **err_out
) {
    if (err_out) {
        *err_out = NULL;
    }
    if (!opts) {
        set_err(err_out, "dagger_init: options must not be NULL");
        return DAGGER_ERR_INVALID_ARG;
    }
    if (!validate_extensible_struct_size(opts, sizeof(*opts), opts->struct_size)) {
        set_err(err_out, "dagger_init: struct_size mismatch");
        return DAGGER_ERR_STRUCT_SIZE;
    }
    if (opts->flags != 0U) {
        set_err(err_out, "dagger_init: unknown flags");
        return DAGGER_ERR_UNKNOWN_FLAGS;
    }
    if (!is_supported_profile(opts->crypto_profile)) {
        set_err(err_out, "dagger_init: crypto profile violates CNSA 2.0 policy");
        return DAGGER_ERR_CRYPTO_POLICY_VIOLATION;
    }
    if (opts->simulate_post_failure) {
        g_initialized = false;
        g_fips_info.fips_version = 0U;
        g_fips_info.post_verified = false;
        set_err(err_out, "dagger_init: FIPS 140-3 POST self-test failed");
        return DAGGER_ERR_FIPS_POST_FAILED;
    }
    g_fips_info.fips_version = 30000U;
    g_fips_info.post_verified = true;
    g_fips_info.active_profile = opts->crypto_profile;
    g_fips_info.module_name = "AWS-LC FIPS";
    g_initialized = true;
    return DAGGER_OK;
}

dagger_status_t dagger_fips_status(
    dagger_fips_info_t *info_out,
    dagger_error_t **err_out
) {
    if (err_out) {
        *err_out = NULL;
    }
    if (!info_out) {
        set_err(err_out, "dagger_fips_status: info_out must not be NULL");
        return DAGGER_ERR_INVALID_ARG;
    }
    if (!g_initialized || !g_fips_info.post_verified) {
        set_err(err_out, "dagger_fips_status: FIPS module not initialized/verified");
        return DAGGER_ERR_FIPS_POST_FAILED;
    }
    *info_out = g_fips_info;
    return DAGGER_OK;
}

dagger_status_t dagger_client_open(
    const dagger_client_options_t *opts,
    dagger_client_t **client_out,
    dagger_error_t **err_out
) {
    if (err_out) {
        *err_out = NULL;
    }
    if (!opts || !client_out) {
        set_err(err_out, "dagger_client_open: NULL argument");
        return DAGGER_ERR_INVALID_ARG;
    }
    *client_out = NULL;
    if (!g_initialized || !g_fips_info.post_verified) {
        set_err(err_out, "dagger_client_open: FIPS POST required before opening client");
        return DAGGER_ERR_FIPS_POST_FAILED;
    }
    if (!validate_extensible_struct_size(opts, sizeof(*opts), opts->struct_size)) {
        set_err(err_out, "dagger_client_open: struct_size mismatch");
        return DAGGER_ERR_STRUCT_SIZE;
    }
    if (opts->flags != 0U) {
        set_err(err_out, "dagger_client_open: unknown flags");
        return DAGGER_ERR_UNKNOWN_FLAGS;
    }
    if (!opts->engine_uri || opts->engine_uri[0] == '\0') {
        set_err(err_out, "dagger_client_open: engine_uri is required");
        return DAGGER_ERR_INVALID_ARG;
    }
    /* Reject unauthenticated plaintext tcp:// URIs in FIPS/CNSA 2.0 mode */
    if (strncmp(opts->engine_uri, "tcp://", 6) == 0) {
        set_err(err_out, "dagger_client_open: unauthenticated tcp:// transport is forbidden");
        return DAGGER_ERR_CRYPTO_POLICY_VIOLATION;
    }

    dagger_client_t *c = calloc(1, sizeof(*c));
    if (!c) {
        set_err(err_out, "dagger_client_open: out of memory");
        return DAGGER_ERR_INTERNAL;
    }
    if (pipe(c->pipe_fds) != 0) {
        free(c);
        set_err(err_out, "dagger_client_open: pipe creation failed");
        return DAGGER_ERR_IO;
    }
    if (!set_fd_nonblock(c->pipe_fds[0]) || !set_fd_nonblock(c->pipe_fds[1])) {
        close(c->pipe_fds[0]);
        close(c->pipe_fds[1]);
        free(c);
        set_err(err_out, "dagger_client_open: fcntl O_NONBLOCK failed");
        return DAGGER_ERR_IO;
    }
    if (pthread_mutex_init(&c->mu, NULL) != 0) {
        close(c->pipe_fds[0]);
        close(c->pipe_fds[1]);
        free(c);
        set_err(err_out, "dagger_client_open: mutex init failed");
        return DAGGER_ERR_INTERNAL;
    }
    c->next_request_id = 1U;
    c->refs = 1U;
    c->closing = false;
    strncpy(c->engine_uri, opts->engine_uri, sizeof(c->engine_uri) - 1U);
    c->engine_uri[sizeof(c->engine_uri) - 1U] = '\0';
    pthread_mutex_lock(&g_client_mu);
    bool registered = client_register_locked(c);
    pthread_mutex_unlock(&g_client_mu);
    if (!registered) {
        pthread_mutex_destroy(&c->mu);
        close(c->pipe_fds[0]);
        close(c->pipe_fds[1]);
        free(c);
        set_err(err_out, "dagger_client_open: client registry full");
        return DAGGER_ERR_INTERNAL;
    }
    *client_out = c;
    return DAGGER_OK;
}

void dagger_client_close(dagger_client_t *client) {
    if (!client) {
        return;
    }
    dagger_client_t *found = NULL;
    pthread_mutex_lock(&g_client_mu);
    for (size_t i = 0; i < STUB_MAX_CLIENTS; ++i) {
        if (g_live_clients[i] == client) {
            g_live_clients[i] = NULL;
            client->closing = true;
            found = client;
            break;
        }
    }
    pthread_mutex_unlock(&g_client_mu);
    if (found) {
        stub_release_client(found);
    }
}

int dagger_client_poll_fd(const dagger_client_t *client) {
    dagger_client_t *c = stub_acquire_client(client);
    if (!c) {
        return -1;
    }
    int fd = c->pipe_fds[0];
    stub_release_client(c);
    return fd;
}

void *dagger_client_wait_handle(const dagger_client_t *client) {
    dagger_client_t *c = stub_acquire_client(client);
    if (!c) {
        return NULL;
    }
    stub_release_client(c);
    return NULL;
}

dagger_status_t dagger_client_drain_events(
    dagger_client_t *client,
    dagger_event_t *events_out,
    size_t max_events,
    size_t *count_out,
    dagger_error_t **err_out
) {
    if (err_out) {
        *err_out = NULL;
    }
    if (!client || !events_out || !count_out || max_events == 0U) {
        set_err(err_out, "dagger_client_drain_events: invalid argument");
        return DAGGER_ERR_INVALID_ARG;
    }
    dagger_client_t *c = stub_acquire_client(client);
    if (!c) {
        set_err(err_out, "dagger_client_drain_events: unknown or closed client");
        return DAGGER_ERR_INVALID_ARG;
    }
    *count_out = 0U;
    pthread_mutex_lock(&c->mu);
    if (c->event_count == 0U) {
        clear_wake_pipe(c->pipe_fds[0]);
        pthread_mutex_unlock(&c->mu);
        stub_release_client(c);
        return DAGGER_OK;
    }
    size_t to_drain = c->event_count < max_events ? c->event_count : max_events;
    for (size_t i = 0U; i < to_drain; ++i) {
        size_t idx = c->event_head;
        events_out[i] = c->pending_events[idx];
        c->pending_events[idx].request_id = 0U;
        c->pending_events[idx].status = DAGGER_OK;
        c->pending_events[idx].payload.data = NULL;
        c->pending_events[idx].payload.len = 0U;
        c->event_head = (c->event_head + 1U) % STUB_MAX_PENDING_EVENTS;
        c->event_count--;
    }
    if (c->event_count == 0U) {
        clear_wake_pipe(c->pipe_fds[0]);
    }
    pthread_mutex_unlock(&c->mu);
    stub_release_client(c);
    *count_out = to_drain;
    return DAGGER_OK;
}

dagger_status_t dagger_client_set_secret(
    dagger_client_t *client,
    const dagger_secret_options_t *opts,
    dagger_handle_t **secret_handle_out,
    dagger_error_t **err_out
) {
    if (err_out) {
        *err_out = NULL;
    }
    if (!client || !opts || !secret_handle_out) {
        set_err(err_out, "dagger_client_set_secret: NULL argument");
        return DAGGER_ERR_INVALID_ARG;
    }
    *secret_handle_out = NULL;
    dagger_client_t *c = stub_acquire_client(client);
    if (!c) {
        set_err(err_out, "dagger_client_set_secret: unknown or closed client");
        return DAGGER_ERR_INVALID_ARG;
    }
    dagger_status_t rc = DAGGER_OK;
    if (!validate_extensible_struct_size(opts, sizeof(*opts), opts->struct_size)) {
        set_err(err_out, "dagger_client_set_secret: struct_size mismatch");
        rc = DAGGER_ERR_STRUCT_SIZE;
        goto out;
    }
    if (opts->flags != 0U) {
        set_err(err_out, "dagger_client_set_secret: unknown flags");
        rc = DAGGER_ERR_UNKNOWN_FLAGS;
        goto out;
    }
    if (!valid_secret_scheme(opts->provider_uri)) {
        set_err(err_out, "dagger_client_set_secret: URI must use one of the 11 Dagger 1.0 <provider>:// schemes");
        rc = DAGGER_ERR_SECRET_URI_INVALID;
        goto out;
    }
    if (opts->plaintext_len > DAGGER_SECRET_MAX_BYTES) {
        set_err(err_out, "dagger_client_set_secret: secret exceeds 128000 byte limit");
        rc = DAGGER_ERR_SECRET_TOO_LARGE;
        goto out;
    }
    if (!opts->plaintext && opts->plaintext_len > 0U) {
        set_err(err_out, "dagger_client_set_secret: NULL plaintext with non-zero plaintext_len");
        rc = DAGGER_ERR_INVALID_ARG;
        goto out;
    }
    dagger_handle_t *h = calloc(1, sizeof(*h));
    if (!h) {
        set_err(err_out, "dagger_client_set_secret: out of memory");
        rc = DAGGER_ERR_INTERNAL;
        goto out;
    }
    pthread_mutex_lock(&c->mu);
    h->id = c->next_request_id++;
    pthread_mutex_unlock(&c->mu);
    *secret_handle_out = h;
out:
    stub_release_client(c);
    return rc;
}

dagger_status_t dagger_query_builder_new(
    dagger_query_builder_t **builder_out,
    dagger_error_t **err_out
) {
    if (err_out) {
        *err_out = NULL;
    }
    if (!builder_out) {
        set_err(err_out, "dagger_query_builder_new: NULL builder_out");
        return DAGGER_ERR_INVALID_ARG;
    }
    dagger_query_builder_t *b = calloc(1, sizeof(*b));
    if (!b) {
        set_err(err_out, "dagger_query_builder_new: out of memory");
        return DAGGER_ERR_INTERNAL;
    }
    b->buffer[0] = '{';
    b->len = 1U;
    b->depth = 1U;
    *builder_out = b;
    return DAGGER_OK;
}

dagger_status_t dagger_query_builder_select(
    dagger_query_builder_t *builder,
    const char *field_name,
    dagger_error_t **err_out
) {
    if (err_out) {
        *err_out = NULL;
    }
    if (!builder || !field_name || field_name[0] == '\0') {
        set_err(err_out, "dagger_query_builder_select: invalid argument");
        return DAGGER_ERR_INVALID_ARG;
    }
    bool nested = builder->len > 1U;
    int written = snprintf(
        builder->buffer + builder->len,
        sizeof(builder->buffer) - builder->len,
        "%s%s",
        nested ? "{" : "",
        field_name
    );
    if (written < 0 || (size_t)written >= sizeof(builder->buffer) - builder->len) {
        builder->buffer[builder->len] = '\0';
        set_err(err_out, "dagger_query_builder_select: query buffer overflow");
        return DAGGER_ERR_INTERNAL;
    }
    builder->len += (size_t)written;
    if (nested) {
        builder->depth++;
    }
    return DAGGER_OK;
}

dagger_status_t dagger_query_builder_arg_str(
    dagger_query_builder_t *builder,
    const char *arg_name,
    const char *arg_value,
    dagger_error_t **err_out
) {
    if (err_out) {
        *err_out = NULL;
    }
    if (!builder || !arg_name || arg_name[0] == '\0' || !arg_value) {
        set_err(err_out, "dagger_query_builder_arg_str: invalid argument");
        return DAGGER_ERR_INVALID_ARG;
    }
    char esc[1024];
    size_t elen = 0U;
    for (const char *p = arg_value; *p != '\0'; ++p) {
        unsigned char ch = (unsigned char)*p;
        const char *rep = NULL;
        size_t rlen = 0U;
        if (ch == '\\') {
            rep = "\\\\";
            rlen = 2U;
        } else if (ch == '"') {
            rep = "\\\"";
            rlen = 2U;
        } else if (ch == '\n') {
            rep = "\\n";
            rlen = 2U;
        } else if (ch == '\r') {
            rep = "\\r";
            rlen = 2U;
        } else if (ch == '\t') {
            rep = "\\t";
            rlen = 2U;
        } else if (ch < 0x20U || ch == 0x7fU) {
            set_err(err_out, "dagger_query_builder_arg_str: control byte rejected");
            return DAGGER_ERR_INVALID_ARG;
        } else {
            if (elen + 1U >= sizeof(esc)) {
                set_err(err_out, "dagger_query_builder_arg_str: escaped argument too large");
                return DAGGER_ERR_INTERNAL;
            }
            esc[elen++] = (char)ch;
            continue;
        }
        if (elen + rlen >= sizeof(esc)) {
            set_err(err_out, "dagger_query_builder_arg_str: escaped argument too large");
            return DAGGER_ERR_INTERNAL;
        }
        memcpy(esc + elen, rep, rlen);
        elen += rlen;
    }
    esc[elen] = '\0';

    int written = snprintf(
        builder->buffer + builder->len,
        sizeof(builder->buffer) - builder->len,
        "(%s:\"%s\")",
        arg_name,
        esc
    );
    if (written < 0 || (size_t)written >= sizeof(builder->buffer) - builder->len) {
        builder->buffer[builder->len] = '\0';
        set_err(err_out, "dagger_query_builder_arg_str: query buffer overflow");
        return DAGGER_ERR_INTERNAL;
    }
    builder->len += (size_t)written;
    return DAGGER_OK;
}

dagger_status_t dagger_query_builder_build(
    const dagger_query_builder_t *builder,
    dagger_bytes_t *graphql_out,
    dagger_error_t **err_out
) {
    if (err_out) {
        *err_out = NULL;
    }
    if (!builder || !graphql_out) {
        set_err(err_out, "dagger_query_builder_build: NULL argument");
        return DAGGER_ERR_INVALID_ARG;
    }
    if (builder->depth == 0U) {
        set_err(err_out, "dagger_query_builder_build: invalid nesting depth");
        return DAGGER_ERR_INTERNAL;
    }
    size_t extra = builder->depth;
    uint8_t *out = malloc(builder->len + extra + 1U);
    if (!out) {
        set_err(err_out, "dagger_query_builder_build: out of memory");
        return DAGGER_ERR_INTERNAL;
    }
    memcpy(out, builder->buffer, builder->len);
    for (size_t i = 0U; i < extra; ++i) {
        out[builder->len + i] = '}';
    }
    out[builder->len + extra] = '\0';
    graphql_out->data = out;
    graphql_out->len = builder->len + extra;
    return DAGGER_OK;
}

void dagger_query_builder_free(dagger_query_builder_t *builder) {
    free(builder);
}

dagger_status_t dagger_execute_graphql(
    dagger_client_t *client,
    const char *graphql_query,
    size_t query_len,
    const dagger_cancel_token_t *cancel_token,
    dagger_bytes_t *response_out,
    dagger_error_t **err_out
) {
    if (err_out) {
        *err_out = NULL;
    }
    if (!client || !graphql_query || query_len == 0U || !response_out) {
        set_err(err_out, "dagger_execute_graphql: invalid argument");
        return DAGGER_ERR_INVALID_ARG;
    }
    dagger_client_t *c = stub_acquire_client(client);
    if (!c) {
        set_err(err_out, "dagger_execute_graphql: unknown or closed client");
        return DAGGER_ERR_INVALID_ARG;
    }
    dagger_status_t rc = DAGGER_OK;
    bool cancelled = false;
    if (!token_check_cancelled(cancel_token, &cancelled)) {
        set_err(err_out, "dagger_execute_graphql: unknown or freed cancel token");
        rc = DAGGER_ERR_INVALID_ARG;
        goto out;
    }
    if (cancelled) {
        set_err(err_out, "dagger_execute_graphql: cancelled");
        rc = DAGGER_ERR_CANCELLED;
        goto out;
    }
    if (strncmp(c->engine_uri, "tls://", 6) == 0 ||
        strncmp(c->engine_uri, "https://", 8) == 0) {
        const char *ca_param = strstr(c->engine_uri, "ca_path=");
        if (!ca_param) {
            set_err(err_out, "dagger_execute_graphql: missing ca_path for TLS URI");
            rc = DAGGER_ERR_CRYPTO_POLICY_VIOLATION;
            goto out;
        }
        ca_param += 8;
        char ca_path[256];
        size_t len_ca = 0U;
        while (ca_param[len_ca] != '\0' && ca_param[len_ca] != '&' && len_ca + 1U < sizeof(ca_path)) {
            ca_path[len_ca] = ca_param[len_ca];
            len_ca++;
        }
        ca_path[len_ca] = '\0';
        if (len_ca == 0U || access(ca_path, R_OK) != 0) {
            set_err(err_out, "dagger_execute_graphql: ca_path missing or unreadable");
            rc = DAGGER_ERR_IO;
            goto out;
        }
    }
    static const char ok_json[] = "{\"data\":{\"status\":\"stub-ok\"}}";
    size_t len = sizeof(ok_json) - 1U;
    uint8_t *buf = malloc(len + 1U);
    if (!buf) {
        set_err(err_out, "dagger_execute_graphql: out of memory");
        rc = DAGGER_ERR_INTERNAL;
        goto out;
    }
    memcpy(buf, ok_json, len + 1U);
    response_out->data = buf;
    response_out->len = len;
out:
    stub_release_client(c);
    return rc;
}

dagger_status_t dagger_eval_async(
    dagger_client_t *client,
    const char *graphql_query,
    size_t query_len,
    const dagger_cancel_token_t *cancel_token,
    dagger_eval_complete_cb on_complete,
    dagger_log_cb on_log,
    void *userdata,
    dagger_error_t **err_out
) {
    if (err_out) {
        *err_out = NULL;
    }
    if (!client || !graphql_query || query_len == 0U) {
        set_err(err_out, "dagger_eval_async: invalid argument");
        return DAGGER_ERR_INVALID_ARG;
    }
    dagger_client_t *c = stub_acquire_client(client);
    if (!c) {
        set_err(err_out, "dagger_eval_async: unknown or closed client");
        return DAGGER_ERR_INVALID_ARG;
    }
    dagger_status_t rc = DAGGER_OK;
    bool cancelled = false;
    if (!token_check_cancelled(cancel_token, &cancelled)) {
        set_err(err_out, "dagger_eval_async: unknown or freed cancel token");
        rc = DAGGER_ERR_INVALID_ARG;
        goto out;
    }
    if (cancelled) {
        set_err(err_out, "dagger_eval_async: cancelled");
        if (on_complete) {
            dagger_bytes_t empty = {NULL, 0U};
            on_complete(userdata, DAGGER_ERR_CANCELLED, empty, NULL);
        }
        rc = DAGGER_ERR_CANCELLED;
        goto out;
    }
    if (on_log) {
        static const uint8_t log_msg[] = "stub: executing graphql";
        on_log(userdata, log_msg, sizeof(log_msg) - 1U);
    }
    static const char async_json[] = "{\"data\":{\"async\":\"ok\"}}";
    size_t len = sizeof(async_json) - 1U;
    uint8_t *ev_buf = malloc(len + 1U);
    if (!ev_buf) {
        set_err(err_out, "dagger_eval_async: out of memory");
        rc = DAGGER_ERR_INTERNAL;
        goto out;
    }
    uint8_t *cb_buf = NULL;
    if (on_complete) {
        cb_buf = malloc(len + 1U);
        if (!cb_buf) {
            free(ev_buf);
            set_err(err_out, "dagger_eval_async: out of memory");
            rc = DAGGER_ERR_INTERNAL;
            goto out;
        }
        memcpy(cb_buf, async_json, len + 1U);
    }
    memcpy(ev_buf, async_json, len + 1U);

    pthread_mutex_lock(&c->mu);
    if (c->event_count >= STUB_MAX_PENDING_EVENTS) {
        pthread_mutex_unlock(&c->mu);
        free(cb_buf);
        free(ev_buf);
        set_err(err_out, "dagger_eval_async: event queue full");
        rc = DAGGER_ERR_IO;
        goto out;
    }
    if (c->event_count == 0U && !signal_wake_pipe(c->pipe_fds[1])) {
        pthread_mutex_unlock(&c->mu);
        free(cb_buf);
        free(ev_buf);
        set_err(err_out, "dagger_eval_async: failed signaling poll fd");
        rc = DAGGER_ERR_IO;
        goto out;
    }

    size_t tail = (c->event_head + c->event_count) % STUB_MAX_PENDING_EVENTS;
    c->pending_events[tail].request_id = c->next_request_id++;
    c->pending_events[tail].status = DAGGER_OK;
    c->pending_events[tail].payload.data = ev_buf;
    c->pending_events[tail].payload.len = len;
    c->event_count++;
    pthread_mutex_unlock(&c->mu);

    if (on_complete) {
        dagger_bytes_t res = {cb_buf, len};
        on_complete(userdata, DAGGER_OK, res, NULL);
        free(cb_buf);
    }
out:
    stub_release_client(c);
    return rc;
}

dagger_status_t dagger_eval_submit(
    dagger_client_t *client,
    const char *graphql_query,
    size_t query_len,
    const dagger_cancel_token_t *cancel_token,
    uint64_t *request_id_out,
    dagger_error_t **err_out
) {
    if (err_out) {
        *err_out = NULL;
    }
    if (request_id_out) {
        *request_id_out = 0U;
    }
    if (!client || !graphql_query || query_len == 0U || !request_id_out) {
        set_err(err_out, "dagger_eval_submit: invalid argument");
        return DAGGER_ERR_INVALID_ARG;
    }
    dagger_client_t *c = stub_acquire_client(client);
    if (!c) {
        set_err(err_out, "dagger_eval_submit: unknown or closed client");
        return DAGGER_ERR_INVALID_ARG;
    }
    dagger_status_t rc = DAGGER_OK;
    bool cancelled = false;
    if (!token_check_cancelled(cancel_token, &cancelled)) {
        set_err(err_out, "dagger_eval_submit: unknown or freed cancel token");
        rc = DAGGER_ERR_INVALID_ARG;
        goto out;
    }
    const char *msg = cancelled ? "dagger_eval_submit: cancelled" : "{\"data\":{\"submit\":\"ok\"}}";
    dagger_status_t st = cancelled ? DAGGER_ERR_CANCELLED : DAGGER_OK;
    size_t len = strlen(msg);
    uint8_t *ev_buf = malloc(len + 1U);
    if (!ev_buf) {
        set_err(err_out, "dagger_eval_submit: out of memory");
        rc = DAGGER_ERR_INTERNAL;
        goto out;
    }
    memcpy(ev_buf, msg, len + 1U);
    pthread_mutex_lock(&c->mu);
    if (c->event_count >= STUB_MAX_PENDING_EVENTS) {
        pthread_mutex_unlock(&c->mu);
        free(ev_buf);
        set_err(err_out, "dagger_eval_submit: event queue full");
        rc = DAGGER_ERR_IO;
        goto out;
    }
    if (c->event_count == 0U && !signal_wake_pipe(c->pipe_fds[1])) {
        pthread_mutex_unlock(&c->mu);
        free(ev_buf);
        set_err(err_out, "dagger_eval_submit: failed signaling poll fd");
        rc = DAGGER_ERR_IO;
        goto out;
    }
    uint64_t req_id = c->next_request_id++;
    size_t tail = (c->event_head + c->event_count) % STUB_MAX_PENDING_EVENTS;
    c->pending_events[tail].request_id = req_id;
    c->pending_events[tail].status = st;
    c->pending_events[tail].payload.data = ev_buf;
    c->pending_events[tail].payload.len = len;
    c->event_count++;
    pthread_mutex_unlock(&c->mu);
    *request_id_out = req_id;
out:
    stub_release_client(c);
    return rc;
}

dagger_status_t dagger_cancel_token_new(
    dagger_cancel_token_t **token_out,
    dagger_error_t **err_out
) {
    if (err_out) {
        *err_out = NULL;
    }
    if (!token_out) {
        set_err(err_out, "dagger_cancel_token_new: NULL token_out");
        return DAGGER_ERR_INVALID_ARG;
    }
    dagger_cancel_token_t *t = calloc(1, sizeof(*t));
    if (!t) {
        set_err(err_out, "dagger_cancel_token_new: out of memory");
        return DAGGER_ERR_INTERNAL;
    }
    pthread_mutex_lock(&g_token_mu);
    bool registered = token_register_locked(t);
    pthread_mutex_unlock(&g_token_mu);
    if (!registered) {
        free(t);
        set_err(err_out, "dagger_cancel_token_new: token registry full");
        return DAGGER_ERR_INTERNAL;
    }
    *token_out = t;
    return DAGGER_OK;
}

void dagger_cancel_token_cancel(dagger_cancel_token_t *token) {
    if (!token) {
        return;
    }
    pthread_mutex_lock(&g_token_mu);
    if (token_is_live_locked(token)) {
        token->cancelled = true;
    }
    pthread_mutex_unlock(&g_token_mu);
}

void dagger_cancel_token_free(dagger_cancel_token_t *token) {
    if (!token) {
        return;
    }
    pthread_mutex_lock(&g_token_mu);
    bool removed = token_unregister_locked(token);
    pthread_mutex_unlock(&g_token_mu);
    if (removed) {
        free(token);
    }
}

dagger_status_t dagger_verify_artifact(
    dagger_client_t *client,
    const dagger_verify_options_t *opts,
    dagger_error_t **err_out
) {
    if (err_out) {
        *err_out = NULL;
    }
    if (!client || !opts) {
        set_err(err_out, "dagger_verify_artifact: NULL argument");
        return DAGGER_ERR_INVALID_ARG;
    }
    dagger_client_t *c = stub_acquire_client(client);
    if (!c) {
        set_err(err_out, "dagger_verify_artifact: unknown or closed client");
        return DAGGER_ERR_INVALID_ARG;
    }
    dagger_status_t rc = DAGGER_OK;
    if (!validate_extensible_struct_size(opts, sizeof(*opts), opts->struct_size)) {
        set_err(err_out, "dagger_verify_artifact: struct_size mismatch");
        rc = DAGGER_ERR_STRUCT_SIZE;
        goto out;
    }
    if (opts->flags != 0U) {
        set_err(err_out, "dagger_verify_artifact: unknown flags");
        rc = DAGGER_ERR_UNKNOWN_FLAGS;
        goto out;
    }
    if (!opts->require_offline) {
        set_err(err_out, "dagger_verify_artifact: online TUF resolution is forbidden in air-gap mode");
        rc = DAGGER_ERR_SLSA_UNVERIFIED;
        goto out;
    }
    if (!opts->artifact_digest_ref || strstr(opts->artifact_digest_ref, "@sha256:") == NULL) {
        set_err(err_out, "dagger_verify_artifact: immutable @sha256: digest reference required");
        rc = DAGGER_ERR_SLSA_UNVERIFIED;
        goto out;
    }
    if (!opts->bundle_path || !opts->trusted_root_path) {
        set_err(err_out, "dagger_verify_artifact: bundle_path and trusted_root_path required");
        rc = DAGGER_ERR_SLSA_UNVERIFIED;
        goto out;
    }
    FILE *tf = fopen(opts->trusted_root_path, "rb");
    if (!tf) {
        set_err(err_out, "dagger_verify_artifact: missing trusted_root_path");
        rc = DAGGER_ERR_SLSA_UNVERIFIED;
        goto out;
    }
    char tbuf[4096];
    size_t tn = fread(tbuf, 1U, sizeof(tbuf) - 1U, tf);
    fclose(tf);
    tbuf[tn] = '\0';
    const char *tp = tbuf;
    while (*tp == ' ' || *tp == '\n' || *tp == '\r' || *tp == '\t') {
        tp++;
    }
    if (*tp != '{') {
        set_err(err_out, "dagger_verify_artifact: trusted_root_path must be JSON object");
        rc = DAGGER_ERR_SLSA_UNVERIFIED;
        goto out;
    }

    FILE *bf = fopen(opts->bundle_path, "rb");
    if (!bf) {
        set_err(err_out, "dagger_verify_artifact: missing bundle_path");
        rc = DAGGER_ERR_SLSA_UNVERIFIED;
        goto out;
    }
    char bbuf[16384];
    size_t bn = fread(bbuf, 1U, sizeof(bbuf) - 1U, bf);
    fclose(bf);
    bbuf[bn] = '\0';
    const char *bp = bbuf;
    while (*bp == ' ' || *bp == '\n' || *bp == '\r' || *bp == '\t') {
        bp++;
    }
    if (*bp != '{' || strstr(bbuf, opts->artifact_digest_ref) == NULL) {
        set_err(err_out, "dagger_verify_artifact: bundle JSON invalid or digest mismatch");
        rc = DAGGER_ERR_SLSA_UNVERIFIED;
        goto out;
    }
out:
    stub_release_client(c);
    return rc;
}

void dagger_handle_release(dagger_handle_t *handle) {
    free(handle);
}

void dagger_bytes_free(dagger_bytes_t *bytes) {
    if (!bytes) {
        return;
    }
    free((void *)(uintptr_t)bytes->data);
    bytes->data = NULL;
    bytes->len = 0U;
}

const char *dagger_error_message(const dagger_error_t *err) {
    if (!err || !err->msg) {
        return "";
    }
    return err->msg;
}

void dagger_error_free(dagger_error_t *err) {
    if (!err) {
        return;
    }
    free(err->msg);
    free(err);
}

/* LIBDAGGER_1.1: Leased Scope reference stub */
struct dagger_scope {
    int refs;
    char lease_id[128];
    char scope_urn[256];
    dagger_scope_phase_t phase;
    dagger_cancel_cause_t first_cause;
    dagger_cancel_cause_t effective_cause;
    dagger_cancel_level_t cancel_level;
    bool cancelled;
    uint64_t deadline_remaining_ms;
    uint64_t evidence_deadline_ms;
    uint64_t budget_wall_ms;
    uint64_t budget_output_bytes;
    uint32_t budget_steps;
    uint32_t budget_checkpoints;
    uint32_t budget_branches;
    dagger_pool_tier_t allowed_pool;
    bool allow_network;
    uint32_t heartbeat_missed;
    struct dagger_scope *children[16];
    size_t child_count;
};

static uint8_t stub_cause_rank(dagger_cancel_cause_t c) {
    switch (c) {
        case DAGGER_CANCEL_CAUSE_DEADLINE: return 1;
        case DAGGER_CANCEL_CAUSE_PARENT_CANCELLED: return 2;
        case DAGGER_CANCEL_CAUSE_SHUTDOWN: return 3;
        case DAGGER_CANCEL_CAUSE_BUDGET_EXHAUSTED: return 4;
        case DAGGER_CANCEL_CAUSE_DRIFT: return 5;
        case DAGGER_CANCEL_CAUSE_REVOKED: return 6;
        case DAGGER_CANCEL_CAUSE_QUARANTINE: return 7;
        default: return 0;
    }
}

static bool checked_add_u64(uint64_t *acc, uint64_t v) {
    if (v > UINT64_MAX - *acc) {
        return false;
    }
    *acc += v;
    return true;
}

static dagger_bytes_t stub_alloc_str(const char *s) {
    size_t len = strlen(s);
    uint8_t *buf = malloc(len + 1U);
    if (!buf) {
        dagger_bytes_t empty = {NULL, 0U};
        return empty;
    }
    memcpy(buf, s, len + 1U);
    dagger_bytes_t out = {buf, len};
    return out;
}

static uint32_t stub_count_open_children(const dagger_scope_t *s) {
    uint32_t n = 0U;
    for (size_t i = 0; i < s->child_count; ++i) {
        if (s->children[i]->phase != DAGGER_SCOPE_PHASE_CLOSED) {
            n++;
        }
        n += stub_count_open_children(s->children[i]);
    }
    return n;
}

dagger_status_t dagger_scope_boot(
    const dagger_scope_options_t *opts,
    dagger_scope_t **scope_out,
    dagger_bytes_t *receipt_json_out,
    dagger_error_t **err_out
) {
    if (err_out) *err_out = NULL;
    if (receipt_json_out) { receipt_json_out->data = NULL; receipt_json_out->len = 0U; }
    if (scope_out) *scope_out = NULL;
    if (!g_initialized || !g_fips_info.post_verified) {
        set_err(err_out, "dagger_scope_boot: FIPS POST required");
        return DAGGER_ERR_FIPS_POST_FAILED;
    }
    if (!opts || !scope_out) {
        set_err(err_out, "dagger_scope_boot: NULL argument");
        return DAGGER_ERR_INVALID_ARG;
    }
    if (!validate_extensible_struct_size(opts, sizeof(*opts), opts->struct_size)) {
        set_err(err_out, "dagger_scope_boot: struct_size mismatch");
        return DAGGER_ERR_STRUCT_SIZE;
    }
    if (opts->flags != 0U) {
        set_err(err_out, "dagger_scope_boot: unknown flags");
        return DAGGER_ERR_UNKNOWN_FLAGS;
    }
    if (!opts->lease_id || opts->lease_id[0] == '\0' || !opts->scope_urn || opts->scope_urn[0] == '\0') {
        set_err(err_out, "dagger_scope_boot: lease_id and scope_urn required");
        return DAGGER_ERR_INVALID_ARG;
    }
    if (opts->deadline_ms == 0U || opts->evidence_deadline_ms == 0U) {
        set_err(err_out, "dagger_scope_boot: deadline_ms and evidence_deadline_ms must be > 0");
        return DAGGER_ERR_INVALID_ARG;
    }
    if (opts->allowed_pool != DAGGER_POOL_ISOLATED_PR_RO && opts->allowed_pool != DAGGER_POOL_PROTECTED_RW) {
        set_err(err_out, "dagger_scope_boot: invalid allowed_pool");
        return DAGGER_ERR_INVALID_ARG;
    }
    if (opts->last_shutdown_cause == DAGGER_CANCEL_CAUSE_QUARANTINE) {
        dagger_status_t rc = DAGGER_ERR_SCOPE_QUARANTINED;
        if (opts->reset_evidence_json && opts->reset_evidence_json[0] != '\0') {
            if (strstr(opts->reset_evidence_json, "\"ML-DSA-87\"") == NULL) {
                rc = DAGGER_ERR_CRYPTO_POLICY_VIOLATION;
            }
        }
        if (receipt_json_out) {
            *receipt_json_out = stub_alloc_str(
                "{\"receipt_kind\":\"init_failed\",\"algorithm\":\"ML-DSA-87\",\"reason\":\"I9 quarantine gate\"}"
            );
            if (!receipt_json_out->data) {
                set_err(err_out, "dagger_scope_boot: out of memory");
                return DAGGER_ERR_INTERNAL;
            }
        }
        set_err(err_out, "I9: quarantine requires valid ML-DSA-87 reset evidence");
        return rc;
    }
    dagger_scope_t *s = calloc(1, sizeof(*s));
    if (!s) {
        set_err(err_out, "dagger_scope_boot: out of memory");
        return DAGGER_ERR_INTERNAL;
    }
    if (receipt_json_out) {
        *receipt_json_out = stub_alloc_str(
            "{\"receipt_kind\":\"readiness\",\"algorithm\":\"ML-DSA-87\"}"
        );
        if (!receipt_json_out->data) {
            free(s);
            set_err(err_out, "dagger_scope_boot: out of memory");
            return DAGGER_ERR_INTERNAL;
        }
    }
    s->refs = 1;
    strncpy(s->lease_id, opts->lease_id, sizeof(s->lease_id) - 1U);
    strncpy(s->scope_urn, opts->scope_urn, sizeof(s->scope_urn) - 1U);
    s->phase = DAGGER_SCOPE_PHASE_SERVING;
    s->cancel_level = DAGGER_CANCEL_LEVEL_SOFT;
    s->deadline_remaining_ms = opts->deadline_ms;
    s->evidence_deadline_ms = opts->evidence_deadline_ms;
    s->budget_wall_ms = opts->budget_wall_ms ? opts->budget_wall_ms : opts->deadline_ms;
    s->budget_output_bytes = opts->budget_output_bytes ? opts->budget_output_bytes : 16U * 1024U * 1024U;
    s->budget_steps = opts->budget_steps ? opts->budget_steps : 100U;
    s->budget_checkpoints = opts->budget_checkpoints ? opts->budget_checkpoints : 16U;
    s->budget_branches = opts->budget_branches ? opts->budget_branches : 8U;
    s->allowed_pool = opts->allowed_pool;
    s->allow_network = opts->allow_network;
    *scope_out = s;
    return DAGGER_OK;
}

dagger_status_t dagger_scope_derive(
    dagger_scope_t *parent,
    const dagger_scope_derive_options_t *opts,
    dagger_scope_t **child_out,
    dagger_error_t **err_out
) {
    if (err_out) *err_out = NULL;
    if (child_out) *child_out = NULL;
    if (!parent || !opts || !child_out) {
        set_err(err_out, "dagger_scope_derive: NULL argument");
        return DAGGER_ERR_INVALID_ARG;
    }
    if (!validate_extensible_struct_size(opts, sizeof(*opts), opts->struct_size)) {
        set_err(err_out, "dagger_scope_derive: struct_size mismatch");
        return DAGGER_ERR_STRUCT_SIZE;
    }
    if (opts->flags != 0U) {
        set_err(err_out, "dagger_scope_derive: unknown flags");
        return DAGGER_ERR_UNKNOWN_FLAGS;
    }
    if (parent->phase != DAGGER_SCOPE_PHASE_SERVING || parent->cancelled) {
        set_err(err_out, "I4: parent not serving");
        return DAGGER_ERR_SCOPE_DRAINING;
    }
    if (!opts->child_lease_id || opts->child_lease_id[0] == '\0' ||
        !opts->child_scope_urn || opts->child_scope_urn[0] == '\0') {
        set_err(err_out, "dagger_scope_derive: child_lease_id and child_scope_urn required");
        return DAGGER_ERR_INVALID_ARG;
    }
    if (opts->allowed_pool != DAGGER_POOL_ISOLATED_PR_RO &&
        opts->allowed_pool != DAGGER_POOL_PROTECTED_RW) {
        set_err(err_out, "dagger_scope_derive: invalid allowed_pool");
        return DAGGER_ERR_INVALID_ARG;
    }
    if (opts->allowed_pool > parent->allowed_pool || (opts->allow_network && !parent->allow_network)) {
        set_err(err_out, "I1: authority escalation");
        return DAGGER_ERR_SCOPE_AUTHORITY_VIOLATION;
    }
    if (opts->deadline_ms > parent->deadline_remaining_ms ||
        opts->evidence_deadline_ms > parent->evidence_deadline_ms) {
        set_err(err_out, "I2: deadline extension");
        return DAGGER_ERR_SCOPE_AUTHORITY_VIOLATION;
    }
    if (opts->budget_steps > parent->budget_steps ||
        opts->budget_wall_ms > parent->budget_wall_ms ||
        opts->budget_checkpoints > parent->budget_checkpoints ||
        opts->budget_branches > parent->budget_branches ||
        opts->budget_output_bytes > parent->budget_output_bytes) {
        set_err(err_out, "I3: budget exhausted");
        return DAGGER_ERR_SCOPE_BUDGET_EXHAUSTED;
    }
    if (parent->child_count >= 16U) {
        set_err(err_out, "dagger_scope_derive: stub child capacity reached");
        return DAGGER_ERR_INTERNAL;
    }
    dagger_scope_t *ch = calloc(1, sizeof(*ch));
    if (!ch) {
        set_err(err_out, "dagger_scope_derive: out of memory");
        return DAGGER_ERR_INTERNAL;
    }
    ch->refs = 2; /* parent + caller */
    strncpy(ch->lease_id, opts->child_lease_id ? opts->child_lease_id : "", sizeof(ch->lease_id) - 1U);
    strncpy(ch->scope_urn, opts->child_scope_urn ? opts->child_scope_urn : "", sizeof(ch->scope_urn) - 1U);
    ch->phase = DAGGER_SCOPE_PHASE_SERVING;
    ch->cancel_level = DAGGER_CANCEL_LEVEL_SOFT;
    ch->deadline_remaining_ms = opts->deadline_ms ? opts->deadline_ms : parent->deadline_remaining_ms;
    ch->evidence_deadline_ms = opts->evidence_deadline_ms ? opts->evidence_deadline_ms : parent->evidence_deadline_ms;
    ch->budget_wall_ms = opts->budget_wall_ms;
    ch->budget_output_bytes = opts->budget_output_bytes;
    ch->budget_steps = opts->budget_steps;
    ch->budget_checkpoints = opts->budget_checkpoints;
    ch->budget_branches = opts->budget_branches;
    ch->allowed_pool = opts->allowed_pool;
    ch->allow_network = opts->allow_network;

    parent->budget_steps -= opts->budget_steps;
    parent->budget_wall_ms -= opts->budget_wall_ms;
    parent->budget_checkpoints -= opts->budget_checkpoints;
    parent->budget_branches -= opts->budget_branches;
    parent->budget_output_bytes -= opts->budget_output_bytes;
    parent->children[parent->child_count++] = ch;
    *child_out = ch;
    return DAGGER_OK;
}

dagger_status_t dagger_scope_cancel(
    dagger_scope_t *scope,
    dagger_cancel_cause_t cause,
    dagger_cancel_level_t level,
    const char *detail,
    dagger_error_t **err_out
) {
    (void)detail;
    if (err_out) *err_out = NULL;
    if (!scope || (int)cause < 1 || (int)cause > 7 || (int)level < 1 || (int)level > 2) {
        set_err(err_out, "dagger_scope_cancel: invalid argument");
        return DAGGER_ERR_INVALID_ARG;
    }
    if (!scope->cancelled) {
        scope->cancelled = true;
        scope->first_cause = cause;
        scope->effective_cause = cause;
        scope->cancel_level = level;
    } else {
        if (stub_cause_rank(cause) > stub_cause_rank(scope->effective_cause)) {
            scope->effective_cause = cause;
        }
        if (level == DAGGER_CANCEL_LEVEL_HARD) {
            scope->cancel_level = DAGGER_CANCEL_LEVEL_HARD;
        }
    }
    for (size_t i = 0; i < scope->child_count; ++i) {
        dagger_cancel_cause_t cc = (cause == DAGGER_CANCEL_CAUSE_QUARANTINE)
            ? DAGGER_CANCEL_CAUSE_QUARANTINE
            : DAGGER_CANCEL_CAUSE_PARENT_CANCELLED;
        (void)dagger_scope_cancel(scope->children[i], cc, level, detail, NULL);
    }
    return DAGGER_OK;
}

dagger_status_t dagger_scope_heartbeat(
    dagger_scope_t *scope,
    bool acked,
    bool remote_revoked,
    dagger_error_t **err_out
) {
    if (err_out) *err_out = NULL;
    if (!scope) {
        set_err(err_out, "dagger_scope_heartbeat: NULL scope");
        return DAGGER_ERR_INVALID_ARG;
    }
    if (acked) {
        scope->heartbeat_missed = 0U;
    } else {
        scope->heartbeat_missed++;
    }
    if (remote_revoked) {
        return dagger_scope_cancel(scope, DAGGER_CANCEL_CAUSE_REVOKED, DAGGER_CANCEL_LEVEL_HARD, "remote", err_out);
    }
    if (scope->heartbeat_missed > 3U) {
        return dagger_scope_cancel(scope, DAGGER_CANCEL_CAUSE_PARENT_CANCELLED, DAGGER_CANCEL_LEVEL_HARD, "hb", err_out);
    }
    return DAGGER_OK;
}

dagger_status_t dagger_scope_status(
    const dagger_scope_t *scope,
    dagger_scope_status_t *status_out,
    dagger_error_t **err_out
) {
    if (err_out) *err_out = NULL;
    if (!scope || !status_out) {
        set_err(err_out, "dagger_scope_status: NULL argument");
        return DAGGER_ERR_INVALID_ARG;
    }
    memset(status_out, 0, sizeof(*status_out));
    status_out->phase = scope->phase;
    status_out->first_cause = scope->first_cause;
    status_out->effective_cause = scope->effective_cause;
    status_out->cancel_level = scope->cancel_level;
    status_out->deadline_remaining_ms = scope->deadline_remaining_ms;
    status_out->budget_wall_ms_remaining = scope->budget_wall_ms;
    status_out->budget_output_bytes_remaining = scope->budget_output_bytes;
    status_out->budget_steps_remaining = scope->budget_steps;
    status_out->heartbeat_missed = scope->heartbeat_missed;
    status_out->open_children = stub_count_open_children(scope);
    status_out->cancelled = scope->cancelled;
    return DAGGER_OK;
}

dagger_status_t dagger_scope_export_observability(
    const dagger_scope_t *scope,
    dagger_bytes_t *json_out,
    dagger_error_t **err_out
) {
    if (err_out) *err_out = NULL;
    if (!scope || !json_out) {
        set_err(err_out, "dagger_scope_export_observability: NULL argument");
        return DAGGER_ERR_INVALID_ARG;
    }
    *json_out = stub_alloc_str(
        "{\"channels\":[\"telemetry\",\"execution\",\"decision\",\"evidence\"],\"events\":[]}"
    );
    if (!json_out->data) {
        set_err(err_out, "dagger_scope_export_observability: out of memory");
        return DAGGER_ERR_INTERNAL;
    }
    return DAGGER_OK;
}

dagger_status_t dagger_execute_graphql_scoped(
    dagger_client_t *client,
    dagger_scope_t *scope,
    const char *graphql_query,
    size_t query_len,
    dagger_bytes_t *response_out,
    dagger_bytes_t *cancel_receipt_out,
    dagger_error_t **err_out
) {
    if (err_out) *err_out = NULL;
    if (response_out) { response_out->data = NULL; response_out->len = 0U; }
    if (cancel_receipt_out) { cancel_receipt_out->data = NULL; cancel_receipt_out->len = 0U; }
    if (!client || !scope || !graphql_query || query_len == 0U || !response_out) {
        set_err(err_out, "dagger_execute_graphql_scoped: invalid argument");
        return DAGGER_ERR_INVALID_ARG;
    }
    dagger_client_t *c = stub_acquire_client(client);
    if (!c) {
        set_err(err_out, "dagger_execute_graphql_scoped: unknown or closed client");
        return DAGGER_ERR_INVALID_ARG;
    }
    dagger_status_t rc = DAGGER_OK;
    if (scope->cancelled || scope->deadline_remaining_ms == 0U) {
        if (cancel_receipt_out) {
            *cancel_receipt_out = stub_alloc_str(
                "{\"receipt_kind\":\"cancelled_action\",\"algorithm\":\"ML-DSA-87\"}"
            );
            if (!cancel_receipt_out->data) {
                set_err(err_out, "dagger_execute_graphql_scoped: out of memory");
                rc = DAGGER_ERR_INTERNAL;
                goto out;
            }
        }
        set_err(err_out, "dagger_execute_graphql_scoped: scope cancelled");
        rc = DAGGER_ERR_CANCELLED;
        goto out;
    }
    *response_out = stub_alloc_str("{\"data\":{\"status\":\"stub-scoped-ok\"}}");
    if (!response_out->data) {
        set_err(err_out, "dagger_execute_graphql_scoped: out of memory");
        rc = DAGGER_ERR_INTERNAL;
        goto out;
    }
out:
    stub_release_client(c);
    return rc;
}

dagger_status_t dagger_scope_shutdown(
    dagger_scope_t *scope,
    const dagger_scope_shutdown_options_t *opts,
    dagger_bytes_t *receipt_json_out,
    dagger_error_t **err_out
) {
    if (err_out) *err_out = NULL;
    if (receipt_json_out) { receipt_json_out->data = NULL; receipt_json_out->len = 0U; }
    if (!scope || !opts) {
        set_err(err_out, "dagger_scope_shutdown: NULL argument");
        return DAGGER_ERR_INVALID_ARG;
    }
    if (!validate_extensible_struct_size(opts, sizeof(*opts), opts->struct_size)) {
        set_err(err_out, "dagger_scope_shutdown: struct_size mismatch");
        return DAGGER_ERR_STRUCT_SIZE;
    }
    if (opts->flags != 0U) {
        set_err(err_out, "dagger_scope_shutdown: unknown flags");
        return DAGGER_ERR_UNKNOWN_FLAGS;
    }
    uint64_t sum = 0U;
    bool no_overflow =
        checked_add_u64(&sum, opts->settle_ms) &&
        checked_add_u64(&sum, opts->cancel_ms) &&
        checked_add_u64(&sum, opts->abort_ms) &&
        checked_add_u64(&sum, opts->finalize_ms) &&
        checked_add_u64(&sum, opts->release_ms);
    if (opts->shutdown_deadline_ms == 0U || opts->finalize_ms == 0U || !no_overflow || sum > opts->shutdown_deadline_ms) {
        set_err(err_out, "I12: invalid shutdown plan");
        return DAGGER_ERR_SCOPE_AUTHORITY_VIOLATION;
    }
    scope->phase = DAGGER_SCOPE_PHASE_DRAINING;
    for (size_t i = 0; i < scope->child_count; ++i) {
        if (scope->children[i]->phase != DAGGER_SCOPE_PHASE_CLOSED) {
            (void)dagger_scope_shutdown(scope->children[i], opts, NULL, NULL);
        }
    }
    scope->phase = DAGGER_SCOPE_PHASE_CLOSED;
    if (receipt_json_out) {
        *receipt_json_out = stub_alloc_str(
            "{\"receipt_kind\":\"shutdown\",\"algorithm\":\"ML-DSA-87\"}"
        );
        if (!receipt_json_out->data) {
            set_err(err_out, "dagger_scope_shutdown: out of memory");
            return DAGGER_ERR_INTERNAL;
        }
    }
    return DAGGER_OK;
}

void dagger_scope_free(dagger_scope_t *scope) {
    if (!scope) return;
    scope->refs--;
    if (scope->refs > 0) return;
    for (size_t i = 0; i < scope->child_count; ++i) {
        dagger_scope_free(scope->children[i]);
    }
    free(scope);
}
