#ifndef CKODEX_DAGGER_LOADER_H
#define CKODEX_DAGGER_LOADER_H

#include "dagger.h"
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct dagger_vtable_s {
    uint32_t (*abi_version)(void);
    dagger_status_t (*init_fn)(const dagger_init_options_t *, dagger_error_t **);
    dagger_status_t (*fips_status)(dagger_fips_info_t *, dagger_error_t **);
    dagger_status_t (*client_open)(const dagger_client_options_t *, dagger_client_t **, dagger_error_t **);
    void (*client_close)(dagger_client_t *);
    int (*client_poll_fd)(const dagger_client_t *);
    void *(*client_wait_handle)(const dagger_client_t *);
    dagger_status_t (*client_drain_events)(dagger_client_t *, dagger_event_t *, size_t, size_t *, dagger_error_t **);
    dagger_status_t (*client_set_secret)(dagger_client_t *, const dagger_secret_options_t *, dagger_handle_t **, dagger_error_t **);
    dagger_status_t (*query_builder_new)(dagger_query_builder_t **, dagger_error_t **);
    dagger_status_t (*query_builder_select)(dagger_query_builder_t *, const char *, dagger_error_t **);
    dagger_status_t (*query_builder_arg_str)(dagger_query_builder_t *, const char *, const char *, dagger_error_t **);
    dagger_status_t (*query_builder_build)(const dagger_query_builder_t *, dagger_bytes_t *, dagger_error_t **);
    void (*query_builder_free)(dagger_query_builder_t *);
    dagger_status_t (*execute_graphql)(dagger_client_t *, const char *, size_t, const dagger_cancel_token_t *, dagger_bytes_t *, dagger_error_t **);
    dagger_status_t (*eval_async)(dagger_client_t *, const char *, size_t, const dagger_cancel_token_t *, dagger_eval_complete_cb, dagger_log_cb, void *, dagger_error_t **);
    dagger_status_t (*eval_submit)(dagger_client_t *, const char *, size_t, const dagger_cancel_token_t *, uint64_t *, dagger_error_t **);
    dagger_status_t (*cancel_token_new)(dagger_cancel_token_t **, dagger_error_t **);
    void (*cancel_token_cancel)(dagger_cancel_token_t *);
    void (*cancel_token_free)(dagger_cancel_token_t *);
    dagger_status_t (*verify_artifact)(dagger_client_t *, const dagger_verify_options_t *, dagger_error_t **);
    dagger_status_t (*scope_boot)(const dagger_scope_options_t *, dagger_scope_t **, dagger_bytes_t *, dagger_error_t **);
    dagger_status_t (*scope_derive)(dagger_scope_t *, const dagger_scope_derive_options_t *, dagger_scope_t **, dagger_error_t **);
    dagger_status_t (*scope_cancel)(dagger_scope_t *, dagger_cancel_cause_t, dagger_cancel_level_t, const char *, dagger_error_t **);
    dagger_status_t (*scope_heartbeat)(dagger_scope_t *, bool, bool, dagger_error_t **);
    dagger_status_t (*scope_status)(const dagger_scope_t *, dagger_scope_status_t *, dagger_error_t **);
    dagger_status_t (*scope_export_observability)(const dagger_scope_t *, dagger_bytes_t *, dagger_error_t **);
    dagger_status_t (*execute_graphql_scoped)(dagger_client_t *, dagger_scope_t *, const char *, size_t, dagger_bytes_t *, dagger_bytes_t *, dagger_error_t **);
    dagger_status_t (*scope_shutdown)(dagger_scope_t *, const dagger_scope_shutdown_options_t *, dagger_bytes_t *, dagger_error_t **);
    void (*scope_free)(dagger_scope_t *);
    void (*handle_release)(dagger_handle_t *);
    void (*bytes_free)(dagger_bytes_t *);
    const char *(*error_message)(const dagger_error_t *);
    void (*error_free)(dagger_error_t *);
} dagger_vtable_t;

int dagger_load_vtable(void *dl, dagger_vtable_t *out, char *missing_buf, size_t missing_len);

void dagger_secure_zero(void *ptr, size_t len);

#ifdef __cplusplus
}
#endif

#endif
