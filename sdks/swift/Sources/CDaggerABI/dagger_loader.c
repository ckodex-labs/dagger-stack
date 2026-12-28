#include "dagger_loader.h"
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

#define LOAD_SYM(field, sym_name)                                              \
    do {                                                                       \
        (void)dlerror();                                                       \
        void *p = dlsym(dl, sym_name);                                         \
        const char *dl_err = dlerror();                                        \
        if (!p || dl_err != NULL) {                                            \
            if (missing_buf && missing_len > 0) {                              \
                if (dl_err) {                                                  \
                    snprintf(missing_buf, missing_len, "%s (%s)", sym_name, dl_err); \
                } else {                                                       \
                    snprintf(missing_buf, missing_len, "%s", sym_name);        \
                }                                                              \
            }                                                                  \
            return -1;                                                         \
        }                                                                      \
        memcpy(&out->field, &p, sizeof(out->field));                           \
    } while (0)

void dagger_secure_zero(void *ptr, size_t len) {
    if (!ptr || len == 0) {
        return;
    }
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len-- > 0) {
        *p++ = 0;
    }
}

int dagger_load_vtable(void *dl, dagger_vtable_t *out, char *missing_buf, size_t missing_len) {
    if (missing_buf && missing_len > 0) {
        missing_buf[0] = '\0';
    }
    if (!dl || !out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    LOAD_SYM(abi_version, "dagger_abi_version");
    LOAD_SYM(init_fn, "dagger_init");
    LOAD_SYM(fips_status, "dagger_fips_status");
    LOAD_SYM(client_open, "dagger_client_open");
    LOAD_SYM(client_close, "dagger_client_close");
    LOAD_SYM(client_poll_fd, "dagger_client_poll_fd");
    LOAD_SYM(client_wait_handle, "dagger_client_wait_handle");
    LOAD_SYM(client_drain_events, "dagger_client_drain_events");
    LOAD_SYM(client_set_secret, "dagger_client_set_secret");
    LOAD_SYM(query_builder_new, "dagger_query_builder_new");
    LOAD_SYM(query_builder_select, "dagger_query_builder_select");
    LOAD_SYM(query_builder_arg_str, "dagger_query_builder_arg_str");
    LOAD_SYM(query_builder_build, "dagger_query_builder_build");
    LOAD_SYM(query_builder_free, "dagger_query_builder_free");
    LOAD_SYM(execute_graphql, "dagger_execute_graphql");
    LOAD_SYM(eval_async, "dagger_eval_async");
    LOAD_SYM(eval_submit, "dagger_eval_submit");
    LOAD_SYM(cancel_token_new, "dagger_cancel_token_new");
    LOAD_SYM(cancel_token_cancel, "dagger_cancel_token_cancel");
    LOAD_SYM(cancel_token_free, "dagger_cancel_token_free");
    LOAD_SYM(verify_artifact, "dagger_verify_artifact");
    LOAD_SYM(scope_boot, "dagger_scope_boot");
    LOAD_SYM(scope_derive, "dagger_scope_derive");
    LOAD_SYM(scope_cancel, "dagger_scope_cancel");
    LOAD_SYM(scope_heartbeat, "dagger_scope_heartbeat");
    LOAD_SYM(scope_status, "dagger_scope_status");
    LOAD_SYM(scope_export_observability, "dagger_scope_export_observability");
    LOAD_SYM(execute_graphql_scoped, "dagger_execute_graphql_scoped");
    LOAD_SYM(scope_shutdown, "dagger_scope_shutdown");
    LOAD_SYM(scope_free, "dagger_scope_free");
    LOAD_SYM(handle_release, "dagger_handle_release");
    LOAD_SYM(bytes_free, "dagger_bytes_free");
    LOAD_SYM(error_message, "dagger_error_message");
    LOAD_SYM(error_free, "dagger_error_free");
    return 0;
}
