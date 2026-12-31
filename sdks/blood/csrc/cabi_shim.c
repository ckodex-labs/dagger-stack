/*
 * Narrow C11 shim bridging Blood's `sdks/blood` to `libdagger` (LIBDAGGER_1.2, 34 exports).
 *
 * - Exports strictly the 35 `blood_dagger_*` entry points; all helpers are `static`.
 * - Zero cryptographic logic: delegates all TLS, FIPS, SLSA, and secret handling to Zone Z2.
 * - Uses generation-tagged opaque uint64_t handle tables with deferred dlclose / FreeLibrary.
 * - Enforces D-02 cross-library handle affinity across clients, tokens, and scopes.
 * - Scrubs temporary secret buffers with volatile writes via `dagger_secure_zero`.
 * - Releases the registry mutex before invoking any blocking `libdagger` function.
 */

#include "dagger.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#define BLOOD_DAGGER_EXPORT __declspec(dllexport)
#else
#include <dlfcn.h>
#include <pthread.h>
#define BLOOD_DAGGER_EXPORT __attribute__((visibility("default")))
#endif

#define BD_MAX_SLOTS 4096U

static void dagger_secure_zero(void *ptr, size_t len) {
    if (ptr == NULL || len == 0U) {
        return;
    }
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len-- > 0U) {
        *p++ = 0U;
    }
}

typedef struct bd_vtable {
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
} bd_vtable_t;

typedef struct bd_lib_slot {
    bool used;
    uint32_t gen;
    void *dl;
    bd_vtable_t vt;
    uint64_t live_handles;
    uint64_t active_calls;
    bool closing;
} bd_lib_slot_t;

typedef struct bd_handle_slot {
    bool used;
    uint32_t gen;
    uint64_t lib_id;
    void *ptr;
} bd_handle_slot_t;

typedef struct bd_buf_slot {
    bool used;
    uint32_t gen;
    uint8_t *data;
    size_t len;
} bd_buf_slot_t;

typedef struct bd_registry {
#ifdef _WIN32
    INIT_ONCE once;
    CRITICAL_SECTION mu;
#else
    pthread_mutex_t mu;
#endif
    bd_lib_slot_t libs[BD_MAX_SLOTS];
    bd_handle_slot_t clients[BD_MAX_SLOTS];
    bd_handle_slot_t qbs[BD_MAX_SLOTS];
    bd_handle_slot_t tokens[BD_MAX_SLOTS];
    bd_handle_slot_t secrets[BD_MAX_SLOTS];
    bd_handle_slot_t scopes[BD_MAX_SLOTS];
    bd_buf_slot_t bufs[BD_MAX_SLOTS];
} bd_registry_t;

#ifdef _WIN32
static bd_registry_t g_reg = { .once = INIT_ONCE_STATIC_INIT };

static BOOL CALLBACK bd_init_mu(PINIT_ONCE once, PVOID param, PVOID *ctx) {
    (void)once;
    (void)param;
    (void)ctx;
    InitializeCriticalSection(&g_reg.mu);
    return TRUE;
}

static void reg_lock(void) {
    InitOnceExecuteOnce(&g_reg.once, bd_init_mu, NULL, NULL);
    EnterCriticalSection(&g_reg.mu);
}

static void reg_unlock(void) {
    LeaveCriticalSection(&g_reg.mu);
}

static void *os_dlopen(const char *path, char *err_buf, size_t err_len) {
    HMODULE mod = LoadLibraryA(path);
    if (mod == NULL && err_buf != NULL && err_len > 0U) {
        DWORD code = GetLastError();
        snprintf(err_buf, err_len, "LoadLibraryA failed for %s (error %lu)", path, (unsigned long)code);
    }
    return (void *)mod;
}

static void *os_dlsym(void *dl, const char *sym, char *err_buf, size_t err_len) {
    FARPROC p = GetProcAddress((HMODULE)dl, sym);
    if (p == NULL && err_buf != NULL && err_len > 0U) {
        snprintf(err_buf, err_len, "missing symbol %s", sym);
    }
    void *out = NULL;
    memcpy(&out, &p, sizeof(out));
    return out;
}

static void os_dlclose(void *dl) {
    if (dl != NULL) {
        FreeLibrary((HMODULE)dl);
    }
}
#else
static bd_registry_t g_reg = { .mu = PTHREAD_MUTEX_INITIALIZER };

static void reg_lock(void) {
    (void)pthread_mutex_lock(&g_reg.mu);
}

static void reg_unlock(void) {
    (void)pthread_mutex_unlock(&g_reg.mu);
}

static void *os_dlopen(const char *path, char *err_buf, size_t err_len) {
    (void)dlerror();
    void *dl = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (dl == NULL && err_buf != NULL && err_len > 0U) {
        const char *msg = dlerror();
        snprintf(err_buf, err_len, "%s", msg != NULL ? msg : "dlopen failed");
    }
    return dl;
}

static void *os_dlsym(void *dl, const char *sym, char *err_buf, size_t err_len) {
    (void)dlerror();
    void *p = dlsym(dl, sym);
    const char *msg = dlerror();
    if (p == NULL || msg != NULL) {
        if (err_buf != NULL && err_len > 0U) {
            if (msg != NULL) {
                snprintf(err_buf, err_len, "%s (%s)", sym, msg);
            } else {
                snprintf(err_buf, err_len, "missing symbol %s", sym);
            }
        }
        return NULL;
    }
    return p;
}

static void os_dlclose(void *dl) {
    if (dl != NULL) {
        (void)dlclose(dl);
    }
}
#endif

static uint64_t pack_id(uint32_t gen, uint32_t idx) {
    return ((uint64_t)gen << 32U) | (uint64_t)(idx + 1U);
}

static bool unpack_id(uint64_t id, uint32_t *gen_out, uint32_t *idx_out) {
    if (id == 0U) {
        return false;
    }
    uint32_t raw_idx = (uint32_t)(id & 0xFFFFFFFFU);
    uint32_t gen = (uint32_t)(id >> 32U);
    if (raw_idx == 0U || raw_idx > BD_MAX_SLOTS || gen == 0U) {
        return false;
    }
    *gen_out = gen;
    *idx_out = raw_idx - 1U;
    return true;
}

static uint32_t next_gen(uint32_t gen) {
    gen += 1U;
    return gen == 0U ? 1U : gen;
}

static uint64_t buf_store_bytes(const uint8_t *src, size_t len, uint64_t *len_out) {
    if (len_out != NULL) {
        *len_out = 0U;
    }
    if (len == 0U) {
        return 0U;
    }
    if (src == NULL) {
        return 0U;
    }
    uint8_t *copy = (uint8_t *)malloc(len);
    if (copy == NULL) {
        return 0U;
    }
    memcpy(copy, src, len);
    reg_lock();
    for (uint32_t i = 0U; i < BD_MAX_SLOTS; i++) {
        if (!g_reg.bufs[i].used) {
            uint32_t gen = next_gen(g_reg.bufs[i].gen);
            g_reg.bufs[i].used = true;
            g_reg.bufs[i].gen = gen;
            g_reg.bufs[i].data = copy;
            g_reg.bufs[i].len = len;
            reg_unlock();
            if (len_out != NULL) {
                *len_out = (uint64_t)len;
            }
            return pack_id(gen, i);
        }
    }
    reg_unlock();
    free(copy);
    return 0U;
}

static uint64_t buf_store_cstr(const char *msg, uint64_t *len_out) {
    if (msg == NULL || msg[0] == '\0') {
        if (len_out != NULL) {
            *len_out = 0U;
        }
        return 0U;
    }
    return buf_store_bytes((const uint8_t *)msg, strlen(msg), len_out);
}

static void set_err_msg(const char *msg, uint64_t *err_buf_out, uint64_t *err_len_out) {
    if (err_buf_out != NULL && err_len_out != NULL) {
        *err_buf_out = buf_store_cstr(msg, err_len_out);
    }
}

static void set_err_from_native(
    const bd_vtable_t *vt,
    dagger_error_t *err,
    uint64_t *err_buf_out,
    uint64_t *err_len_out
) {
    if (err_buf_out != NULL) {
        *err_buf_out = 0U;
    }
    if (err_len_out != NULL) {
        *err_len_out = 0U;
    }
    if (err == NULL) {
        return;
    }
    if (vt != NULL && vt->error_message != NULL && err_buf_out != NULL && err_len_out != NULL) {
        const char *msg = vt->error_message(err);
        if (msg != NULL && msg[0] != '\0') {
            *err_buf_out = buf_store_cstr(msg, err_len_out);
        }
    }
    if (vt != NULL && vt->error_free != NULL) {
        vt->error_free(err);
    }
}

static uint64_t move_dagger_bytes_to_buf(
    const bd_vtable_t *vt,
    dagger_bytes_t *bytes,
    uint64_t *len_out
) {
    uint64_t id = 0U;
    if (len_out != NULL) {
        *len_out = 0U;
    }
    if (bytes == NULL) {
        return 0U;
    }
    if (bytes->data != NULL && bytes->len > 0U) {
        id = buf_store_bytes(bytes->data, bytes->len, len_out);
    }
    if (vt != NULL && vt->bytes_free != NULL) {
        vt->bytes_free(bytes);
    }
    return id;
}

static bool dup_slice_cstr(
    const uint8_t *ptr,
    size_t len,
    bool is_some,
    char **out_cstr,
    bool sensitive
) {
    *out_cstr = NULL;
    if (!is_some) {
        return true;
    }
    if (len > 0U && ptr == NULL) {
        return false;
    }
    if (len > 0U && memchr(ptr, 0, len) != NULL) {
        return false;
    }
    char *s = (char *)malloc(len + 1U);
    if (s == NULL) {
        return false;
    }
    if (len > 0U) {
        memcpy(s, ptr, len);
    }
    s[len] = '\0';
    (void)sensitive;
    *out_cstr = s;
    return true;
}

static void free_cstr(char *s, bool sensitive) {
    if (s == NULL) {
        return;
    }
    if (sensitive) {
        dagger_secure_zero(s, strlen(s));
    }
    free(s);
}

#define LOAD_SYM(field, sym_name)                                              \
    do {                                                                       \
        void *p = os_dlsym(dl, sym_name, err_buf, err_len);                    \
        if (p == NULL) {                                                       \
            return -1;                                                         \
        }                                                                      \
        memcpy(&vt->field, &p, sizeof(vt->field));                             \
    } while (0)

static int load_vtable(void *dl, bd_vtable_t *vt, char *err_buf, size_t err_len) {
    memset(vt, 0, sizeof(*vt));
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

static bd_lib_slot_t *lib_lookup_locked(uint64_t lib_id) {
    uint32_t gen = 0U, idx = 0U;
    if (!unpack_id(lib_id, &gen, &idx)) {
        return NULL;
    }
    bd_lib_slot_t *slot = &g_reg.libs[idx];
    if (!slot->used || slot->gen != gen) {
        return NULL;
    }
    return slot;
}

static void *lib_acquire_call(uint64_t lib_id, bd_vtable_t *vt_out, bool allow_closing) {
    reg_lock();
    bd_lib_slot_t *slot = lib_lookup_locked(lib_id);
    if (slot == NULL || (!allow_closing && slot->closing)) {
        reg_unlock();
        return NULL;
    }
    slot->active_calls += 1U;
    if (vt_out != NULL) {
        *vt_out = slot->vt;
    }
    void *dl = slot->dl;
    reg_unlock();
    return dl;
}

static void lib_release_call(uint64_t lib_id) {
    void *dl_to_close = NULL;
    reg_lock();
    bd_lib_slot_t *slot = lib_lookup_locked(lib_id);
    if (slot != NULL) {
        if (slot->active_calls > 0U) {
            slot->active_calls -= 1U;
        }
        if (slot->closing && slot->live_handles == 0U && slot->active_calls == 0U) {
            dl_to_close = slot->dl;
            slot->dl = NULL;
            slot->used = false;
            slot->closing = false;
        }
    }
    reg_unlock();
    if (dl_to_close != NULL) {
        os_dlclose(dl_to_close);
    }
}

static void lib_dec_live_locked(uint64_t lib_id, void **dl_to_close_out) {
    bd_lib_slot_t *slot = lib_lookup_locked(lib_id);
    if (slot == NULL) {
        return;
    }
    if (slot->live_handles > 0U) {
        slot->live_handles -= 1U;
    }
    if (slot->closing && slot->live_handles == 0U && slot->active_calls == 0U) {
        *dl_to_close_out = slot->dl;
        slot->dl = NULL;
        slot->used = false;
        slot->closing = false;
    }
}

static bd_handle_slot_t *handle_lookup_locked(bd_handle_slot_t *table, uint64_t id) {
    uint32_t gen = 0U, idx = 0U;
    if (!unpack_id(id, &gen, &idx)) {
        return NULL;
    }
    bd_handle_slot_t *slot = &table[idx];
    if (!slot->used || slot->gen != gen) {
        return NULL;
    }
    return slot;
}

static uint64_t handle_insert(bd_handle_slot_t *table, uint64_t lib_id, void *ptr) {
    reg_lock();
    bd_lib_slot_t *lib = lib_lookup_locked(lib_id);
    if (lib == NULL) {
        reg_unlock();
        return 0U;
    }
    for (uint32_t i = 0U; i < BD_MAX_SLOTS; i++) {
        if (!table[i].used) {
            uint32_t gen = next_gen(table[i].gen);
            table[i].used = true;
            table[i].gen = gen;
            table[i].lib_id = lib_id;
            table[i].ptr = ptr;
            lib->live_handles += 1U;
            reg_unlock();
            return pack_id(gen, i);
        }
    }
    reg_unlock();
    return 0U;
}

static bool handle_acquire_call(
    bd_handle_slot_t *table,
    uint64_t id,
    void **ptr_out,
    uint64_t *lib_id_out,
    bd_vtable_t *vt_out
) {
    reg_lock();
    bd_handle_slot_t *slot = handle_lookup_locked(table, id);
    if (slot == NULL) {
        reg_unlock();
        return false;
    }
    bd_lib_slot_t *lib = lib_lookup_locked(slot->lib_id);
    if (lib == NULL) {
        reg_unlock();
        return false;
    }
    lib->active_calls += 1U;
    *ptr_out = slot->ptr;
    *lib_id_out = slot->lib_id;
    if (vt_out != NULL) {
        *vt_out = lib->vt;
    }
    reg_unlock();
    return true;
}

static bool handle_take_for_close(
    bd_handle_slot_t *table,
    uint64_t id,
    void **ptr_out,
    uint64_t *lib_id_out,
    bd_vtable_t *vt_out
) {
    reg_lock();
    bd_handle_slot_t *slot = handle_lookup_locked(table, id);
    if (slot == NULL) {
        reg_unlock();
        return false;
    }
    bd_lib_slot_t *lib = lib_lookup_locked(slot->lib_id);
    if (lib == NULL) {
        reg_unlock();
        return false;
    }
    *ptr_out = slot->ptr;
    *lib_id_out = slot->lib_id;
    if (vt_out != NULL) {
        *vt_out = lib->vt;
    }
    lib->active_calls += 1U;
    slot->used = false;
    slot->ptr = NULL;
    void *unused_dl = NULL;
    lib_dec_live_locked(slot->lib_id, &unused_dl);
    reg_unlock();
    if (unused_dl != NULL) {
        os_dlclose(unused_dl);
    }
    return true;
}

static bool handle_acquire_with_opt_peer(
    bd_handle_slot_t *client_table,
    uint64_t client_id,
    bd_handle_slot_t *peer_table,
    uint64_t peer_id,
    bool peer_required,
    void **client_ptr_out,
    void **peer_ptr_out,
    uint64_t *lib_id_out,
    bd_vtable_t *vt_out,
    int32_t *err_status_out,
    uint64_t *err_buf_out,
    uint64_t *err_len_out
) {
    *client_ptr_out = NULL;
    *peer_ptr_out = NULL;
    reg_lock();
    bd_handle_slot_t *cslot = handle_lookup_locked(client_table, client_id);
    if (cslot == NULL) {
        reg_unlock();
        *err_status_out = DAGGER_ERR_INVALID_ARG;
        set_err_msg("invalid client handle", err_buf_out, err_len_out);
        return false;
    }
    if (peer_required || peer_id != 0U) {
        bd_handle_slot_t *pslot = handle_lookup_locked(peer_table, peer_id);
        if (pslot == NULL) {
            reg_unlock();
            *err_status_out = DAGGER_ERR_INVALID_ARG;
            set_err_msg("invalid handle", err_buf_out, err_len_out);
            return false;
        }
        if (pslot->lib_id != cslot->lib_id) {
            reg_unlock();
            *err_status_out = DAGGER_ERR_INVALID_ARG;
            set_err_msg("cross-library handle affinity violation (D-02)", err_buf_out, err_len_out);
            return false;
        }
        *peer_ptr_out = pslot->ptr;
    }
    bd_lib_slot_t *lib = lib_lookup_locked(cslot->lib_id);
    if (lib == NULL) {
        reg_unlock();
        *err_status_out = DAGGER_ERR_INVALID_ARG;
        set_err_msg("library handle unavailable", err_buf_out, err_len_out);
        return false;
    }
    lib->active_calls += 1U;
    *client_ptr_out = cslot->ptr;
    *lib_id_out = cslot->lib_id;
    *vt_out = lib->vt;
    reg_unlock();
    return true;
}

typedef struct bd_eval_ctx {
    const bd_vtable_t *vt;
    dagger_status_t status;
    uint8_t *payload;
    size_t payload_len;
    char *err_msg;
    uint8_t *logs;
    size_t logs_len;
    size_t logs_cap;
} bd_eval_ctx_t;

static void bd_eval_append_bytes(uint8_t **buf, size_t *len, size_t *cap, const uint8_t *data, size_t n) {
    if (data == NULL || n == 0U) {
        return;
    }
    if (*len + n + 1U > *cap) {
        size_t new_cap = (*cap == 0U) ? 256U : *cap;
        while (new_cap < *len + n + 1U) {
            if (new_cap > (size_t)16U * 1024U * 1024U) {
                return;
            }
            new_cap *= 2U;
        }
        uint8_t *next = (uint8_t *)realloc(*buf, new_cap);
        if (next == NULL) {
            return;
        }
        *buf = next;
        *cap = new_cap;
    }
    memcpy(*buf + *len, data, n);
    *len += n;
}

static void bd_on_eval_complete(
    void *userdata,
    dagger_status_t status,
    dagger_bytes_t result,
    dagger_error_t *err
) {
    bd_eval_ctx_t *ctx = (bd_eval_ctx_t *)userdata;
    if (ctx == NULL) {
        return;
    }
    ctx->status = status;
    /* `result` and `err` are borrowed for the duration of the callback; copy only. */
    if (result.data != NULL && result.len > 0U) {
        free(ctx->payload);
        ctx->payload = (uint8_t *)malloc(result.len);
        if (ctx->payload != NULL) {
            memcpy(ctx->payload, result.data, result.len);
            ctx->payload_len = result.len;
        }
    }
    if (err != NULL && ctx->vt != NULL && ctx->vt->error_message != NULL) {
        const char *m = ctx->vt->error_message(err);
        if (m != NULL && m[0] != '\0') {
            size_t mlen = strlen(m);
            free(ctx->err_msg);
            ctx->err_msg = (char *)malloc(mlen + 1U);
            if (ctx->err_msg != NULL) {
                memcpy(ctx->err_msg, m, mlen + 1U);
            }
        }
    }
}

static void bd_on_eval_log(void *userdata, const uint8_t *line, size_t line_len) {
    bd_eval_ctx_t *ctx = (bd_eval_ctx_t *)userdata;
    if (ctx == NULL || line == NULL || line_len == 0U) {
        return;
    }
    if (ctx->logs_len > 0U) {
        uint8_t nl = (uint8_t)'\n';
        bd_eval_append_bytes(&ctx->logs, &ctx->logs_len, &ctx->logs_cap, &nl, 1U);
    }
    bd_eval_append_bytes(&ctx->logs, &ctx->logs_len, &ctx->logs_cap, line, line_len);
}

/* ==== Exported entry points (35 total) ==== */

BLOOD_DAGGER_EXPORT int32_t blood_dagger_lib_open(
    const uint8_t *path_ptr,
    size_t path_len,
    uint64_t *lib_id_out,
    uint64_t *err_buf_out,
    uint64_t *err_len_out
) {
    if (lib_id_out == NULL) {
        set_err_msg("lib_id_out is null", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    *lib_id_out = 0U;
    if (err_buf_out != NULL) {
        *err_buf_out = 0U;
    }
    if (err_len_out != NULL) {
        *err_len_out = 0U;
    }
    char *path = NULL;
    if (!dup_slice_cstr(path_ptr, path_len, true, &path, false) || path == NULL || path[0] == '\0') {
        free_cstr(path, false);
        set_err_msg("invalid library path", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    char err_buf[512];
    err_buf[0] = '\0';
    void *dl = os_dlopen(path, err_buf, sizeof(err_buf));
    free_cstr(path, false);
    if (dl == NULL) {
        set_err_msg(err_buf[0] != '\0' ? err_buf : "failed to load library", err_buf_out, err_len_out);
        return DAGGER_ERR_IO;
    }
    bd_vtable_t vt;
    if (load_vtable(dl, &vt, err_buf, sizeof(err_buf)) != 0) {
        os_dlclose(dl);
        set_err_msg(err_buf[0] != '\0' ? err_buf : "missing required LIBDAGGER_1.2 symbol", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    reg_lock();
    for (uint32_t i = 0U; i < BD_MAX_SLOTS; i++) {
        if (!g_reg.libs[i].used) {
            uint32_t gen = next_gen(g_reg.libs[i].gen);
            g_reg.libs[i].used = true;
            g_reg.libs[i].gen = gen;
            g_reg.libs[i].dl = dl;
            g_reg.libs[i].vt = vt;
            g_reg.libs[i].live_handles = 0U;
            g_reg.libs[i].active_calls = 0U;
            g_reg.libs[i].closing = false;
            reg_unlock();
            *lib_id_out = pack_id(gen, i);
            return DAGGER_OK;
        }
    }
    reg_unlock();
    os_dlclose(dl);
    set_err_msg("library handle table exhausted", err_buf_out, err_len_out);
    return DAGGER_ERR_INTERNAL;
}

BLOOD_DAGGER_EXPORT void blood_dagger_lib_close(uint64_t lib_id) {
    void *dl_to_close = NULL;
    reg_lock();
    bd_lib_slot_t *slot = lib_lookup_locked(lib_id);
    if (slot != NULL) {
        slot->closing = true;
        if (slot->live_handles == 0U && slot->active_calls == 0U) {
            dl_to_close = slot->dl;
            slot->dl = NULL;
            slot->used = false;
            slot->closing = false;
        }
    }
    reg_unlock();
    if (dl_to_close != NULL) {
        os_dlclose(dl_to_close);
    }
}

BLOOD_DAGGER_EXPORT int32_t blood_dagger_buf_take(
    uint64_t buf_id,
    uint8_t *dst,
    size_t dst_len
) {
    if (buf_id == 0U) {
        return dst_len == 0U ? 0 : 1;
    }
    uint32_t gen = 0U, idx = 0U;
    if (!unpack_id(buf_id, &gen, &idx)) {
        return 1;
    }
    reg_lock();
    bd_buf_slot_t *slot = &g_reg.bufs[idx];
    if (!slot->used || slot->gen != gen || slot->len != dst_len || (dst_len > 0U && dst == NULL)) {
        reg_unlock();
        return 1;
    }
    uint8_t *data = slot->data;
    size_t len = slot->len;
    slot->used = false;
    slot->data = NULL;
    slot->len = 0U;
    reg_unlock();
    if (len > 0U) {
        memcpy(dst, data, len);
    }
    free(data);
    return 0;
}

BLOOD_DAGGER_EXPORT void blood_dagger_buf_drop(uint64_t buf_id) {
    uint32_t gen = 0U, idx = 0U;
    if (!unpack_id(buf_id, &gen, &idx)) {
        return;
    }
    reg_lock();
    bd_buf_slot_t *slot = &g_reg.bufs[idx];
    if (!slot->used || slot->gen != gen) {
        reg_unlock();
        return;
    }
    uint8_t *data = slot->data;
    slot->used = false;
    slot->data = NULL;
    slot->len = 0U;
    reg_unlock();
    free(data);
}

BLOOD_DAGGER_EXPORT uint32_t blood_dagger_abi_version(uint64_t lib_id) {
    bd_vtable_t vt;
    if (lib_acquire_call(lib_id, &vt, true) == NULL) {
        return 0U;
    }
    uint32_t ver = vt.abi_version();
    lib_release_call(lib_id);
    return ver;
}

BLOOD_DAGGER_EXPORT int32_t blood_dagger_init(
    uint64_t lib_id,
    int32_t crypto_profile,
    uint32_t require_fips_post,
    uint32_t simulate_post_failure,
    const uint8_t *trusted_root_ptr,
    size_t trusted_root_len,
    uint32_t has_trusted_root,
    uint64_t *err_buf_out,
    uint64_t *err_len_out
) {
    bd_vtable_t vt;
    if (lib_acquire_call(lib_id, &vt, false) == NULL) {
        set_err_msg("invalid library handle", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    char *root = NULL;
    if (!dup_slice_cstr(trusted_root_ptr, trusted_root_len, has_trusted_root != 0U, &root, false)) {
        lib_release_call(lib_id);
        set_err_msg("invalid trusted_root_path", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    dagger_init_options_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.struct_size = sizeof(opts);
    opts.flags = 0U;
    opts.crypto_profile = (dagger_crypto_profile_t)crypto_profile;
    opts.require_fips_post = (require_fips_post != 0U);
    opts.simulate_post_failure = (simulate_post_failure != 0U);
    opts.trusted_root_path = root;

    dagger_error_t *err = NULL;
    dagger_status_t st = vt.init_fn(&opts, &err);
    free_cstr(root, false);
    set_err_from_native(&vt, err, err_buf_out, err_len_out);
    lib_release_call(lib_id);
    return (int32_t)st;
}

BLOOD_DAGGER_EXPORT int32_t blood_dagger_fips_status(
    uint64_t lib_id,
    uint32_t *fips_version_out,
    uint32_t *post_verified_out,
    int32_t *active_profile_out,
    uint64_t *mod_buf_out,
    uint64_t *mod_len_out,
    uint64_t *err_buf_out,
    uint64_t *err_len_out
) {
    if (fips_version_out == NULL || post_verified_out == NULL || active_profile_out == NULL ||
        mod_buf_out == NULL || mod_len_out == NULL) {
        set_err_msg("null output pointer", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    *fips_version_out = 0U;
    *post_verified_out = 0U;
    *active_profile_out = 0;
    *mod_buf_out = 0U;
    *mod_len_out = 0U;

    bd_vtable_t vt;
    if (lib_acquire_call(lib_id, &vt, true) == NULL) {
        set_err_msg("invalid library handle", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    dagger_fips_info_t info;
    memset(&info, 0, sizeof(info));
    dagger_error_t *err = NULL;
    dagger_status_t st = vt.fips_status(&info, &err);
    if (st == DAGGER_OK) {
        *fips_version_out = info.fips_version;
        *post_verified_out = info.post_verified ? 1U : 0U;
        *active_profile_out = (int32_t)info.active_profile;
        if (info.module_name != NULL && info.module_name[0] != '\0') {
            *mod_buf_out = buf_store_cstr(info.module_name, mod_len_out);
        }
    }
    set_err_from_native(&vt, err, err_buf_out, err_len_out);
    lib_release_call(lib_id);
    return (int32_t)st;
}

BLOOD_DAGGER_EXPORT int32_t blood_dagger_client_open(
    uint64_t lib_id,
    const uint8_t *engine_uri_ptr,
    size_t engine_uri_len,
    const uint8_t *spiffe_ptr,
    size_t spiffe_len,
    uint32_t has_spiffe,
    const uint8_t *ca_ptr,
    size_t ca_len,
    uint32_t has_ca,
    const uint8_t *jwks_ptr,
    size_t jwks_len,
    uint32_t has_jwks,
    uint32_t allow_private_network_issuer,
    uint64_t *client_id_out,
    uint64_t *err_buf_out,
    uint64_t *err_len_out
) {
    if (client_id_out == NULL) {
        set_err_msg("client_id_out is null", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    *client_id_out = 0U;
    bd_vtable_t vt;
    if (lib_acquire_call(lib_id, &vt, false) == NULL) {
        set_err_msg("invalid library handle", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    char *uri = NULL, *spiffe = NULL, *ca = NULL, *jwks = NULL;
    if (!dup_slice_cstr(engine_uri_ptr, engine_uri_len, true, &uri, false) ||
        !dup_slice_cstr(spiffe_ptr, spiffe_len, has_spiffe != 0U, &spiffe, false) ||
        !dup_slice_cstr(ca_ptr, ca_len, has_ca != 0U, &ca, false) ||
        !dup_slice_cstr(jwks_ptr, jwks_len, has_jwks != 0U, &jwks, false)) {
        free_cstr(uri, false);
        free_cstr(spiffe, false);
        free_cstr(ca, false);
        free_cstr(jwks, false);
        lib_release_call(lib_id);
        set_err_msg("invalid string argument in client_open", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    dagger_client_options_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.struct_size = sizeof(opts);
    opts.flags = 0U;
    opts.engine_uri = uri;
    opts.spiffe_socket_path = spiffe;
    opts.ca_pem_path = ca;
    opts.oidc_jwks_path = jwks;
    opts.allow_private_network_issuer = (allow_private_network_issuer != 0U);

    dagger_client_t *cli = NULL;
    dagger_error_t *err = NULL;
    dagger_status_t st = vt.client_open(&opts, &cli, &err);
    free_cstr(uri, false);
    free_cstr(spiffe, false);
    free_cstr(ca, false);
    free_cstr(jwks, false);
    set_err_from_native(&vt, err, err_buf_out, err_len_out);
    if (st == DAGGER_OK) {
        if (cli == NULL) {
            lib_release_call(lib_id);
            set_err_msg("dagger_client_open returned null handle", err_buf_out, err_len_out);
            return DAGGER_ERR_INTERNAL;
        }
        uint64_t cid = handle_insert(g_reg.clients, lib_id, cli);
        if (cid == 0U) {
            vt.client_close(cli);
            lib_release_call(lib_id);
            set_err_msg("client handle table exhausted", err_buf_out, err_len_out);
            return DAGGER_ERR_INTERNAL;
        }
        *client_id_out = cid;
    }
    lib_release_call(lib_id);
    return (int32_t)st;
}

BLOOD_DAGGER_EXPORT void blood_dagger_client_close(uint64_t client_id) {
    void *ptr = NULL;
    uint64_t lib_id = 0U;
    bd_vtable_t vt;
    if (!handle_take_for_close(g_reg.clients, client_id, &ptr, &lib_id, &vt)) {
        return;
    }
    if (ptr != NULL) {
        vt.client_close((dagger_client_t *)ptr);
    }
    lib_release_call(lib_id);
}

BLOOD_DAGGER_EXPORT int32_t blood_dagger_client_poll_fd(uint64_t client_id) {
    void *ptr = NULL;
    uint64_t lib_id = 0U;
    bd_vtable_t vt;
    if (!handle_acquire_call(g_reg.clients, client_id, &ptr, &lib_id, &vt)) {
        return -1;
    }
    int fd = vt.client_poll_fd((const dagger_client_t *)ptr);
    lib_release_call(lib_id);
    return (int32_t)fd;
}

BLOOD_DAGGER_EXPORT uint64_t blood_dagger_client_wait_handle(uint64_t client_id) {
    void *ptr = NULL;
    uint64_t lib_id = 0U;
    bd_vtable_t vt;
    if (!handle_acquire_call(g_reg.clients, client_id, &ptr, &lib_id, &vt)) {
        return 0U;
    }
    void *wh = vt.client_wait_handle((const dagger_client_t *)ptr);
    lib_release_call(lib_id);
    return (uint64_t)(uintptr_t)wh;
}

BLOOD_DAGGER_EXPORT int32_t blood_dagger_client_drain_one(
    uint64_t client_id,
    uint32_t *has_event_out,
    uint64_t *request_id_out,
    int32_t *event_status_out,
    uint64_t *payload_buf_out,
    uint64_t *payload_len_out,
    uint64_t *err_buf_out,
    uint64_t *err_len_out
) {
    if (has_event_out == NULL || request_id_out == NULL || event_status_out == NULL ||
        payload_buf_out == NULL || payload_len_out == NULL) {
        set_err_msg("null output pointer", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    *has_event_out = 0U;
    *request_id_out = 0U;
    *event_status_out = 0;
    *payload_buf_out = 0U;
    *payload_len_out = 0U;

    void *ptr = NULL;
    uint64_t lib_id = 0U;
    bd_vtable_t vt;
    if (!handle_acquire_call(g_reg.clients, client_id, &ptr, &lib_id, &vt)) {
        set_err_msg("invalid client handle", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    dagger_event_t ev;
    memset(&ev, 0, sizeof(ev));
    size_t count = 0U;
    dagger_error_t *err = NULL;
    dagger_status_t st = vt.client_drain_events((dagger_client_t *)ptr, &ev, 1U, &count, &err);
    set_err_from_native(&vt, err, err_buf_out, err_len_out);
    if (st == DAGGER_OK && count > 0U) {
        *has_event_out = 1U;
        *request_id_out = ev.request_id;
        *event_status_out = (int32_t)ev.status;
        *payload_buf_out = move_dagger_bytes_to_buf(&vt, &ev.payload, payload_len_out);
    }
    lib_release_call(lib_id);
    return (int32_t)st;
}

BLOOD_DAGGER_EXPORT int32_t blood_dagger_client_set_secret(
    uint64_t client_id,
    const uint8_t *provider_ptr,
    size_t provider_len,
    const uint8_t *cache_key_ptr,
    size_t cache_key_len,
    uint32_t has_cache_key,
    const uint8_t *plaintext_ptr,
    size_t plaintext_len,
    uint64_t *secret_id_out,
    uint64_t *err_buf_out,
    uint64_t *err_len_out
) {
    if (secret_id_out == NULL) {
        set_err_msg("secret_id_out is null", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    *secret_id_out = 0U;
    void *ptr = NULL;
    uint64_t lib_id = 0U;
    bd_vtable_t vt;
    if (!handle_acquire_call(g_reg.clients, client_id, &ptr, &lib_id, &vt)) {
        set_err_msg("invalid client handle", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    char *provider = NULL, *cache_key = NULL;
    if (!dup_slice_cstr(provider_ptr, provider_len, true, &provider, false) ||
        !dup_slice_cstr(cache_key_ptr, cache_key_len, has_cache_key != 0U, &cache_key, false)) {
        free_cstr(provider, false);
        free_cstr(cache_key, false);
        lib_release_call(lib_id);
        set_err_msg("invalid secret URI or cache key", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    uint8_t *pt_copy = NULL;
    if (plaintext_len > 0U) {
        if (plaintext_ptr == NULL) {
            free_cstr(provider, false);
            free_cstr(cache_key, false);
            lib_release_call(lib_id);
            set_err_msg("null secret plaintext pointer", err_buf_out, err_len_out);
            return DAGGER_ERR_INVALID_ARG;
        }
        pt_copy = (uint8_t *)malloc(plaintext_len);
        if (pt_copy == NULL) {
            free_cstr(provider, false);
            free_cstr(cache_key, false);
            lib_release_call(lib_id);
            set_err_msg("out of memory copying secret", err_buf_out, err_len_out);
            return DAGGER_ERR_INTERNAL;
        }
        memcpy(pt_copy, plaintext_ptr, plaintext_len);
    }
    dagger_secret_options_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.struct_size = sizeof(opts);
    opts.flags = 0U;
    opts.provider_uri = provider;
    opts.cache_key = cache_key;
    opts.plaintext = pt_copy;
    opts.plaintext_len = plaintext_len;

    dagger_handle_t *h = NULL;
    dagger_error_t *err = NULL;
    dagger_status_t st = vt.client_set_secret((dagger_client_t *)ptr, &opts, &h, &err);
    if (pt_copy != NULL) {
        dagger_secure_zero(pt_copy, plaintext_len);
        free(pt_copy);
    }
    free_cstr(provider, false);
    free_cstr(cache_key, false);
    set_err_from_native(&vt, err, err_buf_out, err_len_out);
    if (st == DAGGER_OK) {
        if (h == NULL) {
            lib_release_call(lib_id);
            set_err_msg("dagger_client_set_secret returned null handle", err_buf_out, err_len_out);
            return DAGGER_ERR_INTERNAL;
        }
        uint64_t sid = handle_insert(g_reg.secrets, lib_id, h);
        if (sid == 0U) {
            vt.handle_release(h);
            lib_release_call(lib_id);
            set_err_msg("secret handle table exhausted", err_buf_out, err_len_out);
            return DAGGER_ERR_INTERNAL;
        }
        *secret_id_out = sid;
    }
    lib_release_call(lib_id);
    return (int32_t)st;
}

BLOOD_DAGGER_EXPORT void blood_dagger_handle_release(uint64_t secret_id) {
    void *ptr = NULL;
    uint64_t lib_id = 0U;
    bd_vtable_t vt;
    if (!handle_take_for_close(g_reg.secrets, secret_id, &ptr, &lib_id, &vt)) {
        return;
    }
    if (ptr != NULL) {
        vt.handle_release((dagger_handle_t *)ptr);
    }
    lib_release_call(lib_id);
}

BLOOD_DAGGER_EXPORT int32_t blood_dagger_qb_new(
    uint64_t lib_id,
    uint64_t *qb_id_out,
    uint64_t *err_buf_out,
    uint64_t *err_len_out
) {
    if (qb_id_out == NULL) {
        set_err_msg("qb_id_out is null", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    *qb_id_out = 0U;
    bd_vtable_t vt;
    if (lib_acquire_call(lib_id, &vt, false) == NULL) {
        set_err_msg("invalid library handle", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    dagger_query_builder_t *qb = NULL;
    dagger_error_t *err = NULL;
    dagger_status_t st = vt.query_builder_new(&qb, &err);
    set_err_from_native(&vt, err, err_buf_out, err_len_out);
    if (st == DAGGER_OK) {
        if (qb == NULL) {
            lib_release_call(lib_id);
            set_err_msg("dagger_query_builder_new returned null handle", err_buf_out, err_len_out);
            return DAGGER_ERR_INTERNAL;
        }
        uint64_t qid = handle_insert(g_reg.qbs, lib_id, qb);
        if (qid == 0U) {
            vt.query_builder_free(qb);
            lib_release_call(lib_id);
            set_err_msg("query builder handle table exhausted", err_buf_out, err_len_out);
            return DAGGER_ERR_INTERNAL;
        }
        *qb_id_out = qid;
    }
    lib_release_call(lib_id);
    return (int32_t)st;
}

BLOOD_DAGGER_EXPORT int32_t blood_dagger_qb_select(
    uint64_t qb_id,
    const uint8_t *field_ptr,
    size_t field_len,
    uint64_t *err_buf_out,
    uint64_t *err_len_out
) {
    void *ptr = NULL;
    uint64_t lib_id = 0U;
    bd_vtable_t vt;
    if (!handle_acquire_call(g_reg.qbs, qb_id, &ptr, &lib_id, &vt)) {
        set_err_msg("invalid query builder handle", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    char *field = NULL;
    if (!dup_slice_cstr(field_ptr, field_len, true, &field, false)) {
        lib_release_call(lib_id);
        set_err_msg("invalid field name", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    dagger_error_t *err = NULL;
    dagger_status_t st = vt.query_builder_select((dagger_query_builder_t *)ptr, field, &err);
    free_cstr(field, false);
    set_err_from_native(&vt, err, err_buf_out, err_len_out);
    lib_release_call(lib_id);
    return (int32_t)st;
}

BLOOD_DAGGER_EXPORT int32_t blood_dagger_qb_arg_str(
    uint64_t qb_id,
    const uint8_t *name_ptr,
    size_t name_len,
    const uint8_t *val_ptr,
    size_t val_len,
    uint64_t *err_buf_out,
    uint64_t *err_len_out
) {
    void *ptr = NULL;
    uint64_t lib_id = 0U;
    bd_vtable_t vt;
    if (!handle_acquire_call(g_reg.qbs, qb_id, &ptr, &lib_id, &vt)) {
        set_err_msg("invalid query builder handle", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    char *name = NULL, *val = NULL;
    if (!dup_slice_cstr(name_ptr, name_len, true, &name, false) ||
        !dup_slice_cstr(val_ptr, val_len, true, &val, false)) {
        free_cstr(name, false);
        free_cstr(val, false);
        lib_release_call(lib_id);
        set_err_msg("invalid query builder argument", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    dagger_error_t *err = NULL;
    dagger_status_t st = vt.query_builder_arg_str((dagger_query_builder_t *)ptr, name, val, &err);
    free_cstr(name, false);
    free_cstr(val, false);
    set_err_from_native(&vt, err, err_buf_out, err_len_out);
    lib_release_call(lib_id);
    return (int32_t)st;
}

BLOOD_DAGGER_EXPORT int32_t blood_dagger_qb_build(
    uint64_t qb_id,
    uint64_t *out_buf_out,
    uint64_t *out_len_out,
    uint64_t *err_buf_out,
    uint64_t *err_len_out
) {
    if (out_buf_out == NULL || out_len_out == NULL) {
        set_err_msg("null output pointer", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    *out_buf_out = 0U;
    *out_len_out = 0U;
    void *ptr = NULL;
    uint64_t lib_id = 0U;
    bd_vtable_t vt;
    if (!handle_acquire_call(g_reg.qbs, qb_id, &ptr, &lib_id, &vt)) {
        set_err_msg("invalid query builder handle", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    dagger_bytes_t gql = { NULL, 0U };
    dagger_error_t *err = NULL;
    dagger_status_t st = vt.query_builder_build((const dagger_query_builder_t *)ptr, &gql, &err);
    set_err_from_native(&vt, err, err_buf_out, err_len_out);
    if (st == DAGGER_OK) {
        *out_buf_out = move_dagger_bytes_to_buf(&vt, &gql, out_len_out);
    } else if (gql.data != NULL) {
        vt.bytes_free(&gql);
    }
    lib_release_call(lib_id);
    return (int32_t)st;
}

BLOOD_DAGGER_EXPORT void blood_dagger_qb_free(uint64_t qb_id) {
    void *ptr = NULL;
    uint64_t lib_id = 0U;
    bd_vtable_t vt;
    if (!handle_take_for_close(g_reg.qbs, qb_id, &ptr, &lib_id, &vt)) {
        return;
    }
    if (ptr != NULL) {
        vt.query_builder_free((dagger_query_builder_t *)ptr);
    }
    lib_release_call(lib_id);
}

BLOOD_DAGGER_EXPORT int32_t blood_dagger_execute_graphql(
    uint64_t client_id,
    const uint8_t *query_ptr,
    size_t query_len,
    uint64_t cancel_token_id,
    uint64_t *resp_buf_out,
    uint64_t *resp_len_out,
    uint64_t *err_buf_out,
    uint64_t *err_len_out
) {
    if (resp_buf_out == NULL || resp_len_out == NULL) {
        set_err_msg("null output pointer", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    *resp_buf_out = 0U;
    *resp_len_out = 0U;
    void *cptr = NULL, *tptr = NULL;
    uint64_t lib_id = 0U;
    bd_vtable_t vt;
    int32_t aff_err = 0;
    if (!handle_acquire_with_opt_peer(
            g_reg.clients, client_id, g_reg.tokens, cancel_token_id, false,
            &cptr, &tptr, &lib_id, &vt, &aff_err, err_buf_out, err_len_out)) {
        return aff_err;
    }
    dagger_bytes_t resp = { NULL, 0U };
    dagger_error_t *err = NULL;
    dagger_status_t st = vt.execute_graphql(
        (dagger_client_t *)cptr,
        (const char *)query_ptr,
        query_len,
        (const dagger_cancel_token_t *)tptr,
        &resp,
        &err
    );
    set_err_from_native(&vt, err, err_buf_out, err_len_out);
    if (st == DAGGER_OK) {
        *resp_buf_out = move_dagger_bytes_to_buf(&vt, &resp, resp_len_out);
    } else if (resp.data != NULL) {
        vt.bytes_free(&resp);
    }
    lib_release_call(lib_id);
    return (int32_t)st;
}

BLOOD_DAGGER_EXPORT int32_t blood_dagger_eval_async(
    uint64_t client_id,
    const uint8_t *query_ptr,
    size_t query_len,
    uint64_t cancel_token_id,
    uint64_t *payload_buf_out,
    uint64_t *payload_len_out,
    uint64_t *logs_buf_out,
    uint64_t *logs_len_out,
    uint64_t *err_buf_out,
    uint64_t *err_len_out
) {
    if (payload_buf_out == NULL || payload_len_out == NULL || logs_buf_out == NULL || logs_len_out == NULL) {
        set_err_msg("null output pointer", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    *payload_buf_out = 0U;
    *payload_len_out = 0U;
    *logs_buf_out = 0U;
    *logs_len_out = 0U;
    void *cptr = NULL, *tptr = NULL;
    uint64_t lib_id = 0U;
    bd_vtable_t vt;
    int32_t aff_err = 0;
    if (!handle_acquire_with_opt_peer(
            g_reg.clients, client_id, g_reg.tokens, cancel_token_id, false,
            &cptr, &tptr, &lib_id, &vt, &aff_err, err_buf_out, err_len_out)) {
        return aff_err;
    }
    bd_eval_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.vt = &vt;
    dagger_error_t *err = NULL;
    dagger_status_t st = vt.eval_async(
        (dagger_client_t *)cptr,
        (const char *)query_ptr,
        query_len,
        (const dagger_cancel_token_t *)tptr,
        bd_on_eval_complete,
        bd_on_eval_log,
        &ctx,
        &err
    );
    if (ctx.payload != NULL && ctx.payload_len > 0U) {
        *payload_buf_out = buf_store_bytes(ctx.payload, ctx.payload_len, payload_len_out);
    }
    if (ctx.logs != NULL && ctx.logs_len > 0U) {
        *logs_buf_out = buf_store_bytes(ctx.logs, ctx.logs_len, logs_len_out);
    }
    if (err != NULL) {
        set_err_from_native(&vt, err, err_buf_out, err_len_out);
    } else if (ctx.err_msg != NULL) {
        set_err_msg(ctx.err_msg, err_buf_out, err_len_out);
    }
    free(ctx.payload);
    free(ctx.logs);
    free(ctx.err_msg);
    lib_release_call(lib_id);
    if (st == DAGGER_OK && ctx.status != DAGGER_OK) {
        return (int32_t)ctx.status;
    }
    return (int32_t)st;
}

BLOOD_DAGGER_EXPORT int32_t blood_dagger_eval_submit(
    uint64_t client_id,
    const uint8_t *query_ptr,
    size_t query_len,
    uint64_t cancel_token_id,
    uint64_t *request_id_out,
    uint64_t *err_buf_out,
    uint64_t *err_len_out
) {
    if (request_id_out == NULL) {
        set_err_msg("request_id_out is null", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    *request_id_out = 0U;
    void *cptr = NULL, *tptr = NULL;
    uint64_t lib_id = 0U;
    bd_vtable_t vt;
    int32_t aff_err = 0;
    if (!handle_acquire_with_opt_peer(
            g_reg.clients, client_id, g_reg.tokens, cancel_token_id, false,
            &cptr, &tptr, &lib_id, &vt, &aff_err, err_buf_out, err_len_out)) {
        return aff_err;
    }
    uint64_t req_id = 0U;
    dagger_error_t *err = NULL;
    dagger_status_t st = vt.eval_submit(
        (dagger_client_t *)cptr,
        (const char *)query_ptr,
        query_len,
        (const dagger_cancel_token_t *)tptr,
        &req_id,
        &err
    );
    set_err_from_native(&vt, err, err_buf_out, err_len_out);
    if (st == DAGGER_OK) {
        *request_id_out = req_id;
    }
    lib_release_call(lib_id);
    return (int32_t)st;
}

BLOOD_DAGGER_EXPORT int32_t blood_dagger_cancel_token_new(
    uint64_t lib_id,
    uint64_t *token_id_out,
    uint64_t *err_buf_out,
    uint64_t *err_len_out
) {
    if (token_id_out == NULL) {
        set_err_msg("token_id_out is null", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    *token_id_out = 0U;
    bd_vtable_t vt;
    if (lib_acquire_call(lib_id, &vt, false) == NULL) {
        set_err_msg("invalid library handle", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    dagger_cancel_token_t *tok = NULL;
    dagger_error_t *err = NULL;
    dagger_status_t st = vt.cancel_token_new(&tok, &err);
    set_err_from_native(&vt, err, err_buf_out, err_len_out);
    if (st == DAGGER_OK) {
        if (tok == NULL) {
            lib_release_call(lib_id);
            set_err_msg("dagger_cancel_token_new returned null handle", err_buf_out, err_len_out);
            return DAGGER_ERR_INTERNAL;
        }
        uint64_t tid = handle_insert(g_reg.tokens, lib_id, tok);
        if (tid == 0U) {
            vt.cancel_token_free(tok);
            lib_release_call(lib_id);
            set_err_msg("cancel token handle table exhausted", err_buf_out, err_len_out);
            return DAGGER_ERR_INTERNAL;
        }
        *token_id_out = tid;
    }
    lib_release_call(lib_id);
    return (int32_t)st;
}

BLOOD_DAGGER_EXPORT void blood_dagger_cancel_token_cancel(uint64_t token_id) {
    void *ptr = NULL;
    uint64_t lib_id = 0U;
    bd_vtable_t vt;
    if (!handle_acquire_call(g_reg.tokens, token_id, &ptr, &lib_id, &vt)) {
        return;
    }
    vt.cancel_token_cancel((dagger_cancel_token_t *)ptr);
    lib_release_call(lib_id);
}

BLOOD_DAGGER_EXPORT void blood_dagger_cancel_token_free(uint64_t token_id) {
    void *ptr = NULL;
    uint64_t lib_id = 0U;
    bd_vtable_t vt;
    if (!handle_take_for_close(g_reg.tokens, token_id, &ptr, &lib_id, &vt)) {
        return;
    }
    if (ptr != NULL) {
        vt.cancel_token_free((dagger_cancel_token_t *)ptr);
    }
    lib_release_call(lib_id);
}

BLOOD_DAGGER_EXPORT int32_t blood_dagger_verify_artifact(
    uint64_t client_id,
    const uint8_t *digest_ptr,
    size_t digest_len,
    const uint8_t *bundle_ptr,
    size_t bundle_len,
    const uint8_t *root_ptr,
    size_t root_len,
    uint32_t has_root,
    uint32_t require_offline,
    uint64_t *err_buf_out,
    uint64_t *err_len_out
) {
    void *ptr = NULL;
    uint64_t lib_id = 0U;
    bd_vtable_t vt;
    if (!handle_acquire_call(g_reg.clients, client_id, &ptr, &lib_id, &vt)) {
        set_err_msg("invalid client handle", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    char *digest = NULL, *bundle = NULL, *root = NULL;
    if (!dup_slice_cstr(digest_ptr, digest_len, true, &digest, false) ||
        !dup_slice_cstr(bundle_ptr, bundle_len, true, &bundle, false) ||
        !dup_slice_cstr(root_ptr, root_len, has_root != 0U, &root, false)) {
        free_cstr(digest, false);
        free_cstr(bundle, false);
        free_cstr(root, false);
        lib_release_call(lib_id);
        set_err_msg("invalid verify_artifact string argument", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    dagger_verify_options_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.struct_size = sizeof(opts);
    opts.flags = 0U;
    opts.artifact_digest_ref = digest;
    opts.bundle_path = bundle;
    opts.trusted_root_path = root;
    opts.require_offline = (require_offline != 0U);

    dagger_error_t *err = NULL;
    dagger_status_t st = vt.verify_artifact((dagger_client_t *)ptr, &opts, &err);
    free_cstr(digest, false);
    free_cstr(bundle, false);
    free_cstr(root, false);
    set_err_from_native(&vt, err, err_buf_out, err_len_out);
    lib_release_call(lib_id);
    return (int32_t)st;
}

BLOOD_DAGGER_EXPORT int32_t blood_dagger_scope_boot(
    uint64_t lib_id,
    const uint8_t *lease_ptr,
    size_t lease_len,
    const uint8_t *urn_ptr,
    size_t urn_len,
    const uint8_t *cap_sha_ptr,
    size_t cap_sha_len,
    uint32_t has_cap_sha,
    const uint8_t *pol_sha_ptr,
    size_t pol_sha_len,
    uint32_t has_pol_sha,
    const uint8_t *reset_ptr,
    size_t reset_len,
    uint32_t has_reset,
    uint64_t deadline_ms,
    uint64_t evidence_deadline_ms,
    uint64_t heartbeat_interval_ms,
    uint64_t budget_wall_ms,
    uint64_t budget_output_bytes,
    uint32_t budget_steps,
    uint32_t budget_checkpoints,
    uint32_t budget_branches,
    int32_t allowed_pool,
    int32_t last_shutdown_cause,
    uint32_t allow_network,
    uint64_t *scope_id_out,
    uint64_t *receipt_buf_out,
    uint64_t *receipt_len_out,
    uint64_t *err_buf_out,
    uint64_t *err_len_out
) {
    if (scope_id_out == NULL || receipt_buf_out == NULL || receipt_len_out == NULL) {
        set_err_msg("null output pointer", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    *scope_id_out = 0U;
    *receipt_buf_out = 0U;
    *receipt_len_out = 0U;

    bd_vtable_t vt;
    if (lib_acquire_call(lib_id, &vt, false) == NULL) {
        set_err_msg("invalid library handle", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    char *lease = NULL, *urn = NULL, *cap_sha = NULL, *pol_sha = NULL, *reset = NULL;
    if (!dup_slice_cstr(lease_ptr, lease_len, true, &lease, false) ||
        !dup_slice_cstr(urn_ptr, urn_len, true, &urn, false) ||
        !dup_slice_cstr(cap_sha_ptr, cap_sha_len, has_cap_sha != 0U, &cap_sha, false) ||
        !dup_slice_cstr(pol_sha_ptr, pol_sha_len, has_pol_sha != 0U, &pol_sha, false) ||
        !dup_slice_cstr(reset_ptr, reset_len, has_reset != 0U, &reset, false)) {
        free_cstr(lease, false);
        free_cstr(urn, false);
        free_cstr(cap_sha, false);
        free_cstr(pol_sha, false);
        free_cstr(reset, false);
        lib_release_call(lib_id);
        set_err_msg("invalid scope_boot string argument", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    dagger_scope_options_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.struct_size = sizeof(opts);
    opts.flags = 0U;
    opts.lease_id = lease;
    opts.scope_urn = urn;
    opts.capability_lock_sha384 = cap_sha;
    opts.policy_bundle_sha384 = pol_sha;
    opts.reset_evidence_json = reset;
    opts.deadline_ms = deadline_ms;
    opts.evidence_deadline_ms = evidence_deadline_ms;
    opts.heartbeat_interval_ms = heartbeat_interval_ms;
    opts.budget_wall_ms = budget_wall_ms;
    opts.budget_output_bytes = budget_output_bytes;
    opts.budget_steps = budget_steps;
    opts.budget_checkpoints = budget_checkpoints;
    opts.budget_branches = budget_branches;
    opts.allowed_pool = (dagger_pool_tier_t)allowed_pool;
    opts.last_shutdown_cause = (dagger_cancel_cause_t)last_shutdown_cause;
    opts.allow_network = (allow_network != 0U);

    dagger_scope_t *scope = NULL;
    dagger_bytes_t receipt = { NULL, 0U };
    dagger_error_t *err = NULL;
    dagger_status_t st = vt.scope_boot(&opts, &scope, &receipt, &err);
    free_cstr(lease, false);
    free_cstr(urn, false);
    free_cstr(cap_sha, false);
    free_cstr(pol_sha, false);
    free_cstr(reset, false);
    /* Always return receipt JSON even on non-OK status (e.g., I9 quarantine init_failed). */
    *receipt_buf_out = move_dagger_bytes_to_buf(&vt, &receipt, receipt_len_out);
    set_err_from_native(&vt, err, err_buf_out, err_len_out);
    if (st == DAGGER_OK) {
        if (scope == NULL) {
            lib_release_call(lib_id);
            set_err_msg("dagger_scope_boot returned null handle", err_buf_out, err_len_out);
            return DAGGER_ERR_INTERNAL;
        }
        uint64_t sid = handle_insert(g_reg.scopes, lib_id, scope);
        if (sid == 0U) {
            vt.scope_free(scope);
            lib_release_call(lib_id);
            set_err_msg("scope handle table exhausted", err_buf_out, err_len_out);
            return DAGGER_ERR_INTERNAL;
        }
        *scope_id_out = sid;
    }
    lib_release_call(lib_id);
    return (int32_t)st;
}

BLOOD_DAGGER_EXPORT int32_t blood_dagger_scope_derive(
    uint64_t parent_scope_id,
    const uint8_t *child_lease_ptr,
    size_t child_lease_len,
    const uint8_t *child_urn_ptr,
    size_t child_urn_len,
    uint64_t deadline_ms,
    uint64_t evidence_deadline_ms,
    uint64_t budget_wall_ms,
    uint64_t budget_output_bytes,
    uint32_t budget_steps,
    uint32_t budget_checkpoints,
    uint32_t budget_branches,
    int32_t allowed_pool,
    uint32_t allow_network,
    uint64_t *child_scope_id_out,
    uint64_t *err_buf_out,
    uint64_t *err_len_out
) {
    if (child_scope_id_out == NULL) {
        set_err_msg("child_scope_id_out is null", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    *child_scope_id_out = 0U;
    void *ptr = NULL;
    uint64_t lib_id = 0U;
    bd_vtable_t vt;
    if (!handle_acquire_call(g_reg.scopes, parent_scope_id, &ptr, &lib_id, &vt)) {
        set_err_msg("invalid parent scope handle", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    char *lease = NULL, *urn = NULL;
    if (!dup_slice_cstr(child_lease_ptr, child_lease_len, true, &lease, false) ||
        !dup_slice_cstr(child_urn_ptr, child_urn_len, true, &urn, false)) {
        free_cstr(lease, false);
        free_cstr(urn, false);
        lib_release_call(lib_id);
        set_err_msg("invalid scope_derive string argument", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    dagger_scope_derive_options_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.struct_size = sizeof(opts);
    opts.flags = 0U;
    opts.child_lease_id = lease;
    opts.child_scope_urn = urn;
    opts.deadline_ms = deadline_ms;
    opts.evidence_deadline_ms = evidence_deadline_ms;
    opts.budget_wall_ms = budget_wall_ms;
    opts.budget_output_bytes = budget_output_bytes;
    opts.budget_steps = budget_steps;
    opts.budget_checkpoints = budget_checkpoints;
    opts.budget_branches = budget_branches;
    opts.allowed_pool = (dagger_pool_tier_t)allowed_pool;
    opts.allow_network = (allow_network != 0U);

    dagger_scope_t *child = NULL;
    dagger_error_t *err = NULL;
    dagger_status_t st = vt.scope_derive((dagger_scope_t *)ptr, &opts, &child, &err);
    free_cstr(lease, false);
    free_cstr(urn, false);
    set_err_from_native(&vt, err, err_buf_out, err_len_out);
    if (st == DAGGER_OK) {
        if (child == NULL) {
            lib_release_call(lib_id);
            set_err_msg("dagger_scope_derive returned null handle", err_buf_out, err_len_out);
            return DAGGER_ERR_INTERNAL;
        }
        uint64_t cid = handle_insert(g_reg.scopes, lib_id, child);
        if (cid == 0U) {
            vt.scope_free(child);
            lib_release_call(lib_id);
            set_err_msg("scope handle table exhausted", err_buf_out, err_len_out);
            return DAGGER_ERR_INTERNAL;
        }
        *child_scope_id_out = cid;
    }
    lib_release_call(lib_id);
    return (int32_t)st;
}

BLOOD_DAGGER_EXPORT int32_t blood_dagger_scope_cancel(
    uint64_t scope_id,
    int32_t cause,
    int32_t level,
    const uint8_t *detail_ptr,
    size_t detail_len,
    uint32_t has_detail,
    uint64_t *err_buf_out,
    uint64_t *err_len_out
) {
    void *ptr = NULL;
    uint64_t lib_id = 0U;
    bd_vtable_t vt;
    if (!handle_acquire_call(g_reg.scopes, scope_id, &ptr, &lib_id, &vt)) {
        set_err_msg("invalid scope handle", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    char *detail = NULL;
    if (!dup_slice_cstr(detail_ptr, detail_len, has_detail != 0U, &detail, false)) {
        lib_release_call(lib_id);
        set_err_msg("invalid scope_cancel detail", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    dagger_error_t *err = NULL;
    dagger_status_t st = vt.scope_cancel(
        (dagger_scope_t *)ptr,
        (dagger_cancel_cause_t)cause,
        (dagger_cancel_level_t)level,
        detail,
        &err
    );
    free_cstr(detail, false);
    set_err_from_native(&vt, err, err_buf_out, err_len_out);
    lib_release_call(lib_id);
    return (int32_t)st;
}

BLOOD_DAGGER_EXPORT int32_t blood_dagger_scope_heartbeat(
    uint64_t scope_id,
    uint32_t acked,
    uint32_t remote_revoked,
    uint64_t *err_buf_out,
    uint64_t *err_len_out
) {
    void *ptr = NULL;
    uint64_t lib_id = 0U;
    bd_vtable_t vt;
    if (!handle_acquire_call(g_reg.scopes, scope_id, &ptr, &lib_id, &vt)) {
        set_err_msg("invalid scope handle", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    dagger_error_t *err = NULL;
    dagger_status_t st = vt.scope_heartbeat(
        (dagger_scope_t *)ptr,
        acked != 0U,
        remote_revoked != 0U,
        &err
    );
    set_err_from_native(&vt, err, err_buf_out, err_len_out);
    lib_release_call(lib_id);
    return (int32_t)st;
}

BLOOD_DAGGER_EXPORT int32_t blood_dagger_scope_status(
    uint64_t scope_id,
    int32_t *phase_out,
    int32_t *first_cause_out,
    int32_t *effective_cause_out,
    int32_t *cancel_level_out,
    uint64_t *deadline_remaining_ms_out,
    uint64_t *budget_wall_ms_remaining_out,
    uint64_t *budget_output_bytes_remaining_out,
    uint32_t *budget_steps_remaining_out,
    uint32_t *heartbeat_missed_out,
    uint32_t *open_children_out,
    uint32_t *cancelled_out,
    uint64_t *err_buf_out,
    uint64_t *err_len_out
) {
    if (phase_out == NULL || first_cause_out == NULL || effective_cause_out == NULL ||
        cancel_level_out == NULL || deadline_remaining_ms_out == NULL ||
        budget_wall_ms_remaining_out == NULL || budget_output_bytes_remaining_out == NULL ||
        budget_steps_remaining_out == NULL || heartbeat_missed_out == NULL ||
        open_children_out == NULL || cancelled_out == NULL) {
        set_err_msg("null output pointer", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    void *ptr = NULL;
    uint64_t lib_id = 0U;
    bd_vtable_t vt;
    if (!handle_acquire_call(g_reg.scopes, scope_id, &ptr, &lib_id, &vt)) {
        set_err_msg("invalid scope handle", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    dagger_scope_status_t ss;
    memset(&ss, 0, sizeof(ss));
    dagger_error_t *err = NULL;
    dagger_status_t st = vt.scope_status((const dagger_scope_t *)ptr, &ss, &err);
    set_err_from_native(&vt, err, err_buf_out, err_len_out);
    if (st == DAGGER_OK) {
        *phase_out = (int32_t)ss.phase;
        *first_cause_out = (int32_t)ss.first_cause;
        *effective_cause_out = (int32_t)ss.effective_cause;
        *cancel_level_out = (int32_t)ss.cancel_level;
        *deadline_remaining_ms_out = ss.deadline_remaining_ms;
        *budget_wall_ms_remaining_out = ss.budget_wall_ms_remaining;
        *budget_output_bytes_remaining_out = ss.budget_output_bytes_remaining;
        *budget_steps_remaining_out = ss.budget_steps_remaining;
        *heartbeat_missed_out = ss.heartbeat_missed;
        *open_children_out = ss.open_children;
        *cancelled_out = ss.cancelled ? 1U : 0U;
    }
    lib_release_call(lib_id);
    return (int32_t)st;
}

BLOOD_DAGGER_EXPORT int32_t blood_dagger_scope_export_observability(
    uint64_t scope_id,
    uint64_t *json_buf_out,
    uint64_t *json_len_out,
    uint64_t *err_buf_out,
    uint64_t *err_len_out
) {
    if (json_buf_out == NULL || json_len_out == NULL) {
        set_err_msg("null output pointer", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    *json_buf_out = 0U;
    *json_len_out = 0U;
    void *ptr = NULL;
    uint64_t lib_id = 0U;
    bd_vtable_t vt;
    if (!handle_acquire_call(g_reg.scopes, scope_id, &ptr, &lib_id, &vt)) {
        set_err_msg("invalid scope handle", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    dagger_bytes_t json = { NULL, 0U };
    dagger_error_t *err = NULL;
    dagger_status_t st = vt.scope_export_observability((const dagger_scope_t *)ptr, &json, &err);
    set_err_from_native(&vt, err, err_buf_out, err_len_out);
    if (st == DAGGER_OK) {
        *json_buf_out = move_dagger_bytes_to_buf(&vt, &json, json_len_out);
    } else if (json.data != NULL) {
        vt.bytes_free(&json);
    }
    lib_release_call(lib_id);
    return (int32_t)st;
}

BLOOD_DAGGER_EXPORT int32_t blood_dagger_execute_graphql_scoped(
    uint64_t client_id,
    uint64_t scope_id,
    const uint8_t *query_ptr,
    size_t query_len,
    uint64_t *resp_buf_out,
    uint64_t *resp_len_out,
    uint64_t *receipt_buf_out,
    uint64_t *receipt_len_out,
    uint64_t *err_buf_out,
    uint64_t *err_len_out
) {
    if (resp_buf_out == NULL || resp_len_out == NULL || receipt_buf_out == NULL || receipt_len_out == NULL) {
        set_err_msg("null output pointer", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    *resp_buf_out = 0U;
    *resp_len_out = 0U;
    *receipt_buf_out = 0U;
    *receipt_len_out = 0U;
    void *cptr = NULL, *sptr = NULL;
    uint64_t lib_id = 0U;
    bd_vtable_t vt;
    int32_t aff_err = 0;
    if (!handle_acquire_with_opt_peer(
            g_reg.clients, client_id, g_reg.scopes, scope_id, true,
            &cptr, &sptr, &lib_id, &vt, &aff_err, err_buf_out, err_len_out)) {
        return aff_err;
    }
    dagger_bytes_t resp = { NULL, 0U };
    dagger_bytes_t receipt = { NULL, 0U };
    dagger_error_t *err = NULL;
    dagger_status_t st = vt.execute_graphql_scoped(
        (dagger_client_t *)cptr,
        (dagger_scope_t *)sptr,
        (const char *)query_ptr,
        query_len,
        &resp,
        &receipt,
        &err
    );
    *resp_buf_out = move_dagger_bytes_to_buf(&vt, &resp, resp_len_out);
    /* Always return cancel receipt JSON even on non-OK status. */
    *receipt_buf_out = move_dagger_bytes_to_buf(&vt, &receipt, receipt_len_out);
    set_err_from_native(&vt, err, err_buf_out, err_len_out);
    lib_release_call(lib_id);
    return (int32_t)st;
}

BLOOD_DAGGER_EXPORT int32_t blood_dagger_scope_shutdown(
    uint64_t scope_id,
    uint64_t shutdown_deadline_ms,
    uint64_t settle_ms,
    uint64_t cancel_ms,
    uint64_t abort_ms,
    uint64_t finalize_ms,
    uint64_t release_ms,
    uint64_t *receipt_buf_out,
    uint64_t *receipt_len_out,
    uint64_t *err_buf_out,
    uint64_t *err_len_out
) {
    if (receipt_buf_out == NULL || receipt_len_out == NULL) {
        set_err_msg("null output pointer", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    *receipt_buf_out = 0U;
    *receipt_len_out = 0U;
    void *ptr = NULL;
    uint64_t lib_id = 0U;
    bd_vtable_t vt;
    if (!handle_acquire_call(g_reg.scopes, scope_id, &ptr, &lib_id, &vt)) {
        set_err_msg("invalid scope handle", err_buf_out, err_len_out);
        return DAGGER_ERR_INVALID_ARG;
    }
    dagger_scope_shutdown_options_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.struct_size = sizeof(opts);
    opts.flags = 0U;
    opts.shutdown_deadline_ms = shutdown_deadline_ms;
    opts.settle_ms = settle_ms;
    opts.cancel_ms = cancel_ms;
    opts.abort_ms = abort_ms;
    opts.finalize_ms = finalize_ms;
    opts.release_ms = release_ms;

    dagger_bytes_t receipt = { NULL, 0U };
    dagger_error_t *err = NULL;
    dagger_status_t st = vt.scope_shutdown((dagger_scope_t *)ptr, &opts, &receipt, &err);
    /* Always return receipt JSON even on non-OK status. */
    *receipt_buf_out = move_dagger_bytes_to_buf(&vt, &receipt, receipt_len_out);
    set_err_from_native(&vt, err, err_buf_out, err_len_out);
    lib_release_call(lib_id);
    return (int32_t)st;
}

BLOOD_DAGGER_EXPORT void blood_dagger_scope_free(uint64_t scope_id) {
    void *ptr = NULL;
    uint64_t lib_id = 0U;
    bd_vtable_t vt;
    if (!handle_take_for_close(g_reg.scopes, scope_id, &ptr, &lib_id, &vt)) {
        return;
    }
    if (ptr != NULL) {
        vt.scope_free((dagger_scope_t *)ptr);
    }
    lib_release_call(lib_id);
}
