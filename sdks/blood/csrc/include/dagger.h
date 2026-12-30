#ifndef CKODEX_DAGGER_H
#define CKODEX_DAGGER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DAGGER_ABI_MAJOR 1U
#define DAGGER_ABI_MINOR 2U
#define DAGGER_ABI_PATCH 0U

#define DAGGER_SECRET_MAX_BYTES 128000U
#define DAGGER_OPTIONS_MAX_STRUCT_SIZE 4096U

typedef enum dagger_status {
    DAGGER_OK = 0,
    DAGGER_ERR_INVALID_ARG = 1,
    DAGGER_ERR_STRUCT_SIZE = 2,
    DAGGER_ERR_UNKNOWN_FLAGS = 3,
    DAGGER_ERR_FIPS_POST_FAILED = 4,
    DAGGER_ERR_CRYPTO_POLICY_VIOLATION = 5,
    DAGGER_ERR_SECRET_TOO_LARGE = 6,
    DAGGER_ERR_SECRET_URI_INVALID = 7,
    DAGGER_ERR_SPIFFE_UNAVAILABLE = 8,
    DAGGER_ERR_OIDC_FORBIDDEN = 9,
    DAGGER_ERR_SLSA_UNVERIFIED = 10,
    DAGGER_ERR_CANCELLED = 11,
    DAGGER_ERR_IO = 12,
    DAGGER_ERR_INTERNAL = 13,
    /* LIBDAGGER_1.1: Leased Scope error codes (I1-I12) */
    DAGGER_ERR_SCOPE_DRAINING = 14,
    DAGGER_ERR_SCOPE_BUDGET_EXHAUSTED = 15,
    DAGGER_ERR_SCOPE_QUARANTINED = 16,
    DAGGER_ERR_SCOPE_AUTHORITY_VIOLATION = 17
} dagger_status_t;

typedef enum dagger_scope_phase {
    DAGGER_SCOPE_PHASE_DECLARED = 0,
    DAGGER_SCOPE_PHASE_RESOLVING = 1,
    DAGGER_SCOPE_PHASE_VERIFIED = 2,
    DAGGER_SCOPE_PHASE_READY = 3,
    DAGGER_SCOPE_PHASE_SERVING = 4,
    DAGGER_SCOPE_PHASE_DRAINING = 5,
    DAGGER_SCOPE_PHASE_CLOSED = 6
} dagger_scope_phase_t;

typedef enum dagger_cancel_cause {
    DAGGER_CANCEL_CAUSE_NONE = 0,
    DAGGER_CANCEL_CAUSE_DEADLINE = 1,
    DAGGER_CANCEL_CAUSE_PARENT_CANCELLED = 2,
    DAGGER_CANCEL_CAUSE_SHUTDOWN = 3,
    DAGGER_CANCEL_CAUSE_BUDGET_EXHAUSTED = 4,
    DAGGER_CANCEL_CAUSE_DRIFT = 5,
    DAGGER_CANCEL_CAUSE_REVOKED = 6,
    DAGGER_CANCEL_CAUSE_QUARANTINE = 7
} dagger_cancel_cause_t;

typedef enum dagger_cancel_level {
    DAGGER_CANCEL_LEVEL_SOFT = 1,
    DAGGER_CANCEL_LEVEL_HARD = 2
} dagger_cancel_level_t;

typedef enum dagger_pool_tier {
    DAGGER_POOL_ISOLATED_PR_RO = 0,
    DAGGER_POOL_PROTECTED_RW = 1
} dagger_pool_tier_t;

typedef enum dagger_crypto_profile {
    /* Pure CNSA 2.0: TLSv1.3 + TLS_AES_256_GCM_SHA384 + MLKEM1024 + ML-DSA-87 + SHA-384 */
    DAGGER_CRYPTO_CNSA2_STRICT = 1,
    /* Transitional X.509/OIDC derogation: SecP384r1MLKEM1024 + ECDSA-P384-SHA384/RSA>=3072 */
    DAGGER_CRYPTO_CNSA2_TRANSITIONAL_X509 = 2
} dagger_crypto_profile_t;

/* Opaque handles: zero exposed struct layouts across ABI boundaries.
 * Library affinity (D-02): opaque handles (dagger_client_t, dagger_cancel_token_t,
 * dagger_handle_t, dagger_scope_t) are bound to the native library instance/backend
 * that created them and MUST NOT be passed across different library instances or backends. */
typedef struct dagger_client dagger_client_t;
typedef struct dagger_query_builder dagger_query_builder_t;
typedef struct dagger_handle dagger_handle_t;
typedef struct dagger_cancel_token dagger_cancel_token_t;
typedef struct dagger_error dagger_error_t;
typedef struct dagger_scope dagger_scope_t;

typedef struct dagger_bytes {
    const uint8_t *data;
    size_t len;
} dagger_bytes_t;

typedef struct dagger_fips_info {
    uint32_t fips_version;
    bool post_verified;
    dagger_crypto_profile_t active_profile;
    const char *module_name;
} dagger_fips_info_t;

/* Extensible options structs: callers must zero-init and set struct_size = sizeof(*opts).
 * Readable-buffer precondition (D-14): callers passing an options struct MUST provide at
 * least sizeof(size_t) readable bytes, and when struct_size >= sizeof(v1_struct), at least
 * struct_size readable bytes. Implementations accept
 * sizeof(v1_struct) <= struct_size <= DAGGER_OPTIONS_MAX_STRUCT_SIZE and reject any
 * non-zero trailing byte beyond known fields with DAGGER_ERR_STRUCT_SIZE. */
typedef struct dagger_init_options {
    size_t struct_size;
    uint64_t flags;
    dagger_crypto_profile_t crypto_profile;
    bool require_fips_post;
    bool simulate_post_failure;
    const char *trusted_root_path;
} dagger_init_options_t;

typedef struct dagger_client_options {
    size_t struct_size;
    uint64_t flags;
    const char *engine_uri;
    const char *spiffe_socket_path;
    const char *ca_pem_path;
    const char *oidc_jwks_path;
    bool allow_private_network_issuer;
} dagger_client_options_t;

typedef struct dagger_secret_options {
    size_t struct_size;
    uint64_t flags;
    const char *provider_uri;
    const char *cache_key;
    const uint8_t *plaintext;
    size_t plaintext_len;
} dagger_secret_options_t;

typedef struct dagger_verify_options {
    size_t struct_size;
    uint64_t flags;
    const char *artifact_digest_ref;
    const char *bundle_path;
    const char *trusted_root_path;
    bool require_offline;
} dagger_verify_options_t;

typedef struct dagger_event {
    uint64_t request_id;
    dagger_status_t status;
    dagger_bytes_t payload;
} dagger_event_t;

/* LIBDAGGER_1.1: Leased Scope options & status structs (naturally aligned). */
typedef struct dagger_scope_options {
    size_t struct_size;
    uint64_t flags;
    const char *lease_id;
    const char *scope_urn;
    const char *capability_lock_sha384;
    const char *policy_bundle_sha384;
    const char *reset_evidence_json;
    uint64_t deadline_ms;
    uint64_t evidence_deadline_ms;
    uint64_t heartbeat_interval_ms;
    uint64_t budget_wall_ms;
    uint64_t budget_output_bytes;
    uint32_t budget_steps;
    uint32_t budget_checkpoints;
    uint32_t budget_branches;
    dagger_pool_tier_t allowed_pool;
    dagger_cancel_cause_t last_shutdown_cause;
    bool allow_network;
} dagger_scope_options_t;

typedef struct dagger_scope_derive_options {
    size_t struct_size;
    uint64_t flags;
    const char *child_lease_id;
    const char *child_scope_urn;
    uint64_t deadline_ms;
    uint64_t evidence_deadline_ms;
    uint64_t budget_wall_ms;
    uint64_t budget_output_bytes;
    uint32_t budget_steps;
    uint32_t budget_checkpoints;
    uint32_t budget_branches;
    dagger_pool_tier_t allowed_pool;
    bool allow_network;
} dagger_scope_derive_options_t;

typedef struct dagger_scope_shutdown_options {
    size_t struct_size;
    uint64_t flags;
    uint64_t shutdown_deadline_ms;
    uint64_t settle_ms;
    uint64_t cancel_ms;
    uint64_t abort_ms;
    uint64_t finalize_ms;
    uint64_t release_ms;
} dagger_scope_shutdown_options_t;

typedef struct dagger_scope_status {
    dagger_scope_phase_t phase;
    dagger_cancel_cause_t first_cause;
    dagger_cancel_cause_t effective_cause;
    dagger_cancel_level_t cancel_level;
    uint64_t deadline_remaining_ms;
    uint64_t budget_wall_ms_remaining;
    uint64_t budget_output_bytes_remaining;
    uint32_t budget_steps_remaining;
    uint32_t heartbeat_missed;
    uint32_t open_children;
    bool cancelled;
} dagger_scope_status_t;

typedef void (*dagger_eval_complete_cb)(
    void *userdata,
    dagger_status_t status,
    dagger_bytes_t result,
    dagger_error_t *err
);

typedef void (*dagger_log_cb)(
    void *userdata,
    const uint8_t *line,
    size_t line_len
);

/* ABI and cryptographic lifecycle */
uint32_t dagger_abi_version(void);

dagger_status_t dagger_init(
    const dagger_init_options_t *opts,
    dagger_error_t **err_out
);

dagger_status_t dagger_fips_status(
    dagger_fips_info_t *info_out,
    dagger_error_t **err_out
);

/* Client session and event loop integration */
dagger_status_t dagger_client_open(
    const dagger_client_options_t *opts,
    dagger_client_t **client_out,
    dagger_error_t **err_out
);

/* Concurrent-close admission safety (D-01): dagger_client_close revokes new admissions,
 * cancels and joins the async submit worker, and defers releasing OS descriptors and
 * secrets until any concurrently admitted FFI call returns (close itself does not block
 * on unrelated in-flight calls). Double-close is a safe no-op (NULL is ignored; callers
 * must not race a second close after the client allocation itself has been freed by the
 * first close). */
void dagger_client_close(dagger_client_t *client);

int dagger_client_poll_fd(const dagger_client_t *client);

/* LIBDAGGER_1.2: Returns a native waitable manual-reset Win32 Event HANDLE on Windows
 * (signaled whenever the pending event queue is non-empty or on shutdown), or NULL on
 * POSIX / invalid client.
 * Borrowed lifetime (D-09): the returned HANDLE is borrowed and valid only while the
 * client remains open; it is signaled on shutdown. Callers MUST NOT wait on the handle
 * concurrently with dagger_client_close without external synchronization or DuplicateHandle. */
void *dagger_client_wait_handle(const dagger_client_t *client);

dagger_status_t dagger_client_drain_events(
    dagger_client_t *client,
    dagger_event_t *events_out,
    size_t max_events,
    size_t *count_out,
    dagger_error_t **err_out
);

dagger_status_t dagger_client_set_secret(
    dagger_client_t *client,
    const dagger_secret_options_t *opts,
    dagger_handle_t **secret_handle_out,
    dagger_error_t **err_out
);

/* GraphQL query builder & execution */
dagger_status_t dagger_query_builder_new(
    dagger_query_builder_t **builder_out,
    dagger_error_t **err_out
);

dagger_status_t dagger_query_builder_select(
    dagger_query_builder_t *builder,
    const char *field_name,
    dagger_error_t **err_out
);

dagger_status_t dagger_query_builder_arg_str(
    dagger_query_builder_t *builder,
    const char *arg_name,
    const char *arg_value,
    dagger_error_t **err_out
);

dagger_status_t dagger_query_builder_build(
    const dagger_query_builder_t *builder,
    dagger_bytes_t *graphql_out,
    dagger_error_t **err_out
);

void dagger_query_builder_free(dagger_query_builder_t *builder);

dagger_status_t dagger_execute_graphql(
    dagger_client_t *client,
    const char *graphql_query,
    size_t query_len,
    const dagger_cancel_token_t *cancel_token,
    dagger_bytes_t *response_out,
    dagger_error_t **err_out
);

/* Preserved LIBDAGGER_1.0 synchronous contract: executes on the calling thread and invokes
 * on_log/on_complete before returning. Use dagger_eval_submit (LIBDAGGER_1.2) for non-blocking
 * asynchronous submission delivering completions and failures through the event queue. */
dagger_status_t dagger_eval_async(
    dagger_client_t *client,
    const char *graphql_query,
    size_t query_len,
    const dagger_cancel_token_t *cancel_token,
    dagger_eval_complete_cb on_complete,
    dagger_log_cb on_log,
    void *userdata,
    dagger_error_t **err_out
);

/* LIBDAGGER_1.2: Non-blocking asynchronous GraphQL submission. Returns immediately with a
 * monotonic request_id; both success and failure outcomes are queued for dagger_client_drain_events
 * and wake dagger_client_poll_fd (POSIX) / dagger_client_wait_handle (Windows). */
dagger_status_t dagger_eval_submit(
    dagger_client_t *client,
    const char *graphql_query,
    size_t query_len,
    const dagger_cancel_token_t *cancel_token,
    uint64_t *request_id_out,
    dagger_error_t **err_out
);

/* Cancellation */
dagger_status_t dagger_cancel_token_new(
    dagger_cancel_token_t **token_out,
    dagger_error_t **err_out
);

void dagger_cancel_token_cancel(dagger_cancel_token_t *token);

void dagger_cancel_token_free(dagger_cancel_token_t *token);

/* Offline OCI 1.1 & SLSA Level 3 verification */
dagger_status_t dagger_verify_artifact(
    dagger_client_t *client,
    const dagger_verify_options_t *opts,
    dagger_error_t **err_out
);

/* LIBDAGGER_1.1: Leased Scope lifecycle, propagation, observability & shutdown */
dagger_status_t dagger_scope_boot(
    const dagger_scope_options_t *opts,
    dagger_scope_t **scope_out,
    dagger_bytes_t *receipt_json_out,
    dagger_error_t **err_out
);

dagger_status_t dagger_scope_derive(
    dagger_scope_t *parent,
    const dagger_scope_derive_options_t *opts,
    dagger_scope_t **child_out,
    dagger_error_t **err_out
);

dagger_status_t dagger_scope_cancel(
    dagger_scope_t *scope,
    dagger_cancel_cause_t cause,
    dagger_cancel_level_t level,
    const char *detail,
    dagger_error_t **err_out
);

dagger_status_t dagger_scope_heartbeat(
    dagger_scope_t *scope,
    bool acked,
    bool remote_revoked,
    dagger_error_t **err_out
);

dagger_status_t dagger_scope_status(
    const dagger_scope_t *scope,
    dagger_scope_status_t *status_out,
    dagger_error_t **err_out
);

dagger_status_t dagger_scope_export_observability(
    const dagger_scope_t *scope,
    dagger_bytes_t *json_out,
    dagger_error_t **err_out
);

dagger_status_t dagger_execute_graphql_scoped(
    dagger_client_t *client,
    dagger_scope_t *scope,
    const char *graphql_query,
    size_t query_len,
    dagger_bytes_t *response_out,
    dagger_bytes_t *cancel_receipt_out,
    dagger_error_t **err_out
);

dagger_status_t dagger_scope_shutdown(
    dagger_scope_t *scope,
    const dagger_scope_shutdown_options_t *opts,
    dagger_bytes_t *receipt_json_out,
    dagger_error_t **err_out
);

void dagger_scope_free(dagger_scope_t *scope);

/* Memory and error disposal (never call host free() directly) */
void dagger_handle_release(dagger_handle_t *handle);

void dagger_bytes_free(dagger_bytes_t *bytes);

const char *dagger_error_message(const dagger_error_t *err);

void dagger_error_free(dagger_error_t *err);

#ifdef __cplusplus
}
#endif

#endif /* CKODEX_DAGGER_H */
