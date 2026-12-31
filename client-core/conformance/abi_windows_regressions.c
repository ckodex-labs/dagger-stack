/* abi_windows_regressions.c - black-box Win32/Winsock2 regression gate for libdagger's C ABI. */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include "dagger.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define QUERY "{version}"
#define BACKLOG_EVALS 65600L
#define OVERFLOW_EVALS 4200L
#define DEFAULT_TIMEOUT_MS 120000UL

static SOCKET g_listen_sock = INVALID_SOCKET;
static volatile LONG g_delay_ms = 0;
static volatile LONG g_server_stop = 0;
static HANDLE g_server_thread = NULL;
static char g_uri[64];

static double now_s(void) {
    LARGE_INTEGER freq, counter;
    if (!QueryPerformanceFrequency(&freq) || freq.QuadPart == 0) {
        return (double)GetTickCount64() / 1000.0;
    }
    QueryPerformanceCounter(&counter);
    return (double)counter.QuadPart / (double)freq.QuadPart;
}

static void setup_failed(const char *what) {
    fprintf(stderr, "setup failed: %s\n", what);
    fflush(stderr);
    ExitProcess(2);
}

static int ascii_lower(int c) {
    if (c >= 'A' && c <= 'Z') {
        return c + ('a' - 'A');
    }
    return c;
}

static const char *find_ci(const char *haystack, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0) {
        return haystack;
    }
    for (const char *p = haystack; *p != '\0'; p++) {
        size_t i = 0;
        while (i < nlen && p[i] != '\0' && ascii_lower((unsigned char)p[i]) == ascii_lower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) {
            return p;
        }
    }
    return NULL;
}

static void serve_one(SOCKET c) {
    static const char resp[] =
        "HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"data\":{}}";
    char b[4096];
    size_t n = 0;
    while (n < sizeof b - 1) {
        int k = recv(c, b + n, (int)(sizeof b - 1 - n), 0);
        if (k <= 0) {
            break;
        }
        n += (size_t)k;
        b[n] = '\0';
        const char *end = strstr(b, "\r\n\r\n");
        if (end == NULL) {
            continue;
        }
        const char *cl = find_ci(b, "content-length:");
        size_t body = cl != NULL ? (size_t)strtoul(cl + 15, NULL, 10) : 0;
        if (n >= (size_t)(end + 4 - b) + body) {
            break;
        }
    }
    LONG delay = InterlockedCompareExchange(&g_delay_ms, 0, 0);
    if (delay > 0) {
        Sleep((DWORD)delay);
    }
    (void)send(c, resp, (int)(sizeof resp - 1), 0);
    closesocket(c);
}

static DWORD WINAPI serve_thread(LPVOID arg) {
    (void)arg;
    while (InterlockedCompareExchange(&g_server_stop, 0, 0) == 0) {
        SOCKET c = accept(g_listen_sock, NULL, NULL);
        if (c == INVALID_SOCKET) {
            if (InterlockedCompareExchange(&g_server_stop, 0, 0) != 0) {
                break;
            }
            continue;
        }
        serve_one(c);
    }
    return 0;
}

static void stop_loopback_server(void) {
    InterlockedExchange(&g_server_stop, 1);
    if (g_listen_sock != INVALID_SOCKET) {
        closesocket(g_listen_sock);
        g_listen_sock = INVALID_SOCKET;
    }
    if (g_server_thread != NULL) {
        WaitForSingleObject(g_server_thread, 2000);
        CloseHandle(g_server_thread);
        g_server_thread = NULL;
    }
}

static dagger_init_options_t init_opts(void) {
    dagger_init_options_t o;
    memset(&o, 0, sizeof o);
    o.struct_size = sizeof o;
    o.crypto_profile = DAGGER_CRYPTO_CNSA2_STRICT;
    return o;
}

static void init_lib(void) {
    dagger_init_options_t o = init_opts();
    dagger_error_t *err = NULL;
    if (dagger_init(&o, &err) != DAGGER_OK) {
        dagger_error_free(err);
        setup_failed("dagger_init");
    }
    dagger_error_free(err);
}

static dagger_client_t *open_loopback_client(int delay_ms) {
    WSADATA wsa;
    struct sockaddr_in a;
    int len = (int)sizeof a;
    dagger_error_t *err = NULL;
    dagger_client_t *c = NULL;

    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        setup_failed("WSAStartup");
    }
    InterlockedExchange(&g_delay_ms, (LONG)delay_ms);
    InterlockedExchange(&g_server_stop, 0);

    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    g_listen_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (g_listen_sock == INVALID_SOCKET ||
        bind(g_listen_sock, (struct sockaddr *)&a, (int)sizeof a) != 0 ||
        listen(g_listen_sock, 512) != 0 ||
        getsockname(g_listen_sock, (struct sockaddr *)&a, &len) != 0) {
        setup_failed("loopback server");
    }

    g_server_thread = CreateThread(NULL, 0, serve_thread, NULL, 0, NULL);
    if (g_server_thread == NULL) {
        setup_failed("CreateThread");
    }

    snprintf(g_uri, sizeof g_uri, "http://127.0.0.1:%u/query", (unsigned)ntohs(a.sin_port));

    init_lib();
    dagger_client_options_t co;
    memset(&co, 0, sizeof co);
    co.struct_size = sizeof co;
    co.engine_uri = g_uri;
    if (dagger_client_open(&co, &c, &err) != DAGGER_OK || c == NULL) {
        dagger_error_free(err);
        setup_failed("dagger_client_open");
    }
    dagger_error_free(err);
    return c;
}

static size_t drain_all(dagger_client_t *c) {
    dagger_event_t ev[256] = {0};
    size_t total = 0;
    size_t n;
    do {
        dagger_error_t *err = NULL;
        n = 0;
        if (dagger_client_drain_events(c, ev, 256, &n, &err) != DAGGER_OK) {
            dagger_error_free(err);
            break;
        }
        dagger_error_free(err);
        for (size_t i = 0; i < n; i++) {
            dagger_bytes_free(&ev[i].payload);
        }
        total += n;
    } while (n > 0);
    return total;
}

static size_t drain_settled(dagger_client_t *c, int quiet_ms) {
    size_t total = 0;
    double last = now_s();
    while (now_s() - last < (double)quiet_ms / 1000.0) {
        size_t n = drain_all(c);
        if (n > 0) {
            last = now_s();
        }
        total += n;
        Sleep(1);
    }
    return total;
}

static HANDLE client_wait_handle(const dagger_client_t *c) {
    void *raw = dagger_client_wait_handle(c);
    if (raw == NULL) {
        return NULL;
    }
    return (HANDLE)raw;
}

static int case_win_backlog_65600_does_not_hang(void) {
    dagger_client_t *c = open_loopback_client(0);
    for (long i = 1; i <= BACKLOG_EVALS; i++) {
        dagger_error_t *err = NULL;
        dagger_status_t s = dagger_eval_async(c, QUERY, sizeof QUERY - 1, NULL, NULL, NULL, NULL, &err);
        dagger_error_free(err);
        if (s != DAGGER_OK) {
            printf("  call %ld returned status %d\n", i, (int)s);
            dagger_client_close(c);
            stop_loopback_server();
            return 1;
        }
    }
    (void)drain_settled(c, 200);
    dagger_client_close(c);
    stop_loopback_server();
    return 0;
}

static int case_win_wait_handle_matches_queue(void) {
    dagger_client_t *c = open_loopback_client(0);
    HANDLE h = client_wait_handle(c);
    if (h == NULL || h == INVALID_HANDLE_VALUE) {
        printf("  dagger_client_wait_handle returned NULL/INVALID_HANDLE_VALUE\n");
        dagger_client_close(c);
        stop_loopback_server();
        return 1;
    }

    for (long i = 0; i < OVERFLOW_EVALS; i++) {
        dagger_error_t *err = NULL;
        dagger_status_t s = dagger_eval_async(c, QUERY, sizeof QUERY - 1, NULL, NULL, NULL, NULL, &err);
        dagger_error_free(err);
        if (s != DAGGER_OK) {
            printf("  overflow eval %ld returned status %d\n", i, (int)s);
            dagger_client_close(c);
            stop_loopback_server();
            return 1;
        }
    }

    size_t drained = drain_settled(c, 200);
    if (drained == 0) {
        printf("  no event was delivered\n");
        dagger_client_close(c);
        stop_loopback_server();
        return 1;
    }

    DWORD w0 = WaitForSingleObject(h, 0);
    if (w0 != WAIT_TIMEOUT) {
        printf("  drained %llu events, queue empty, wait handle returned %lu (want WAIT_TIMEOUT)\n",
               (unsigned long long)drained, (unsigned long)w0);
        dagger_client_close(c);
        stop_loopback_server();
        return 1;
    }

    dagger_error_t *err = NULL;
    uint64_t req_id = 0;
    dagger_status_t s = dagger_eval_submit(c, QUERY, sizeof QUERY - 1, NULL, &req_id, &err);
    dagger_error_free(err);
    if (s != DAGGER_OK || req_id == 0) {
        printf("  dagger_eval_submit returned status %d req_id %llu\n",
               (int)s, (unsigned long long)req_id);
        dagger_client_close(c);
        stop_loopback_server();
        return 1;
    }

    DWORD w1 = WaitForSingleObject(h, 2000);
    if (w1 != WAIT_OBJECT_0) {
        printf("  wait handle did not signal after new event (got %lu)\n", (unsigned long)w1);
        dagger_client_close(c);
        stop_loopback_server();
        return 1;
    }

    size_t second = drain_settled(c, 100);
    DWORD w2 = WaitForSingleObject(h, 0);
    if (second != 1 || w2 != WAIT_TIMEOUT) {
        printf("  second drain=%llu w2=%lu (want 1 and WAIT_TIMEOUT)\n",
               (unsigned long long)second, (unsigned long)w2);
        dagger_client_close(c);
        stop_loopback_server();
        return 1;
    }

    dagger_client_close(c);
    stop_loopback_server();
    return 0;
}

static int case_win_eval_submit_is_async(void) {
    dagger_client_t *c = open_loopback_client(1000);
    HANDLE h = client_wait_handle(c);
    if (h == NULL || h == INVALID_HANDLE_VALUE) {
        printf("  dagger_client_wait_handle returned NULL/INVALID_HANDLE_VALUE\n");
        dagger_client_close(c);
        stop_loopback_server();
        return 1;
    }

    dagger_error_t *err = NULL;
    uint64_t req_id = 0;
    double t0 = now_s();
    dagger_status_t s = dagger_eval_submit(c, QUERY, sizeof QUERY - 1, NULL, &req_id, &err);
    double dt = now_s() - t0;
    dagger_error_free(err);
    if (s != DAGGER_OK || req_id == 0 || dt >= 0.25) {
        printf("  status %d req_id %llu after %.3f s\n",
               (int)s, (unsigned long long)req_id, dt);
        dagger_client_close(c);
        stop_loopback_server();
        return 1;
    }

    DWORD w = WaitForSingleObject(h, 5000);
    if (w != WAIT_OBJECT_0) {
        printf("  wait handle never signaled (got %lu)\n", (unsigned long)w);
        dagger_client_close(c);
        stop_loopback_server();
        return 1;
    }

    dagger_event_t ev = {0};
    size_t n = 0;
    err = NULL;
    s = dagger_client_drain_events(c, &ev, 1, &n, &err);
    dagger_error_free(err);
    if (s != DAGGER_OK || n != 1 || ev.request_id != req_id || ev.status != DAGGER_OK) {
        printf("  drain mismatch: s=%d n=%llu req_id=%llu (want %llu) ev.status=%d\n",
               (int)s, (unsigned long long)n,
               n > 0 ? (unsigned long long)ev.request_id : 0ULL,
               (unsigned long long)req_id,
               n > 0 ? (int)ev.status : -1);
        if (n == 1) {
            dagger_bytes_free(&ev.payload);
        }
        dagger_client_close(c);
        stop_loopback_server();
        return 1;
    }
    dagger_bytes_free(&ev.payload);
    dagger_client_close(c);
    stop_loopback_server();
    return 0;
}

static int case_win_eval_submit_queues_failure_event(void) {
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        setup_failed("WSAStartup");
    }
    init_lib();

    dagger_error_t *err = NULL;
    dagger_client_options_t co;
    memset(&co, 0, sizeof co);
    co.struct_size = sizeof co;
    co.engine_uri = "http://127.0.0.1:1/query";

    dagger_client_t *c = NULL;
    if (dagger_client_open(&co, &c, &err) != DAGGER_OK || c == NULL) {
        dagger_error_free(err);
        setup_failed("dagger_client_open port 1");
    }
    dagger_error_free(err);

    HANDLE h = client_wait_handle(c);
    if (h == NULL || h == INVALID_HANDLE_VALUE) {
        printf("  dagger_client_wait_handle returned NULL/INVALID_HANDLE_VALUE\n");
        dagger_client_close(c);
        return 1;
    }

    uint64_t req_id = 0;
    err = NULL;
    dagger_status_t s = dagger_eval_submit(c, QUERY, sizeof QUERY - 1, NULL, &req_id, &err);
    dagger_error_free(err);
    if (s != DAGGER_OK || req_id == 0) {
        printf("  dagger_eval_submit returned status %d req_id %llu\n",
               (int)s, (unsigned long long)req_id);
        dagger_client_close(c);
        return 1;
    }

    DWORD w = WaitForSingleObject(h, 5000);
    if (w != WAIT_OBJECT_0) {
        printf("  failure did not signal wait handle (got %lu)\n", (unsigned long)w);
        dagger_client_close(c);
        return 1;
    }

    dagger_event_t ev = {0};
    size_t n = 0;
    err = NULL;
    s = dagger_client_drain_events(c, &ev, 1, &n, &err);
    dagger_error_free(err);
    if (s != DAGGER_OK || n != 1 || ev.request_id != req_id) {
        printf("  drain mismatch: s=%d n=%llu req_id=%llu (want %llu)\n",
               (int)s, (unsigned long long)n,
               n > 0 ? (unsigned long long)ev.request_id : 0ULL,
               (unsigned long long)req_id);
        if (n == 1) {
            dagger_bytes_free(&ev.payload);
        }
        dagger_client_close(c);
        return 1;
    }
    if (ev.status == DAGGER_OK) {
        printf("  expected non-zero error status, got status=%d len=%llu\n",
               (int)ev.status, (unsigned long long)ev.payload.len);
        dagger_bytes_free(&ev.payload);
        dagger_client_close(c);
        return 1;
    }
    dagger_bytes_free(&ev.payload);
    dagger_client_close(c);
    return 0;
}

static int case_win_struct_size_extensibility(void) {
    struct {
        dagger_init_options_t o;
        uint64_t added;
    } v2;
    dagger_error_t *err = NULL;

    memset(&v2, 0, sizeof v2);
    v2.o = init_opts();
    v2.o.struct_size = sizeof v2;
    dagger_status_t s = dagger_init(&v2.o, &err);
    dagger_error_free(err);
    if (s != DAGGER_OK) {
        printf("  +8 zero bytes: status %d\n", (int)s);
        return 1;
    }

    err = NULL;
    v2.added = 1U;
    s = dagger_init(&v2.o, &err);
    dagger_error_free(err);
    if (s != DAGGER_ERR_STRUCT_SIZE) {
        printf("  +8 nonzero bytes: status %d (want %d)\n", (int)s, (int)DAGGER_ERR_STRUCT_SIZE);
        return 1;
    }

    const size_t bad[] = {
        0U,
        sizeof(dagger_init_options_t) - 1U,
        ((size_t)1U) << 40,
        SIZE_MAX
    };
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
        dagger_init_options_t o = init_opts();
        err = NULL;
        o.struct_size = bad[i];
        s = dagger_init(&o, &err);
        dagger_error_free(err);
        if (s != DAGGER_ERR_STRUCT_SIZE) {
            printf("  struct_size %llu: status %d (want %d)\n",
                   (unsigned long long)bad[i], (int)s, (int)DAGGER_ERR_STRUCT_SIZE);
            return 1;
        }
    }
    return 0;
}

struct test_case {
    const char *name;
    int (*run)(void);
    DWORD timeout_ms;
};

static const struct test_case CASES[] = {
    {"win_backlog_65600_does_not_hang", case_win_backlog_65600_does_not_hang, DEFAULT_TIMEOUT_MS},
    {"win_wait_handle_matches_queue", case_win_wait_handle_matches_queue, DEFAULT_TIMEOUT_MS},
    {"win_eval_submit_is_async", case_win_eval_submit_is_async, 30000UL},
    {"win_eval_submit_queues_failure_event", case_win_eval_submit_queues_failure_event, 30000UL},
    {"win_struct_size_extensibility", case_win_struct_size_extensibility, 30000UL},
};
#define N_CASES (sizeof CASES / sizeof *CASES)

static int run_case_child(size_t idx) {
    char exe_path[MAX_PATH];
    DWORD plen = GetModuleFileNameA(NULL, exe_path, (DWORD)sizeof exe_path);
    if (plen == 0 || plen >= (DWORD)sizeof exe_path) {
        return 2;
    }
    char cmdline[MAX_PATH + 128];
    int written = snprintf(cmdline, sizeof cmdline, "\"%s\" --case %s", exe_path, CASES[idx].name);
    if (written <= 0 || (size_t)written >= sizeof cmdline) {
        return 2;
    }

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = (DWORD)sizeof si;
    memset(&pi, 0, sizeof pi);

    if (!CreateProcessA(exe_path, cmdline, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
        fprintf(stderr, "CreateProcessA failed: %lu\n", (unsigned long)GetLastError());
        return 2;
    }

    DWORD wait_rc = WaitForSingleObject(pi.hProcess, CASES[idx].timeout_ms);
    int code = 1;
    int hung = 0;
    if (wait_rc == WAIT_TIMEOUT) {
        hung = 1;
        (void)TerminateProcess(pi.hProcess, 1U);
        (void)WaitForSingleObject(pi.hProcess, 2000);
        code = 1;
    } else if (wait_rc == WAIT_OBJECT_0) {
        DWORD exit_code = 1;
        if (GetExitCodeProcess(pi.hProcess, &exit_code)) {
            code = (exit_code == 0U) ? 0 : (exit_code == 2U ? 2 : 1);
        }
    } else {
        code = 2;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    printf("%-40s %s%s\n",
           CASES[idx].name,
           code == 0 ? "PASS" : (code == 2 ? "SETUP" : "FAIL"),
           hung ? " (hang)" : "");
    fflush(stdout);
    return code;
}

static int find_case(const char *name, size_t *out_idx) {
    for (size_t i = 0; i < N_CASES; i++) {
        if (strcmp(name, CASES[i].name) == 0) {
            *out_idx = i;
            return 1;
        }
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "--case") == 0) {
        size_t idx = 0;
        if (!find_case(argv[2], &idx)) {
            fprintf(stderr, "unknown case: %s\n", argv[2]);
            return 2;
        }
        int r = CASES[idx].run();
        fflush(stdout);
        fflush(stderr);
        return r;
    }

    int worst = 0;
    if (argc == 1) {
        for (size_t i = 0; i < N_CASES; i++) {
            int r = run_case_child(i);
            if (r > worst) {
                worst = r;
            }
        }
        return worst;
    }

    for (int a = 1; a < argc; a++) {
        size_t idx = 0;
        if (!find_case(argv[a], &idx)) {
            fprintf(stderr, "unknown case: %s\n", argv[a]);
            return 2;
        }
        int r = run_case_child(idx);
        if (r > worst) {
            worst = r;
        }
    }
    return worst;
}
