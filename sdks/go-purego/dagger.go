// Package gopurego provides a zero-CGo (CGO_ENABLED=0) purego binding to
// the CKODEX libdagger C11 ABI (`specs/abi/dagger.h`), running identically
// against Zone Z2 Rust (`liblibdagger_ffi`) and Zig (`libdagger_zig`) libraries.
package gopurego

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/ebitengine/purego"
)

const (
	ABIVersionExpected = uint32((1 << 16) | (2 << 8))
	SecretMaxBytes     = 128000
)

type Status int32

const (
	StatusOK                   Status = 0
	StatusErrInvalidArg        Status = 1
	StatusErrStructSize        Status = 2
	StatusErrUnknownFlags      Status = 3
	StatusErrFipsPostFailed    Status = 4
	StatusErrCryptoPolicy      Status = 5
	StatusErrSecretTooLarge    Status = 6
	StatusErrSecretURIInvalid  Status = 7
	StatusErrSpiffeUnavailable Status = 8
	StatusErrOidcForbidden     Status = 9
	StatusErrSlsaUnverified    Status = 10
	StatusErrCancelled         Status = 11
	StatusErrIO                Status = 12
	StatusErrInternal          Status = 13
	StatusErrScopeDraining     Status = 14
	StatusErrScopeBudget       Status = 15
	StatusErrScopeQuarantined  Status = 16
	StatusErrScopeAuthority    Status = 17
)

type CabiScopePhase int32

const (
	CabiScopePhaseDeclared  CabiScopePhase = 0
	CabiScopePhaseResolving CabiScopePhase = 1
	CabiScopePhaseVerified  CabiScopePhase = 2
	CabiScopePhaseReady     CabiScopePhase = 3
	CabiScopePhaseServing   CabiScopePhase = 4
	CabiScopePhaseDraining  CabiScopePhase = 5
	CabiScopePhaseClosed    CabiScopePhase = 6
)

type CabiCancelCause int32

const (
	CabiCancelCauseNone            CabiCancelCause = 0
	CabiCancelCauseDeadline        CabiCancelCause = 1
	CabiCancelCauseParentCancelled CabiCancelCause = 2
	CabiCancelCauseShutdown        CabiCancelCause = 3
	CabiCancelCauseBudgetExhausted CabiCancelCause = 4
	CabiCancelCauseDrift           CabiCancelCause = 5
	CabiCancelCauseRevoked         CabiCancelCause = 6
	CabiCancelCauseQuarantine      CabiCancelCause = 7
)

type CabiCancelLevel int32

const (
	CabiCancelLevelSoft CabiCancelLevel = 1
	CabiCancelLevelHard CabiCancelLevel = 2
)

type CabiPoolTier int32

const (
	CabiPoolIsolatedPrRo CabiPoolTier = 0
	CabiPoolProtectedRw  CabiPoolTier = 1
)

type CryptoProfile int32

const (
	CryptoCnsa2Strict           CryptoProfile = 1
	CryptoCnsa2TransitionalX509 CryptoProfile = 2
)

// C11 LP64-aligned ABI structs matching specs/abi/dagger.h verbatim.

type DaggerBytes struct {
	Data *byte
	Len  uintptr
}

type DaggerFipsInfo struct {
	FipsVersion   uint32
	PostVerified  bool
	ActiveProfile int32
	ModuleName    *byte
}

type DaggerInitOptions struct {
	StructSize          uintptr
	Flags               uint64
	CryptoProfile       int32
	RequireFipsPost     bool
	SimulatePostFailure bool
	TrustedRootPath     *byte
}

type DaggerClientOptions struct {
	StructSize                uintptr
	Flags                     uint64
	EngineURI                 *byte
	SpiffeSocketPath          *byte
	CaPemPath                 *byte
	OidcJwksPath              *byte
	AllowPrivateNetworkIssuer bool
}

type DaggerSecretOptions struct {
	StructSize   uintptr
	Flags        uint64
	ProviderURI  *byte
	CacheKey     *byte
	Plaintext    *byte
	PlaintextLen uintptr
}

type DaggerVerifyOptions struct {
	StructSize        uintptr
	Flags             uint64
	ArtifactDigestRef *byte
	BundlePath        *byte
	TrustedRootPath   *byte
	RequireOffline    bool
}

type DaggerEvent struct {
	RequestID uint64
	Status    int32
	Payload   DaggerBytes
}

// LIBDAGGER_1.1 Leased Scope C11-aligned ABI structs.

type DaggerScopeOptions struct {
	StructSize           uintptr
	Flags                uint64
	LeaseID              *byte
	ScopeURN             *byte
	CapabilityLockSha384 *byte
	PolicyBundleSha384   *byte
	ResetEvidenceJSON    *byte
	DeadlineMs           uint64
	EvidenceDeadlineMs   uint64
	HeartbeatIntervalMs  uint64
	BudgetWallMs         uint64
	BudgetOutputBytes    uint64
	BudgetSteps          uint32
	BudgetCheckpoints    uint32
	BudgetBranches       uint32
	AllowedPool          int32
	LastShutdownCause    int32
	AllowNetwork         bool
}

type DaggerScopeDeriveOptions struct {
	StructSize         uintptr
	Flags              uint64
	ChildLeaseID       *byte
	ChildScopeURN      *byte
	DeadlineMs         uint64
	EvidenceDeadlineMs uint64
	BudgetWallMs       uint64
	BudgetOutputBytes  uint64
	BudgetSteps        uint32
	BudgetCheckpoints  uint32
	BudgetBranches     uint32
	AllowedPool        int32
	AllowNetwork       bool
}

type DaggerScopeShutdownOptions struct {
	StructSize         uintptr
	Flags              uint64
	ShutdownDeadlineMs uint64
	SettleMs           uint64
	CancelMs           uint64
	AbortMs            uint64
	FinalizeMs         uint64
	ReleaseMs          uint64
}

type DaggerScopeStatus struct {
	Phase                      int32
	FirstCause                 int32
	EffectiveCause             int32
	CancelLevel                int32
	DeadlineRemainingMs        uint64
	BudgetWallMsRemaining      uint64
	BudgetOutputBytesRemaining uint64
	BudgetStepsRemaining       uint32
	HeartbeatMissed            uint32
	OpenChildren               uint32
	Cancelled                  bool
}

// AbiError wraps a failed C11 ABI status code and message from `dagger_error_message`.
type AbiError struct {
	Status  Status
	Message string
}

func (e *AbiError) Error() string {
	return fmt.Sprintf("libdagger ABI error (%d): %s", e.Status, e.Message)
}

type FipsInfo struct {
	FipsVersion   uint32
	PostVerified  bool
	ActiveProfile CryptoProfile
	ModuleName    string
}

type Event struct {
	RequestID uint64
	Status    Status
	Payload   []byte
}

// LibDagger holds registered purego bindings for one loaded C11 ABI shared library.
type LibDagger struct {
	mu             sync.RWMutex
	handle         atomic.Uintptr
	activeHandles  atomic.Int64
	closeRequested atomic.Bool

	fnAbiVersion        func() uint32
	fnInit              func(opts *DaggerInitOptions, errOut *uintptr) int32
	fnFipsStatus        func(infoOut *DaggerFipsInfo, errOut *uintptr) int32
	fnClientOpen        func(opts *DaggerClientOptions, cliOut *uintptr, errOut *uintptr) int32
	fnClientClose       func(cli uintptr)
	fnClientPollFD      func(cli uintptr) int32
	fnClientWaitHandle  func(cli uintptr) uintptr
	fnClientDrainEvents func(cli uintptr, eventsOut *DaggerEvent, maxEvents uintptr, countOut *uintptr, errOut *uintptr) int32
	fnClientSetSecret   func(cli uintptr, opts *DaggerSecretOptions, handleOut *uintptr, errOut *uintptr) int32
	fnQbNew             func(qbOut *uintptr, errOut *uintptr) int32
	fnQbSelect          func(qb uintptr, field *byte, errOut *uintptr) int32
	fnQbArgStr          func(qb uintptr, name *byte, val *byte, errOut *uintptr) int32
	fnQbBuild           func(qb uintptr, out *DaggerBytes, errOut *uintptr) int32
	fnQbFree            func(qb uintptr)
	fnExecGraphQL       func(cli uintptr, query *byte, queryLen uintptr, cancelTok uintptr, respOut *DaggerBytes, errOut *uintptr) int32
	fnEvalAsync         func(cli uintptr, query *byte, queryLen uintptr, cancelTok uintptr, onComplete uintptr, onLog uintptr, userdata uintptr, errOut *uintptr) int32
	fnEvalSubmit        func(cli uintptr, query *byte, queryLen uintptr, cancelTok uintptr, reqIDOut *uint64, errOut *uintptr) int32
	fnCancelNew         func(tokOut *uintptr, errOut *uintptr) int32
	fnCancelCancel      func(tok uintptr)
	fnCancelFree        func(tok uintptr)
	fnVerifyArtifact    func(cli uintptr, opts *DaggerVerifyOptions, errOut *uintptr) int32
	fnScopeBoot         func(opts *DaggerScopeOptions, scopeOut *uintptr, receiptOut *DaggerBytes, errOut *uintptr) int32
	fnScopeDerive       func(parent uintptr, opts *DaggerScopeDeriveOptions, childOut *uintptr, errOut *uintptr) int32
	fnScopeCancel       func(scope uintptr, cause int32, level int32, detail *byte, errOut *uintptr) int32
	fnScopeHeartbeat    func(scope uintptr, acked bool, remoteRevoked bool, errOut *uintptr) int32
	fnScopeStatus       func(scope uintptr, statusOut *DaggerScopeStatus, errOut *uintptr) int32
	fnScopeExportObs    func(scope uintptr, jsonOut *DaggerBytes, errOut *uintptr) int32
	fnExecGraphQLScoped func(cli uintptr, scope uintptr, query *byte, queryLen uintptr, respOut *DaggerBytes, cancelReceiptOut *DaggerBytes, errOut *uintptr) int32
	fnScopeShutdown     func(scope uintptr, opts *DaggerScopeShutdownOptions, receiptOut *DaggerBytes, errOut *uintptr) int32
	fnScopeFree         func(scope uintptr)
	fnHandleRelease     func(h uintptr)
	fnBytesFree         func(b *DaggerBytes)
	fnErrorMessage      func(err uintptr) *byte
	fnErrorFree         func(err uintptr)
}

func registerSym(fptr any, handle uintptr, name string) error {
	sym, err := lookupSymbol(handle, name)
	if err != nil {
		return fmt.Errorf("dlsym %s: %w", name, err)
	}
	purego.RegisterFunc(fptr, sym)
	return nil
}

// Open dynamically loads a C11 ABI shared library (`liblibdagger_ffi` or `libdagger_zig`)
// without CGo via purego.
func Open(libPath string) (*LibDagger, error) {
	h, err := openLibrary(libPath)
	if err != nil {
		return nil, fmt.Errorf("dlopen %s: %w", libPath, err)
	}
	l := &LibDagger{}
	syms := []struct {
		fptr any
		name string
	}{
		{&l.fnAbiVersion, "dagger_abi_version"},
		{&l.fnInit, "dagger_init"},
		{&l.fnFipsStatus, "dagger_fips_status"},
		{&l.fnClientOpen, "dagger_client_open"},
		{&l.fnClientClose, "dagger_client_close"},
		{&l.fnClientPollFD, "dagger_client_poll_fd"},
		{&l.fnClientWaitHandle, "dagger_client_wait_handle"},
		{&l.fnClientDrainEvents, "dagger_client_drain_events"},
		{&l.fnClientSetSecret, "dagger_client_set_secret"},
		{&l.fnQbNew, "dagger_query_builder_new"},
		{&l.fnQbSelect, "dagger_query_builder_select"},
		{&l.fnQbArgStr, "dagger_query_builder_arg_str"},
		{&l.fnQbBuild, "dagger_query_builder_build"},
		{&l.fnQbFree, "dagger_query_builder_free"},
		{&l.fnExecGraphQL, "dagger_execute_graphql"},
		{&l.fnEvalAsync, "dagger_eval_async"},
		{&l.fnEvalSubmit, "dagger_eval_submit"},
		{&l.fnCancelNew, "dagger_cancel_token_new"},
		{&l.fnCancelCancel, "dagger_cancel_token_cancel"},
		{&l.fnCancelFree, "dagger_cancel_token_free"},
		{&l.fnVerifyArtifact, "dagger_verify_artifact"},
		{&l.fnScopeBoot, "dagger_scope_boot"},
		{&l.fnScopeDerive, "dagger_scope_derive"},
		{&l.fnScopeCancel, "dagger_scope_cancel"},
		{&l.fnScopeHeartbeat, "dagger_scope_heartbeat"},
		{&l.fnScopeStatus, "dagger_scope_status"},
		{&l.fnScopeExportObs, "dagger_scope_export_observability"},
		{&l.fnExecGraphQLScoped, "dagger_execute_graphql_scoped"},
		{&l.fnScopeShutdown, "dagger_scope_shutdown"},
		{&l.fnScopeFree, "dagger_scope_free"},
		{&l.fnHandleRelease, "dagger_handle_release"},
		{&l.fnBytesFree, "dagger_bytes_free"},
		{&l.fnErrorMessage, "dagger_error_message"},
		{&l.fnErrorFree, "dagger_error_free"},
	}
	for _, s := range syms {
		if err := registerSym(s.fptr, h, s.name); err != nil {
			_ = closeLibrary(h)
			return nil, fmt.Errorf("load %s: %w", libPath, err)
		}
	}
	l.handle.Store(h)
	return l, nil
}

const defaultFeedURL = "https://ckodex-labs.github.io/dagger-stack/"

// ResolveDefaultLibraryPath resolves the native libdagger library path by checking
// DAGGER_LIB_PATH first, then ~/.local/lib/ckodex-dagger/<platform>/<lib>.
func ResolveDefaultLibraryPath() (string, error) {
	goos := runtime.GOOS
	if goos == "windows" {
		goos = "win"
	}
	goarch := runtime.GOARCH
	if goarch == "amd64" {
		goarch = "x64"
	}
	plat := goos + "-" + goarch
	libNames := []string{"libdagger.so.1", "liblibdagger_ffi.so"}
	switch runtime.GOOS {
	case "darwin":
		libNames = []string{"liblibdagger_ffi.dylib"}
	case "windows":
		libNames = []string{"libdagger_ffi.dll"}
	}

	candidates := make([]string, 0, len(libNames)+1)
	if envPath := strings.TrimSpace(os.Getenv("DAGGER_LIB_PATH")); envPath != "" {
		candidates = append(candidates, envPath)
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		for _, libName := range libNames {
			candidates = append(candidates, filepath.Join(home, ".local", "lib", "ckodex-dagger", plat, libName))
		}
	}

	for _, candidate := range candidates {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate, nil
		}
	}

	return "", fmt.Errorf(
		"native libdagger library (%s) not found; searched: %s. Install a signed native bundle from %s or set DAGGER_LIB_PATH",
		strings.Join(libNames, ", "),
		strings.Join(candidates, ", "),
		defaultFeedURL,
	)
}

// OpenDefault resolves the default native library path and loads it via Open.
func OpenDefault() (*LibDagger, error) {
	p, err := ResolveDefaultLibraryPath()
	if err != nil {
		return nil, err
	}
	return Open(p)
}

// Close unloads the underlying shared library handle exactly once.
// If any native handle (Client, SecretHandle, QueryBuilder, CancelToken, or CabiScope) is still open,
// Close prevents new handles from opening and defers unloading the shared library until
// the last open handle is closed.
func (l *LibDagger) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	l.closeRequested.Store(true)
	var h uintptr
	if l.activeHandles.Load() == 0 {
		h = l.handle.Swap(0)
	}
	l.mu.Unlock()
	if h == 0 {
		return nil
	}
	return closeLibrary(h)
}

func (l *LibDagger) acquireHandleLocked() error {
	if l.closeRequested.Load() || l.handle.Load() == 0 {
		return errHandleClosed()
	}
	l.activeHandles.Add(1)
	return nil
}

func (l *LibDagger) releaseHandle() {
	var h uintptr
	remaining := l.activeHandles.Add(-1)
	if remaining == 0 && l.closeRequested.Load() {
		l.mu.Lock()
		if l.activeHandles.Load() == 0 && l.closeRequested.Load() {
			h = l.handle.Swap(0)
		}
		l.mu.Unlock()
	}
	if h != 0 {
		_ = closeLibrary(h)
	}
}

func cStrChecked(s, field string) ([]byte, *byte, error) {
	if strings.IndexByte(s, 0) >= 0 {
		return nil, nil, &AbiError{
			Status:  StatusErrInvalidArg,
			Message: fmt.Sprintf("interior NUL byte rejected before FFI in '%s'", field),
		}
	}
	b := make([]byte, len(s)+1)
	copy(b, s)
	return b, &b[0], nil
}

const maxCStringBytes = 1 << 20 // 1 MiB safety bound for NUL-terminated C strings.

// goStringFromCStr safely copies a NUL-terminated C string returned across C ABI.
func goStringFromCStr(ptr *byte) string {
	if ptr == nil {
		return ""
	}
	n := uintptr(0)
	for n < maxCStringBytes {
		if *(*byte)(unsafe.Add(unsafe.Pointer(ptr), n)) == 0 {
			break
		}
		n++
	}
	if n == 0 {
		return ""
	}
	out := make([]byte, int(n))
	copy(out, unsafe.Slice(ptr, int(n)))
	if n == maxCStringBytes {
		return string(out) + "...[truncated]"
	}
	return string(out)
}

func errHandleClosed() error {
	return &AbiError{Status: StatusErrInvalidArg, Message: "handle closed"}
}

func copyBytesChecked(data *byte, length uintptr) ([]byte, error) {
	if data == nil || length == 0 {
		return nil, nil
	}
	if length > uintptr(math.MaxInt) {
		return nil, &AbiError{
			Status:  StatusErrInternal,
			Message: fmt.Sprintf("C ABI buffer length %d exceeds math.MaxInt", length),
		}
	}
	n := int(length)
	out := make([]byte, n)
	copy(out, unsafe.Slice(data, n))
	return out, nil
}

func copyAndFreeBytesChecked(l *LibDagger, db *DaggerBytes) ([]byte, error) {
	if db == nil {
		return nil, nil
	}
	defer func() {
		l.fnBytesFree(db)
		db.Data = nil
		db.Len = 0
	}()
	return copyBytesChecked(db.Data, db.Len)
}

func (l *LibDagger) checkErrLocked(code int32, errPtr uintptr) error {
	st := Status(code)
	if st == StatusOK {
		if errPtr != 0 {
			l.fnErrorFree(errPtr)
		}
		return nil
	}
	msg := ""
	if errPtr != 0 {
		cptr := l.fnErrorMessage(errPtr)
		msg = goStringFromCStr(cptr)
		l.fnErrorFree(errPtr)
	}
	return &AbiError{Status: st, Message: msg}
}

func (l *LibDagger) ABIVersion() uint32 {
	if l == nil {
		return 0
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.handle.Load() == 0 {
		return 0
	}
	return l.fnAbiVersion()
}

func (l *LibDagger) Init(profile CryptoProfile, requireFipsPost, simulatePostFailure bool, trustedRootPath string) error {
	if l == nil {
		return errHandleClosed()
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.handle.Load() == 0 {
		return errHandleClosed()
	}
	var rootBuf []byte
	var rootPtr *byte
	if trustedRootPath != "" {
		var err error
		rootBuf, rootPtr, err = cStrChecked(trustedRootPath, "trustedRootPath")
		if err != nil {
			return err
		}
	}
	opts := DaggerInitOptions{
		StructSize:          unsafe.Sizeof(DaggerInitOptions{}),
		Flags:               0,
		CryptoProfile:       int32(profile),
		RequireFipsPost:     requireFipsPost,
		SimulatePostFailure: simulatePostFailure,
		TrustedRootPath:     rootPtr,
	}
	var errPtr uintptr
	rc := l.fnInit(&opts, &errPtr)
	runtime.KeepAlive(rootBuf)
	return l.checkErrLocked(rc, errPtr)
}

func (l *LibDagger) FipsStatus() (FipsInfo, error) {
	if l == nil {
		return FipsInfo{}, errHandleClosed()
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.handle.Load() == 0 {
		return FipsInfo{}, errHandleClosed()
	}
	var raw DaggerFipsInfo
	var errPtr uintptr
	rc := l.fnFipsStatus(&raw, &errPtr)
	if err := l.checkErrLocked(rc, errPtr); err != nil {
		return FipsInfo{}, err
	}
	return FipsInfo{
		FipsVersion:   raw.FipsVersion,
		PostVerified:  raw.PostVerified,
		ActiveProfile: CryptoProfile(raw.ActiveProfile),
		ModuleName:    goStringFromCStr(raw.ModuleName),
	}, nil
}

type clientState struct {
	mu     sync.RWMutex
	raw    uintptr
	closed bool
}

type Client struct {
	lib   *LibDagger
	state *clientState
}

func (c *Client) clientState() *clientState {
	if c == nil {
		return nil
	}
	return c.state
}

func (l *LibDagger) OpenClient(engineURI string) (*Client, error) {
	if l == nil {
		return nil, errHandleClosed()
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	if err := l.acquireHandleLocked(); err != nil {
		return nil, err
	}
	acquired := true
	defer func() {
		if acquired {
			l.activeHandles.Add(-1)
		}
	}()
	uriBuf, uriPtr, err := cStrChecked(engineURI, "engineURI")
	if err != nil {
		return nil, err
	}
	opts := DaggerClientOptions{
		StructSize:                unsafe.Sizeof(DaggerClientOptions{}),
		Flags:                     0,
		EngineURI:                 uriPtr,
		AllowPrivateNetworkIssuer: false,
	}
	var cli uintptr
	var errPtr uintptr
	rc := l.fnClientOpen(&opts, &cli, &errPtr)
	runtime.KeepAlive(uriBuf)
	if err := l.checkErrLocked(rc, errPtr); err != nil {
		return nil, err
	}
	acquired = false
	return &Client{lib: l, state: &clientState{raw: cli}}, nil
}

func (c *Client) Close() {
	st := c.clientState()
	if st == nil {
		return
	}
	st.mu.Lock()
	if st.closed || st.raw == 0 {
		st.closed = true
		st.raw = 0
		st.mu.Unlock()
		return
	}
	raw := st.raw
	st.raw = 0
	st.closed = true
	st.mu.Unlock()
	lib := c.lib
	lib.mu.RLock()
	if lib.handle.Load() != 0 {
		lib.fnClientClose(raw)
	}
	lib.mu.RUnlock()
	lib.releaseHandle()
}

func (c *Client) PollFD() int {
	st := c.clientState()
	if st == nil {
		return -1
	}
	st.mu.RLock()
	defer st.mu.RUnlock()
	if st.closed || st.raw == 0 {
		return -1
	}
	c.lib.mu.RLock()
	defer c.lib.mu.RUnlock()
	if c.lib.handle.Load() == 0 {
		return -1
	}
	return int(c.lib.fnClientPollFD(st.raw))
}

// WaitHandle returns a borrowed native waitable manual-reset Win32 Event HANDLE on Windows
// (signaled whenever the pending event queue is non-empty), or 0 on POSIX / closed client.
//
// Lifetime: the returned HANDLE is owned by the Client and remains valid only while the
// Client remains open. It is signaled on shutdown to wake waiters; callers must not wait
// on it concurrently with Client.Close() without external synchronization or first
// duplicating it via Win32 DuplicateHandle.
func (c *Client) WaitHandle() uintptr {
	st := c.clientState()
	if st == nil {
		return 0
	}
	st.mu.RLock()
	defer st.mu.RUnlock()
	if st.closed || st.raw == 0 {
		return 0
	}
	c.lib.mu.RLock()
	defer c.lib.mu.RUnlock()
	if c.lib.handle.Load() == 0 {
		return 0
	}
	return c.lib.fnClientWaitHandle(st.raw)
}

// SecretHandle wraps an opaque dagger_handle_t returned by SetSecretHandle.
type SecretHandle struct {
	mu  sync.Mutex
	lib *LibDagger
	raw uintptr
}

func (h *SecretHandle) Raw() uintptr {
	if h == nil {
		return 0
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.raw
}

func (h *SecretHandle) Close() {
	if h == nil {
		return
	}
	h.mu.Lock()
	raw := h.raw
	h.raw = 0
	h.mu.Unlock()
	if raw != 0 {
		h.lib.ReleaseHandle(raw)
	}
}

func (c *Client) SetSecretHandle(providerURI, cacheKey string, plaintext []byte) (*SecretHandle, error) {
	raw, err := c.SetSecret(providerURI, cacheKey, plaintext)
	if err != nil {
		return nil, err
	}
	return &SecretHandle{lib: c.lib, raw: raw}, nil
}

func (c *Client) SetSecret(providerURI, cacheKey string, plaintext []byte) (uintptr, error) {
	st := c.clientState()
	if st == nil {
		return 0, errHandleClosed()
	}
	st.mu.RLock()
	defer st.mu.RUnlock()
	if st.closed || st.raw == 0 {
		return 0, errHandleClosed()
	}
	c.lib.mu.RLock()
	defer c.lib.mu.RUnlock()
	if err := c.lib.acquireHandleLocked(); err != nil {
		return 0, err
	}
	acquired := true
	defer func() {
		if acquired {
			c.lib.activeHandles.Add(-1)
		}
	}()
	uriBuf, uriPtr, err := cStrChecked(providerURI, "providerURI")
	if err != nil {
		return 0, err
	}
	var keyBuf []byte
	var keyPtr *byte
	if cacheKey != "" {
		keyBuf, keyPtr, err = cStrChecked(cacheKey, "cacheKey")
		if err != nil {
			return 0, err
		}
	}
	var ptBuf []byte
	var ptPtr *byte
	if len(plaintext) > 0 {
		ptBuf = make([]byte, len(plaintext))
		copy(ptBuf, plaintext)
		defer clear(ptBuf)
		ptPtr = &ptBuf[0]
	}
	opts := DaggerSecretOptions{
		StructSize:   unsafe.Sizeof(DaggerSecretOptions{}),
		Flags:        0,
		ProviderURI:  uriPtr,
		CacheKey:     keyPtr,
		Plaintext:    ptPtr,
		PlaintextLen: uintptr(len(ptBuf)),
	}
	var handle uintptr
	var errPtr uintptr
	rc := c.lib.fnClientSetSecret(st.raw, &opts, &handle, &errPtr)
	runtime.KeepAlive(uriBuf)
	runtime.KeepAlive(keyBuf)
	runtime.KeepAlive(ptBuf)
	if err := c.lib.checkErrLocked(rc, errPtr); err != nil {
		if handle != 0 {
			c.lib.fnHandleRelease(handle)
		}
		return 0, err
	}
	acquired = false
	return handle, nil
}

func (l *LibDagger) ReleaseHandle(h uintptr) {
	if l == nil || h == 0 {
		return
	}
	l.mu.RLock()
	released := false
	if l.handle.Load() != 0 {
		l.fnHandleRelease(h)
		released = true
	}
	l.mu.RUnlock()
	if released {
		l.releaseHandle()
	}
}

func (c *Client) ExecuteGraphQL(query string, cancel *CancelToken) ([]byte, error) {
	st := c.clientState()
	if st == nil {
		return nil, errHandleClosed()
	}
	st.mu.RLock()
	defer st.mu.RUnlock()
	if st.closed || st.raw == 0 {
		return nil, errHandleClosed()
	}
	var qPtr *byte
	var qBytes []byte
	if len(query) > 0 {
		qBytes = []byte(query)
		qPtr = &qBytes[0]
	}
	var tokPtr uintptr
	if cancel != nil {
		if cancel.lib != c.lib {
			return nil, &AbiError{
				Status:  StatusErrInvalidArg,
				Message: "cross-library cancel token rejected",
			}
		}
		cancel.mu.RLock()
		defer cancel.mu.RUnlock()
		if cancel.raw == 0 {
			return nil, errHandleClosed()
		}
		tokPtr = cancel.raw
	}
	c.lib.mu.RLock()
	defer c.lib.mu.RUnlock()
	if c.lib.handle.Load() == 0 {
		return nil, errHandleClosed()
	}
	var out DaggerBytes
	var errPtr uintptr
	defer c.lib.fnBytesFree(&out)
	rc := c.lib.fnExecGraphQL(st.raw, qPtr, uintptr(len(qBytes)), tokPtr, &out, &errPtr)
	runtime.KeepAlive(qBytes)
	runtime.KeepAlive(cancel)
	if err := c.lib.checkErrLocked(rc, errPtr); err != nil {
		return nil, err
	}
	return copyBytesChecked(out.Data, out.Len)
}

// EvalAsyncNoCallback submits an async GraphQL evaluation with zero C-to-Go callbacks;
// callers read completion readiness via PollFD() and DrainEvents().
func (c *Client) EvalAsyncNoCallback(query string, cancel *CancelToken) error {
	st := c.clientState()
	if st == nil {
		return errHandleClosed()
	}
	st.mu.RLock()
	defer st.mu.RUnlock()
	if st.closed || st.raw == 0 {
		return errHandleClosed()
	}
	var qPtr *byte
	var qBytes []byte
	if len(query) > 0 {
		qBytes = []byte(query)
		qPtr = &qBytes[0]
	}
	var tokPtr uintptr
	if cancel != nil {
		if cancel.lib != c.lib {
			return &AbiError{
				Status:  StatusErrInvalidArg,
				Message: "cross-library cancel token rejected",
			}
		}
		cancel.mu.RLock()
		defer cancel.mu.RUnlock()
		if cancel.raw == 0 {
			return errHandleClosed()
		}
		tokPtr = cancel.raw
	}
	c.lib.mu.RLock()
	defer c.lib.mu.RUnlock()
	if c.lib.handle.Load() == 0 {
		return errHandleClosed()
	}
	var errPtr uintptr
	rc := c.lib.fnEvalAsync(st.raw, qPtr, uintptr(len(qBytes)), tokPtr, 0, 0, 0, &errPtr)
	runtime.KeepAlive(qBytes)
	runtime.KeepAlive(cancel)
	return c.lib.checkErrLocked(rc, errPtr)
}

// EvalSubmit performs a non-blocking asynchronous GraphQL submission (LIBDAGGER_1.2).
// It returns a monotonic request ID immediately; both success and failure outcomes are
// delivered via DrainEvents() and wake PollFD() (POSIX) or WaitHandle() (Windows).
func (c *Client) EvalSubmit(query string, cancel *CancelToken) (uint64, error) {
	st := c.clientState()
	if st == nil {
		return 0, errHandleClosed()
	}
	st.mu.RLock()
	defer st.mu.RUnlock()
	if st.closed || st.raw == 0 {
		return 0, errHandleClosed()
	}
	var qPtr *byte
	var qBytes []byte
	if len(query) > 0 {
		qBytes = []byte(query)
		qPtr = &qBytes[0]
	}
	var tokPtr uintptr
	if cancel != nil {
		if cancel.lib != c.lib {
			return 0, &AbiError{
				Status:  StatusErrInvalidArg,
				Message: "cross-library cancel token rejected",
			}
		}
		cancel.mu.RLock()
		defer cancel.mu.RUnlock()
		if cancel.raw == 0 {
			return 0, errHandleClosed()
		}
		tokPtr = cancel.raw
	}
	c.lib.mu.RLock()
	defer c.lib.mu.RUnlock()
	if c.lib.handle.Load() == 0 {
		return 0, errHandleClosed()
	}
	var reqID uint64
	var errPtr uintptr
	rc := c.lib.fnEvalSubmit(st.raw, qPtr, uintptr(len(qBytes)), tokPtr, &reqID, &errPtr)
	runtime.KeepAlive(qBytes)
	runtime.KeepAlive(cancel)
	if err := c.lib.checkErrLocked(rc, errPtr); err != nil {
		return 0, err
	}
	return reqID, nil
}

func (c *Client) DrainEvents(maxEvents int) ([]Event, error) {
	st := c.clientState()
	if st == nil {
		return nil, errHandleClosed()
	}
	st.mu.RLock()
	defer st.mu.RUnlock()
	if st.closed || st.raw == 0 {
		return nil, errHandleClosed()
	}
	if maxEvents <= 0 {
		return nil, &AbiError{
			Status:  StatusErrInvalidArg,
			Message: fmt.Sprintf("maxEvents must be > 0, got %d", maxEvents),
		}
	}
	c.lib.mu.RLock()
	defer c.lib.mu.RUnlock()
	if c.lib.handle.Load() == 0 {
		return nil, errHandleClosed()
	}
	buf := make([]DaggerEvent, maxEvents)
	defer func() {
		for i := range buf {
			if buf[i].Payload.Data != nil {
				c.lib.fnBytesFree(&buf[i].Payload)
				buf[i].Payload = DaggerBytes{}
			}
		}
	}()
	var count uintptr
	var errPtr uintptr
	rc := c.lib.fnClientDrainEvents(st.raw, &buf[0], uintptr(maxEvents), &count, &errPtr)
	runtime.KeepAlive(buf)
	if err := c.lib.checkErrLocked(rc, errPtr); err != nil {
		return nil, err
	}
	if count > uintptr(maxEvents) {
		return nil, &AbiError{
			Status:  StatusErrInternal,
			Message: fmt.Sprintf("dagger_client_drain_events returned count %d > maxEvents %d", count, maxEvents),
		}
	}
	n := int(count)
	out := make([]Event, 0, n)
	for i := 0; i < n; i++ {
		payload, err := copyAndFreeBytesChecked(c.lib, &buf[i].Payload)
		if err != nil {
			return nil, err
		}
		out = append(out, Event{
			RequestID: buf[i].RequestID,
			Status:    Status(buf[i].Status),
			Payload:   payload,
		})
	}
	return out, nil
}

func (c *Client) VerifyArtifact(digestRef, bundlePath, trustedRootPath string, requireOffline bool) error {
	st := c.clientState()
	if st == nil {
		return errHandleClosed()
	}
	st.mu.RLock()
	defer st.mu.RUnlock()
	if st.closed || st.raw == 0 {
		return errHandleClosed()
	}
	c.lib.mu.RLock()
	defer c.lib.mu.RUnlock()
	if c.lib.handle.Load() == 0 {
		return errHandleClosed()
	}
	refBuf, refPtr, err := cStrChecked(digestRef, "digestRef")
	if err != nil {
		return err
	}
	bunBuf, bunPtr, err := cStrChecked(bundlePath, "bundlePath")
	if err != nil {
		return err
	}
	rootBuf, rootPtr, err := cStrChecked(trustedRootPath, "trustedRootPath")
	if err != nil {
		return err
	}
	opts := DaggerVerifyOptions{
		StructSize:        unsafe.Sizeof(DaggerVerifyOptions{}),
		Flags:             0,
		ArtifactDigestRef: refPtr,
		BundlePath:        bunPtr,
		TrustedRootPath:   rootPtr,
		RequireOffline:    requireOffline,
	}
	var errPtr uintptr
	rc := c.lib.fnVerifyArtifact(st.raw, &opts, &errPtr)
	runtime.KeepAlive(refBuf)
	runtime.KeepAlive(bunBuf)
	runtime.KeepAlive(rootBuf)
	return c.lib.checkErrLocked(rc, errPtr)
}

type QueryBuilder struct {
	mu  sync.Mutex
	lib *LibDagger
	raw uintptr
}

func (l *LibDagger) NewQueryBuilder() (*QueryBuilder, error) {
	if l == nil {
		return nil, errHandleClosed()
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	if err := l.acquireHandleLocked(); err != nil {
		return nil, err
	}
	acquired := true
	defer func() {
		if acquired {
			l.activeHandles.Add(-1)
		}
	}()
	var raw uintptr
	var errPtr uintptr
	rc := l.fnQbNew(&raw, &errPtr)
	if err := l.checkErrLocked(rc, errPtr); err != nil {
		return nil, err
	}
	acquired = false
	return &QueryBuilder{lib: l, raw: raw}, nil
}

func (qb *QueryBuilder) Select(field string) error {
	if qb == nil {
		return errHandleClosed()
	}
	qb.mu.Lock()
	defer qb.mu.Unlock()
	if qb.raw == 0 {
		return errHandleClosed()
	}
	qb.lib.mu.RLock()
	defer qb.lib.mu.RUnlock()
	if qb.lib.handle.Load() == 0 {
		return errHandleClosed()
	}
	fBuf, fPtr, err := cStrChecked(field, "field")
	if err != nil {
		return err
	}
	var errPtr uintptr
	rc := qb.lib.fnQbSelect(qb.raw, fPtr, &errPtr)
	runtime.KeepAlive(fBuf)
	return qb.lib.checkErrLocked(rc, errPtr)
}

func (qb *QueryBuilder) ArgStr(name, value string) error {
	if qb == nil {
		return errHandleClosed()
	}
	qb.mu.Lock()
	defer qb.mu.Unlock()
	if qb.raw == 0 {
		return errHandleClosed()
	}
	qb.lib.mu.RLock()
	defer qb.lib.mu.RUnlock()
	if qb.lib.handle.Load() == 0 {
		return errHandleClosed()
	}
	nBuf, nPtr, err := cStrChecked(name, "name")
	if err != nil {
		return err
	}
	vBuf, vPtr, err := cStrChecked(value, "value")
	if err != nil {
		return err
	}
	var errPtr uintptr
	rc := qb.lib.fnQbArgStr(qb.raw, nPtr, vPtr, &errPtr)
	runtime.KeepAlive(nBuf)
	runtime.KeepAlive(vBuf)
	return qb.lib.checkErrLocked(rc, errPtr)
}

func (qb *QueryBuilder) Build() (string, error) {
	if qb == nil {
		return "", errHandleClosed()
	}
	qb.mu.Lock()
	defer qb.mu.Unlock()
	if qb.raw == 0 {
		return "", errHandleClosed()
	}
	qb.lib.mu.RLock()
	defer qb.lib.mu.RUnlock()
	if qb.lib.handle.Load() == 0 {
		return "", errHandleClosed()
	}
	var out DaggerBytes
	var errPtr uintptr
	defer qb.lib.fnBytesFree(&out)
	rc := qb.lib.fnQbBuild(qb.raw, &out, &errPtr)
	if err := qb.lib.checkErrLocked(rc, errPtr); err != nil {
		return "", err
	}
	res, err := copyBytesChecked(out.Data, out.Len)
	if err != nil {
		return "", err
	}
	return string(res), nil
}

func (qb *QueryBuilder) Close() {
	if qb == nil {
		return
	}
	qb.mu.Lock()
	raw := qb.raw
	qb.raw = 0
	qb.mu.Unlock()
	if raw != 0 {
		qb.lib.mu.RLock()
		if qb.lib.handle.Load() != 0 {
			qb.lib.fnQbFree(raw)
		}
		qb.lib.mu.RUnlock()
		qb.lib.releaseHandle()
	}
}

type CancelToken struct {
	mu  sync.RWMutex
	lib *LibDagger
	raw uintptr
}

func (l *LibDagger) NewCancelToken() (*CancelToken, error) {
	if l == nil {
		return nil, errHandleClosed()
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	if err := l.acquireHandleLocked(); err != nil {
		return nil, err
	}
	acquired := true
	defer func() {
		if acquired {
			l.activeHandles.Add(-1)
		}
	}()
	var raw uintptr
	var errPtr uintptr
	rc := l.fnCancelNew(&raw, &errPtr)
	if err := l.checkErrLocked(rc, errPtr); err != nil {
		return nil, err
	}
	acquired = false
	return &CancelToken{lib: l, raw: raw}, nil
}

func (t *CancelToken) Cancel() {
	if t == nil {
		return
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.raw != 0 {
		t.lib.mu.RLock()
		if t.lib.handle.Load() != 0 {
			t.lib.fnCancelCancel(t.raw)
		}
		t.lib.mu.RUnlock()
	}
}

func (t *CancelToken) Close() {
	if t == nil {
		return
	}
	t.mu.Lock()
	raw := t.raw
	t.raw = 0
	t.mu.Unlock()
	if raw != 0 {
		t.lib.mu.RLock()
		if t.lib.handle.Load() != 0 {
			t.lib.fnCancelFree(raw)
		}
		t.lib.mu.RUnlock()
		t.lib.releaseHandle()
	}
}

// BootScopeOptions exposes all LIBDAGGER_1.1 dagger_scope_options_t fields,
// including optional capability/policy digests and budget sub-dimensions.
type BootScopeOptions struct {
	LeaseID              string
	ScopeURN             string
	CapabilityLockSHA384 string
	PolicyBundleSHA384   string
	ResetEvidenceJSON    string
	DeadlineMs           uint64
	EvidenceDeadlineMs   uint64
	HeartbeatIntervalMs  uint64
	BudgetWallMs         uint64
	BudgetOutputBytes    uint64
	BudgetSteps          uint32
	BudgetCheckpoints    uint32
	BudgetBranches       uint32
	AllowedPool          CabiPoolTier
	LastShutdownCause    CabiCancelCause
	AllowNetwork         bool
}

// CabiScope wraps an opaque LIBDAGGER_1.1 dagger_scope_t handle.
type CabiScope struct {
	mu  sync.RWMutex
	lib *LibDagger
	raw uintptr
}

func (l *LibDagger) BootScopeWithOptions(optsIn BootScopeOptions) (*CabiScope, []byte, error) {
	if l == nil {
		return nil, nil, errHandleClosed()
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	if err := l.acquireHandleLocked(); err != nil {
		return nil, nil, err
	}
	acquired := true
	defer func() {
		if acquired {
			l.activeHandles.Add(-1)
		}
	}()
	lidBuf, lidPtr, err := cStrChecked(optsIn.LeaseID, "leaseID")
	if err != nil {
		return nil, nil, err
	}
	urnBuf, urnPtr, err := cStrChecked(optsIn.ScopeURN, "scopeURN")
	if err != nil {
		return nil, nil, err
	}
	var capBuf []byte
	var capPtr *byte
	if optsIn.CapabilityLockSHA384 != "" {
		capBuf, capPtr, err = cStrChecked(optsIn.CapabilityLockSHA384, "capabilityLockSHA384")
		if err != nil {
			return nil, nil, err
		}
	}
	var polBuf []byte
	var polPtr *byte
	if optsIn.PolicyBundleSHA384 != "" {
		polBuf, polPtr, err = cStrChecked(optsIn.PolicyBundleSHA384, "policyBundleSHA384")
		if err != nil {
			return nil, nil, err
		}
	}
	var resetBuf []byte
	var resetPtr *byte
	if optsIn.ResetEvidenceJSON != "" {
		resetBuf, resetPtr, err = cStrChecked(optsIn.ResetEvidenceJSON, "resetEvidenceJSON")
		if err != nil {
			return nil, nil, err
		}
	}
	hbInterval := optsIn.HeartbeatIntervalMs
	if hbInterval == 0 {
		hbInterval = 500
	}
	opts := DaggerScopeOptions{
		StructSize:           unsafe.Sizeof(DaggerScopeOptions{}),
		LeaseID:              lidPtr,
		ScopeURN:             urnPtr,
		CapabilityLockSha384: capPtr,
		PolicyBundleSha384:   polPtr,
		ResetEvidenceJSON:    resetPtr,
		DeadlineMs:           optsIn.DeadlineMs,
		EvidenceDeadlineMs:   optsIn.EvidenceDeadlineMs,
		HeartbeatIntervalMs:  hbInterval,
		BudgetWallMs:         optsIn.BudgetWallMs,
		BudgetOutputBytes:    optsIn.BudgetOutputBytes,
		BudgetSteps:          optsIn.BudgetSteps,
		BudgetCheckpoints:    optsIn.BudgetCheckpoints,
		BudgetBranches:       optsIn.BudgetBranches,
		AllowedPool:          int32(optsIn.AllowedPool),
		LastShutdownCause:    int32(optsIn.LastShutdownCause),
		AllowNetwork:         optsIn.AllowNetwork,
	}
	var raw uintptr
	var rcpt DaggerBytes
	var errPtr uintptr
	defer l.fnBytesFree(&rcpt)
	rc := l.fnScopeBoot(&opts, &raw, &rcpt, &errPtr)
	runtime.KeepAlive(lidBuf)
	runtime.KeepAlive(urnBuf)
	runtime.KeepAlive(capBuf)
	runtime.KeepAlive(polBuf)
	runtime.KeepAlive(resetBuf)
	rcptBytes, copyErr := copyBytesChecked(rcpt.Data, rcpt.Len)
	if err := l.checkErrLocked(rc, errPtr); err != nil {
		if raw != 0 {
			l.fnScopeFree(raw)
		}
		return nil, rcptBytes, err
	}
	if copyErr != nil {
		if raw != 0 {
			l.fnScopeFree(raw)
		}
		return nil, nil, copyErr
	}
	acquired = false
	return &CabiScope{lib: l, raw: raw}, rcptBytes, nil
}

func (l *LibDagger) BootScope(
	leaseID, scopeURN string,
	deadlineMs, evidenceDeadlineMs uint64,
	budgetSteps uint32,
	budgetWallMs, budgetOutputBytes uint64,
	allowedPool CabiPoolTier,
	lastShutdownCause CabiCancelCause,
	resetEvidenceJSON string,
	allowNetwork bool,
) (*CabiScope, []byte, error) {
	return l.BootScopeWithOptions(BootScopeOptions{
		LeaseID:             leaseID,
		ScopeURN:            scopeURN,
		ResetEvidenceJSON:   resetEvidenceJSON,
		DeadlineMs:          deadlineMs,
		EvidenceDeadlineMs:  evidenceDeadlineMs,
		HeartbeatIntervalMs: 500,
		BudgetWallMs:        budgetWallMs,
		BudgetOutputBytes:   budgetOutputBytes,
		BudgetSteps:         budgetSteps,
		BudgetCheckpoints:   4,
		BudgetBranches:      2,
		AllowedPool:         allowedPool,
		LastShutdownCause:   lastShutdownCause,
		AllowNetwork:        allowNetwork,
	})
}

func (s *CabiScope) Derive(
	childLeaseID, childScopeURN string,
	deadlineMs, evidenceDeadlineMs uint64,
	budgetSteps uint32,
	budgetWallMs, budgetOutputBytes uint64,
	allowedPool CabiPoolTier,
	allowNetwork bool,
) (*CabiScope, error) {
	if s == nil {
		return nil, errHandleClosed()
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.raw == 0 {
		return nil, errHandleClosed()
	}
	s.lib.mu.RLock()
	defer s.lib.mu.RUnlock()
	if err := s.lib.acquireHandleLocked(); err != nil {
		return nil, err
	}
	acquired := true
	defer func() {
		if acquired {
			s.lib.activeHandles.Add(-1)
		}
	}()
	cidBuf, cidPtr, err := cStrChecked(childLeaseID, "childLeaseID")
	if err != nil {
		return nil, err
	}
	curnBuf, curnPtr, err := cStrChecked(childScopeURN, "childScopeURN")
	if err != nil {
		return nil, err
	}
	opts := DaggerScopeDeriveOptions{
		StructSize:         unsafe.Sizeof(DaggerScopeDeriveOptions{}),
		ChildLeaseID:       cidPtr,
		ChildScopeURN:      curnPtr,
		DeadlineMs:         deadlineMs,
		EvidenceDeadlineMs: evidenceDeadlineMs,
		BudgetWallMs:       budgetWallMs,
		BudgetOutputBytes:  budgetOutputBytes,
		BudgetSteps:        budgetSteps,
		BudgetCheckpoints:  2,
		BudgetBranches:     1,
		AllowedPool:        int32(allowedPool),
		AllowNetwork:       allowNetwork,
	}
	var child uintptr
	var errPtr uintptr
	rc := s.lib.fnScopeDerive(s.raw, &opts, &child, &errPtr)
	runtime.KeepAlive(cidBuf)
	runtime.KeepAlive(curnBuf)
	if err := s.lib.checkErrLocked(rc, errPtr); err != nil {
		return nil, err
	}
	acquired = false
	return &CabiScope{lib: s.lib, raw: child}, nil
}

func (s *CabiScope) Cancel(cause CabiCancelCause, level CabiCancelLevel, detail string) error {
	if s == nil {
		return errHandleClosed()
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.raw == 0 {
		return errHandleClosed()
	}
	s.lib.mu.RLock()
	defer s.lib.mu.RUnlock()
	if s.lib.handle.Load() == 0 {
		return errHandleClosed()
	}
	detBuf, detPtr, err := cStrChecked(detail, "detail")
	if err != nil {
		return err
	}
	var errPtr uintptr
	rc := s.lib.fnScopeCancel(s.raw, int32(cause), int32(level), detPtr, &errPtr)
	runtime.KeepAlive(detBuf)
	return s.lib.checkErrLocked(rc, errPtr)
}

func (s *CabiScope) Heartbeat(acked, remoteRevoked bool) error {
	if s == nil {
		return errHandleClosed()
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.raw == 0 {
		return errHandleClosed()
	}
	s.lib.mu.RLock()
	defer s.lib.mu.RUnlock()
	if s.lib.handle.Load() == 0 {
		return errHandleClosed()
	}
	var errPtr uintptr
	rc := s.lib.fnScopeHeartbeat(s.raw, acked, remoteRevoked, &errPtr)
	return s.lib.checkErrLocked(rc, errPtr)
}

func (s *CabiScope) Status() (DaggerScopeStatus, error) {
	if s == nil {
		return DaggerScopeStatus{}, errHandleClosed()
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.raw == 0 {
		return DaggerScopeStatus{}, errHandleClosed()
	}
	s.lib.mu.RLock()
	defer s.lib.mu.RUnlock()
	if s.lib.handle.Load() == 0 {
		return DaggerScopeStatus{}, errHandleClosed()
	}
	var st DaggerScopeStatus
	var errPtr uintptr
	rc := s.lib.fnScopeStatus(s.raw, &st, &errPtr)
	if err := s.lib.checkErrLocked(rc, errPtr); err != nil {
		return st, err
	}
	return st, nil
}

func (s *CabiScope) ExportObservability() ([]byte, error) {
	if s == nil {
		return nil, errHandleClosed()
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.raw == 0 {
		return nil, errHandleClosed()
	}
	s.lib.mu.RLock()
	defer s.lib.mu.RUnlock()
	if s.lib.handle.Load() == 0 {
		return nil, errHandleClosed()
	}
	var out DaggerBytes
	var errPtr uintptr
	defer s.lib.fnBytesFree(&out)
	rc := s.lib.fnScopeExportObs(s.raw, &out, &errPtr)
	if err := s.lib.checkErrLocked(rc, errPtr); err != nil {
		return nil, err
	}
	return copyBytesChecked(out.Data, out.Len)
}

func (c *Client) ExecuteGraphQLCabiScoped(scope *CabiScope, query string) ([]byte, []byte, error) {
	st := c.clientState()
	if st == nil || scope == nil {
		return nil, nil, errHandleClosed()
	}
	st.mu.RLock()
	defer st.mu.RUnlock()
	if st.closed || st.raw == 0 {
		return nil, nil, errHandleClosed()
	}
	if scope.lib != c.lib {
		return nil, nil, &AbiError{
			Status:  StatusErrInvalidArg,
			Message: "cross-library scope rejected",
		}
	}
	scope.mu.RLock()
	defer scope.mu.RUnlock()
	if scope.raw == 0 {
		return nil, nil, errHandleClosed()
	}
	c.lib.mu.RLock()
	defer c.lib.mu.RUnlock()
	if c.lib.handle.Load() == 0 {
		return nil, nil, errHandleClosed()
	}
	qBuf, qPtr, err := cStrChecked(query, "query")
	if err != nil {
		return nil, nil, err
	}
	var resp DaggerBytes
	var cancelRcpt DaggerBytes
	var errPtr uintptr
	defer c.lib.fnBytesFree(&resp)
	defer c.lib.fnBytesFree(&cancelRcpt)
	rc := c.lib.fnExecGraphQLScoped(st.raw, scope.raw, qPtr, uintptr(len(query)), &resp, &cancelRcpt, &errPtr)
	runtime.KeepAlive(qBuf)
	runtime.KeepAlive(scope)
	respBytes, respErr := copyBytesChecked(resp.Data, resp.Len)
	rcptBytes, rcptErr := copyBytesChecked(cancelRcpt.Data, cancelRcpt.Len)
	if err := c.lib.checkErrLocked(rc, errPtr); err != nil {
		return nil, rcptBytes, err
	}
	if respErr != nil {
		return nil, rcptBytes, respErr
	}
	if rcptErr != nil {
		return respBytes, nil, rcptErr
	}
	return respBytes, rcptBytes, nil
}

func (s *CabiScope) Shutdown(opts DaggerScopeShutdownOptions) ([]byte, error) {
	if s == nil {
		return nil, errHandleClosed()
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.raw == 0 {
		return nil, errHandleClosed()
	}
	s.lib.mu.RLock()
	defer s.lib.mu.RUnlock()
	if s.lib.handle.Load() == 0 {
		return nil, errHandleClosed()
	}
	opts.StructSize = unsafe.Sizeof(DaggerScopeShutdownOptions{})
	var rcpt DaggerBytes
	var errPtr uintptr
	defer s.lib.fnBytesFree(&rcpt)
	rc := s.lib.fnScopeShutdown(s.raw, &opts, &rcpt, &errPtr)
	rcptBytes, copyErr := copyBytesChecked(rcpt.Data, rcpt.Len)
	if err := s.lib.checkErrLocked(rc, errPtr); err != nil {
		return rcptBytes, err
	}
	if copyErr != nil {
		return nil, copyErr
	}
	return rcptBytes, nil
}

func (s *CabiScope) Close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	raw := s.raw
	s.raw = 0
	s.mu.Unlock()
	if raw != 0 {
		s.lib.mu.RLock()
		if s.lib.handle.Load() != 0 {
			s.lib.fnScopeFree(raw)
		}
		s.lib.mu.RUnlock()
		s.lib.releaseHandle()
	}
}
