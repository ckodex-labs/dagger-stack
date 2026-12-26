// Package gopurego provides a zero-CGo (CGO_ENABLED=0) purego binding to
// the CKODEX libdagger C11 ABI (`specs/abi/dagger.h`), running identically
// against Zone Z2 Rust (`liblibdagger_ffi`) and Zig (`libdagger_zig`) libraries.
package gopurego

import (
	"fmt"
	"runtime"
	"strings"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
)

const (
	ABIVersionExpected = uint32((1 << 16) | (1 << 8))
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
	handle uintptr

	fnAbiVersion        func() uint32
	fnInit              func(opts *DaggerInitOptions, errOut *uintptr) int32
	fnFipsStatus        func(infoOut *DaggerFipsInfo, errOut *uintptr) int32
	fnClientOpen        func(opts *DaggerClientOptions, cliOut *uintptr, errOut *uintptr) int32
	fnClientClose       func(cli uintptr)
	fnClientPollFD      func(cli uintptr) int32
	fnClientDrainEvents func(cli uintptr, eventsOut *DaggerEvent, maxEvents uintptr, countOut *uintptr, errOut *uintptr) int32
	fnClientSetSecret   func(cli uintptr, opts *DaggerSecretOptions, handleOut *uintptr, errOut *uintptr) int32
	fnQbNew             func(qbOut *uintptr, errOut *uintptr) int32
	fnQbSelect          func(qb uintptr, field *byte, errOut *uintptr) int32
	fnQbArgStr          func(qb uintptr, name *byte, val *byte, errOut *uintptr) int32
	fnQbBuild           func(qb uintptr, out *DaggerBytes, errOut *uintptr) int32
	fnQbFree            func(qb uintptr)
	fnExecGraphQL       func(cli uintptr, query *byte, queryLen uintptr, cancelTok uintptr, respOut *DaggerBytes, errOut *uintptr) int32
	fnEvalAsync         func(cli uintptr, query *byte, queryLen uintptr, cancelTok uintptr, onComplete uintptr, onLog uintptr, userdata uintptr, errOut *uintptr) int32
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

// Open dynamically loads a C11 ABI shared library (`liblibdagger_ffi` or `libdagger_zig`)
// without CGo via purego.
func Open(libPath string) (*LibDagger, error) {
	h, err := openLibrary(libPath)
	if err != nil {
		return nil, fmt.Errorf("dlopen %s: %w", libPath, err)
	}
	l := &LibDagger{handle: h}
	purego.RegisterLibFunc(&l.fnAbiVersion, h, "dagger_abi_version")
	purego.RegisterLibFunc(&l.fnInit, h, "dagger_init")
	purego.RegisterLibFunc(&l.fnFipsStatus, h, "dagger_fips_status")
	purego.RegisterLibFunc(&l.fnClientOpen, h, "dagger_client_open")
	purego.RegisterLibFunc(&l.fnClientClose, h, "dagger_client_close")
	purego.RegisterLibFunc(&l.fnClientPollFD, h, "dagger_client_poll_fd")
	purego.RegisterLibFunc(&l.fnClientDrainEvents, h, "dagger_client_drain_events")
	purego.RegisterLibFunc(&l.fnClientSetSecret, h, "dagger_client_set_secret")
	purego.RegisterLibFunc(&l.fnQbNew, h, "dagger_query_builder_new")
	purego.RegisterLibFunc(&l.fnQbSelect, h, "dagger_query_builder_select")
	purego.RegisterLibFunc(&l.fnQbArgStr, h, "dagger_query_builder_arg_str")
	purego.RegisterLibFunc(&l.fnQbBuild, h, "dagger_query_builder_build")
	purego.RegisterLibFunc(&l.fnQbFree, h, "dagger_query_builder_free")
	purego.RegisterLibFunc(&l.fnExecGraphQL, h, "dagger_execute_graphql")
	purego.RegisterLibFunc(&l.fnEvalAsync, h, "dagger_eval_async")
	purego.RegisterLibFunc(&l.fnCancelNew, h, "dagger_cancel_token_new")
	purego.RegisterLibFunc(&l.fnCancelCancel, h, "dagger_cancel_token_cancel")
	purego.RegisterLibFunc(&l.fnCancelFree, h, "dagger_cancel_token_free")
	purego.RegisterLibFunc(&l.fnVerifyArtifact, h, "dagger_verify_artifact")
	purego.RegisterLibFunc(&l.fnScopeBoot, h, "dagger_scope_boot")
	purego.RegisterLibFunc(&l.fnScopeDerive, h, "dagger_scope_derive")
	purego.RegisterLibFunc(&l.fnScopeCancel, h, "dagger_scope_cancel")
	purego.RegisterLibFunc(&l.fnScopeHeartbeat, h, "dagger_scope_heartbeat")
	purego.RegisterLibFunc(&l.fnScopeStatus, h, "dagger_scope_status")
	purego.RegisterLibFunc(&l.fnScopeExportObs, h, "dagger_scope_export_observability")
	purego.RegisterLibFunc(&l.fnExecGraphQLScoped, h, "dagger_execute_graphql_scoped")
	purego.RegisterLibFunc(&l.fnScopeShutdown, h, "dagger_scope_shutdown")
	purego.RegisterLibFunc(&l.fnScopeFree, h, "dagger_scope_free")
	purego.RegisterLibFunc(&l.fnHandleRelease, h, "dagger_handle_release")
	purego.RegisterLibFunc(&l.fnBytesFree, h, "dagger_bytes_free")
	purego.RegisterLibFunc(&l.fnErrorMessage, h, "dagger_error_message")
	purego.RegisterLibFunc(&l.fnErrorFree, h, "dagger_error_free")
	return l, nil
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

// goStringFromCStr safely copies a NUL-terminated C string returned across C ABI.
func goStringFromCStr(ptr *byte) string {
	if ptr == nil {
		return ""
	}
	var out []byte
	for i := uintptr(0); i < 4096; i++ {
		ch := *(*byte)(unsafe.Add(unsafe.Pointer(ptr), i))
		if ch == 0 {
			break
		}
		out = append(out, ch)
	}
	return string(out)
}

func errHandleClosed() error {
	return &AbiError{Status: StatusErrInvalidArg, Message: "handle closed"}
}

func copyAndFreeBytes(l *LibDagger, db *DaggerBytes) []byte {
	if db == nil {
		return nil
	}
	defer l.fnBytesFree(db)
	if db.Data == nil || db.Len == 0 {
		return nil
	}
	out := make([]byte, int(db.Len))
	copy(out, unsafe.Slice(db.Data, int(db.Len)))
	return out
}

func (l *LibDagger) checkErr(code int32, errPtr uintptr) error {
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
	return l.fnAbiVersion()
}

func (l *LibDagger) Init(profile CryptoProfile, requireFipsPost, simulatePostFailure bool, trustedRootPath string) error {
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
	return l.checkErr(rc, errPtr)
}

func (l *LibDagger) FipsStatus() (FipsInfo, error) {
	var raw DaggerFipsInfo
	var errPtr uintptr
	rc := l.fnFipsStatus(&raw, &errPtr)
	if err := l.checkErr(rc, errPtr); err != nil {
		return FipsInfo{}, err
	}
	return FipsInfo{
		FipsVersion:   raw.FipsVersion,
		PostVerified:  raw.PostVerified,
		ActiveProfile: CryptoProfile(raw.ActiveProfile),
		ModuleName:    goStringFromCStr(raw.ModuleName),
	}, nil
}

type Client struct {
	mu  sync.RWMutex
	lib *LibDagger
	raw uintptr
}

func (l *LibDagger) OpenClient(engineURI string) (*Client, error) {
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
	if err := l.checkErr(rc, errPtr); err != nil {
		return nil, err
	}
	return &Client{lib: l, raw: cli}, nil
}

func (c *Client) Close() {
	if c == nil {
		return
	}
	c.mu.Lock()
	raw := c.raw
	c.raw = 0
	c.mu.Unlock()
	if raw != 0 {
		c.lib.fnClientClose(raw)
	}
}

func (c *Client) PollFD() int {
	if c == nil {
		return -1
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.raw == 0 {
		return -1
	}
	return int(c.lib.fnClientPollFD(c.raw))
}

func (c *Client) SetSecret(providerURI, cacheKey string, plaintext []byte) (uintptr, error) {
	if c == nil {
		return 0, errHandleClosed()
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.raw == 0 {
		return 0, errHandleClosed()
	}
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
	rc := c.lib.fnClientSetSecret(c.raw, &opts, &handle, &errPtr)
	runtime.KeepAlive(uriBuf)
	runtime.KeepAlive(keyBuf)
	runtime.KeepAlive(ptBuf)
	if err := c.lib.checkErr(rc, errPtr); err != nil {
		if handle != 0 {
			c.lib.fnHandleRelease(handle)
		}
		return 0, err
	}
	return handle, nil
}

func (l *LibDagger) ReleaseHandle(h uintptr) {
	if l != nil && h != 0 {
		l.fnHandleRelease(h)
	}
}

func (c *Client) ExecuteGraphQL(query string, cancel *CancelToken) ([]byte, error) {
	if c == nil {
		return nil, errHandleClosed()
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.raw == 0 {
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
		cancel.mu.RLock()
		defer cancel.mu.RUnlock()
		if cancel.raw == 0 {
			return nil, errHandleClosed()
		}
		tokPtr = cancel.raw
	}
	var out DaggerBytes
	var errPtr uintptr
	defer c.lib.fnBytesFree(&out)
	rc := c.lib.fnExecGraphQL(c.raw, qPtr, uintptr(len(qBytes)), tokPtr, &out, &errPtr)
	runtime.KeepAlive(qBytes)
	runtime.KeepAlive(cancel)
	if err := c.lib.checkErr(rc, errPtr); err != nil {
		return nil, err
	}
	if out.Data == nil || out.Len == 0 {
		return nil, nil
	}
	res := make([]byte, int(out.Len))
	copy(res, unsafe.Slice(out.Data, int(out.Len)))
	return res, nil
}

// EvalAsyncNoCallback submits an async GraphQL evaluation with zero C-to-Go callbacks;
// callers read completion readiness via PollFD() and DrainEvents().
func (c *Client) EvalAsyncNoCallback(query string, cancel *CancelToken) error {
	if c == nil {
		return errHandleClosed()
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.raw == 0 {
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
		cancel.mu.RLock()
		defer cancel.mu.RUnlock()
		if cancel.raw == 0 {
			return errHandleClosed()
		}
		tokPtr = cancel.raw
	}
	var errPtr uintptr
	rc := c.lib.fnEvalAsync(c.raw, qPtr, uintptr(len(qBytes)), tokPtr, 0, 0, 0, &errPtr)
	runtime.KeepAlive(qBytes)
	runtime.KeepAlive(cancel)
	return c.lib.checkErr(rc, errPtr)
}

func (c *Client) DrainEvents(maxEvents int) ([]Event, error) {
	if c == nil {
		return nil, errHandleClosed()
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.raw == 0 {
		return nil, errHandleClosed()
	}
	if maxEvents <= 0 {
		return nil, nil
	}
	buf := make([]DaggerEvent, maxEvents)
	defer func() {
		for i := range buf {
			if buf[i].Payload.Data != nil {
				c.lib.fnBytesFree(&buf[i].Payload)
			}
		}
	}()
	var count uintptr
	var errPtr uintptr
	rc := c.lib.fnClientDrainEvents(c.raw, &buf[0], uintptr(maxEvents), &count, &errPtr)
	runtime.KeepAlive(buf)
	if err := c.lib.checkErr(rc, errPtr); err != nil {
		return nil, err
	}
	n := int(count)
	out := make([]Event, 0, n)
	for i := 0; i < n; i++ {
		payload := copyAndFreeBytes(c.lib, &buf[i].Payload)
		out = append(out, Event{
			RequestID: buf[i].RequestID,
			Status:    Status(buf[i].Status),
			Payload:   payload,
		})
	}
	return out, nil
}

func (c *Client) VerifyArtifact(digestRef, bundlePath, trustedRootPath string, requireOffline bool) error {
	if c == nil {
		return errHandleClosed()
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.raw == 0 {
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
	rc := c.lib.fnVerifyArtifact(c.raw, &opts, &errPtr)
	runtime.KeepAlive(refBuf)
	runtime.KeepAlive(bunBuf)
	runtime.KeepAlive(rootBuf)
	return c.lib.checkErr(rc, errPtr)
}

type QueryBuilder struct {
	mu  sync.Mutex
	lib *LibDagger
	raw uintptr
}

func (l *LibDagger) NewQueryBuilder() (*QueryBuilder, error) {
	var raw uintptr
	var errPtr uintptr
	rc := l.fnQbNew(&raw, &errPtr)
	if err := l.checkErr(rc, errPtr); err != nil {
		return nil, err
	}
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
	fBuf, fPtr, err := cStrChecked(field, "field")
	if err != nil {
		return err
	}
	var errPtr uintptr
	rc := qb.lib.fnQbSelect(qb.raw, fPtr, &errPtr)
	runtime.KeepAlive(fBuf)
	return qb.lib.checkErr(rc, errPtr)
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
	return qb.lib.checkErr(rc, errPtr)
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
	var out DaggerBytes
	var errPtr uintptr
	defer qb.lib.fnBytesFree(&out)
	rc := qb.lib.fnQbBuild(qb.raw, &out, &errPtr)
	if err := qb.lib.checkErr(rc, errPtr); err != nil {
		return "", err
	}
	if out.Data == nil || out.Len == 0 {
		return "", nil
	}
	res := make([]byte, int(out.Len))
	copy(res, unsafe.Slice(out.Data, int(out.Len)))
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
		qb.lib.fnQbFree(raw)
	}
}

type CancelToken struct {
	mu  sync.RWMutex
	lib *LibDagger
	raw uintptr
}

func (l *LibDagger) NewCancelToken() (*CancelToken, error) {
	var raw uintptr
	var errPtr uintptr
	rc := l.fnCancelNew(&raw, &errPtr)
	if err := l.checkErr(rc, errPtr); err != nil {
		return nil, err
	}
	return &CancelToken{lib: l, raw: raw}, nil
}

func (t *CancelToken) Cancel() {
	if t == nil {
		return
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.raw != 0 {
		t.lib.fnCancelCancel(t.raw)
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
		t.lib.fnCancelFree(raw)
	}
}

// CabiScope wraps an opaque LIBDAGGER_1.1 dagger_scope_t handle.
type CabiScope struct {
	mu  sync.RWMutex
	lib *LibDagger
	raw uintptr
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
	lidBuf, lidPtr, err := cStrChecked(leaseID, "leaseID")
	if err != nil {
		return nil, nil, err
	}
	urnBuf, urnPtr, err := cStrChecked(scopeURN, "scopeURN")
	if err != nil {
		return nil, nil, err
	}
	var resetBuf []byte
	var resetPtr *byte
	if resetEvidenceJSON != "" {
		resetBuf, resetPtr, err = cStrChecked(resetEvidenceJSON, "resetEvidenceJSON")
		if err != nil {
			return nil, nil, err
		}
	}
	opts := DaggerScopeOptions{
		StructSize:          unsafe.Sizeof(DaggerScopeOptions{}),
		LeaseID:             lidPtr,
		ScopeURN:            urnPtr,
		ResetEvidenceJSON:   resetPtr,
		DeadlineMs:          deadlineMs,
		EvidenceDeadlineMs:  evidenceDeadlineMs,
		HeartbeatIntervalMs: 500,
		BudgetWallMs:        budgetWallMs,
		BudgetOutputBytes:   budgetOutputBytes,
		BudgetSteps:         budgetSteps,
		BudgetCheckpoints:   4,
		BudgetBranches:      2,
		AllowedPool:         int32(allowedPool),
		LastShutdownCause:   int32(lastShutdownCause),
		AllowNetwork:        allowNetwork,
	}
	var raw uintptr
	var rcpt DaggerBytes
	var errPtr uintptr
	defer l.fnBytesFree(&rcpt)
	rc := l.fnScopeBoot(&opts, &raw, &rcpt, &errPtr)
	runtime.KeepAlive(lidBuf)
	runtime.KeepAlive(urnBuf)
	runtime.KeepAlive(resetBuf)
	var rcptBytes []byte
	if rcpt.Data != nil && rcpt.Len > 0 {
		rcptBytes = make([]byte, int(rcpt.Len))
		copy(rcptBytes, unsafe.Slice(rcpt.Data, int(rcpt.Len)))
	}
	if err := l.checkErr(rc, errPtr); err != nil {
		return nil, rcptBytes, err
	}
	return &CabiScope{lib: l, raw: raw}, rcptBytes, nil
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
	if err := s.lib.checkErr(rc, errPtr); err != nil {
		return nil, err
	}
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
	detBuf, detPtr, err := cStrChecked(detail, "detail")
	if err != nil {
		return err
	}
	var errPtr uintptr
	rc := s.lib.fnScopeCancel(s.raw, int32(cause), int32(level), detPtr, &errPtr)
	runtime.KeepAlive(detBuf)
	return s.lib.checkErr(rc, errPtr)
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
	var errPtr uintptr
	rc := s.lib.fnScopeHeartbeat(s.raw, acked, remoteRevoked, &errPtr)
	return s.lib.checkErr(rc, errPtr)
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
	var st DaggerScopeStatus
	var errPtr uintptr
	rc := s.lib.fnScopeStatus(s.raw, &st, &errPtr)
	if err := s.lib.checkErr(rc, errPtr); err != nil {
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
	var out DaggerBytes
	var errPtr uintptr
	defer s.lib.fnBytesFree(&out)
	rc := s.lib.fnScopeExportObs(s.raw, &out, &errPtr)
	if err := s.lib.checkErr(rc, errPtr); err != nil {
		return nil, err
	}
	if out.Data == nil || out.Len == 0 {
		return nil, nil
	}
	res := make([]byte, int(out.Len))
	copy(res, unsafe.Slice(out.Data, int(out.Len)))
	return res, nil
}

func (c *Client) ExecuteGraphQLCabiScoped(scope *CabiScope, query string) ([]byte, []byte, error) {
	if c == nil || scope == nil {
		return nil, nil, errHandleClosed()
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.raw == 0 {
		return nil, nil, errHandleClosed()
	}
	scope.mu.RLock()
	defer scope.mu.RUnlock()
	if scope.raw == 0 {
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
	rc := c.lib.fnExecGraphQLScoped(c.raw, scope.raw, qPtr, uintptr(len(query)), &resp, &cancelRcpt, &errPtr)
	runtime.KeepAlive(qBuf)
	runtime.KeepAlive(scope)
	var respBytes []byte
	if resp.Data != nil && resp.Len > 0 {
		respBytes = make([]byte, int(resp.Len))
		copy(respBytes, unsafe.Slice(resp.Data, int(resp.Len)))
	}
	var rcptBytes []byte
	if cancelRcpt.Data != nil && cancelRcpt.Len > 0 {
		rcptBytes = make([]byte, int(cancelRcpt.Len))
		copy(rcptBytes, unsafe.Slice(cancelRcpt.Data, int(cancelRcpt.Len)))
	}
	if err := c.lib.checkErr(rc, errPtr); err != nil {
		return nil, rcptBytes, err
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
	opts.StructSize = unsafe.Sizeof(DaggerScopeShutdownOptions{})
	var rcpt DaggerBytes
	var errPtr uintptr
	defer s.lib.fnBytesFree(&rcpt)
	rc := s.lib.fnScopeShutdown(s.raw, &opts, &rcpt, &errPtr)
	var rcptBytes []byte
	if rcpt.Data != nil && rcpt.Len > 0 {
		rcptBytes = make([]byte, int(rcpt.Len))
		copy(rcptBytes, unsafe.Slice(rcpt.Data, int(rcpt.Len)))
	}
	if err := s.lib.checkErr(rc, errPtr); err != nil {
		return rcptBytes, err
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
		s.lib.fnScopeFree(raw)
	}
}
