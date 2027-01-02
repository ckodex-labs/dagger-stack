package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"slices"
	"time"
	"unsafe"

	gopurego "github.com/ckodex-labs/dagger-stack/sdks/go-purego"
)

type benchResult struct {
	Backend   string  `json:"backend"`
	SDK       string  `json:"sdk"`
	Operation string  `json:"operation"`
	Samples   int     `json:"samples"`
	P50Us     float64 `json:"p50_us"`
	P95Us     float64 `json:"p95_us"`
	P99Us     float64 `json:"p99_us"`
	MinUs     float64 `json:"min_us"`
	MaxUs     float64 `json:"max_us"`
	MeanUs    float64 `json:"mean_us"`
	OpsPerSec float64 `json:"ops_per_sec"`
}

func summarize(backend, op string, samples []int64) benchResult {
	slices.Sort(samples)
	n := len(samples)
	var sum float64
	for _, s := range samples {
		sum += float64(s)
	}
	meanUs := (sum / float64(n)) / 1000.0
	ops := 0.0
	if meanUs > 0 {
		ops = 1_000_000.0 / meanUs
	}
	return benchResult{
		Backend:   backend,
		SDK:       "go-purego",
		Operation: op,
		Samples:   n,
		P50Us:     float64(samples[n/2]) / 1000.0,
		P95Us:     float64(samples[(n*95)/100]) / 1000.0,
		P99Us:     float64(samples[(n*99)/100]) / 1000.0,
		MinUs:     float64(samples[0]) / 1000.0,
		MaxUs:     float64(samples[n-1]) / 1000.0,
		MeanUs:    meanUs,
		OpsPerSec: ops,
	}
}

func runBench(backend, op string, warmup, n int, fn func() error) benchResult {
	samples := make([]int64, n)
	for i := 0; i < warmup+n; i++ {
		t0 := time.Now()
		if err := fn(); err != nil {
			fmt.Fprintf(os.Stderr, "bench_go: %s (%s) failed at iter %d: %v\n", op, backend, i, err)
			os.Exit(1)
		}
		dt := time.Since(t0).Nanoseconds()
		if i >= warmup {
			samples[i-warmup] = dt
		}
	}
	return summarize(backend, op, samples)
}

func main() {
	libPath := flag.String("lib", "", "path to liblibdagger_ffi or libdagger_zig shared library")
	backend := flag.String("backend", "unknown", "backend label (rust-ffi or zig-cabi)")
	warmup := flag.Int("warmup", 100, "warmup iterations")
	nSamples := flag.Int("samples", 1000, "measured iterations")
	flag.Parse()

	if *libPath == "" || *nSamples <= 0 {
		fmt.Fprintln(os.Stderr, "usage: bench_go --lib <path> --backend <name> [--warmup N] [--samples M]")
		os.Exit(1)
	}

	lib, err := gopurego.Open(*libPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open %s: %v\n", *libPath, err)
		os.Exit(1)
	}
	requireFipsPost := os.Getenv("CKX_BENCH_FIPS") == "1"
	if initErr := lib.Init(gopurego.CryptoCnsa2Strict, requireFipsPost, false, ""); initErr != nil {
		fmt.Fprintf(os.Stderr, "init %s: %v\n", *libPath, initErr)
		os.Exit(1)
	}

	results := make([]benchResult, 0, 6)

	results = append(results, runBench(*backend, "abi_version", *warmup, *nSamples, func() error {
		if lib.ABIVersion() == 0 {
			return fmt.Errorf("ABIVersion returned 0")
		}
		return nil
	}))

	results = append(results, runBench(*backend, "fips_status", *warmup, *nSamples, func() error {
		info, fErr := lib.FipsStatus()
		if fErr != nil {
			return fErr
		}
		if info.ModuleName == "" {
			return fmt.Errorf("empty FIPS module name")
		}
		return nil
	}))

	results = append(results, runBench(*backend, "query_builder_roundtrip", *warmup, *nSamples, func() error {
		qb, qbErr := lib.NewQueryBuilder()
		if qbErr != nil {
			return qbErr
		}
		if qb == nil {
			return fmt.Errorf("NewQueryBuilder returned nil")
		}
		defer qb.Close()
		if sErr := qb.Select("container"); sErr != nil {
			return sErr
		}
		if aErr := qb.ArgStr("platform", "linux/arm64"); aErr != nil {
			return aErr
		}
		built, bErr := qb.Build()
		if bErr != nil {
			return bErr
		}
		if built == "" {
			return fmt.Errorf("Build returned empty query")
		}
		return nil
	}))

	results = append(results, runBench(*backend, "cancel_token_lifecycle", *warmup, *nSamples, func() error {
		ct, ctErr := lib.NewCancelToken()
		if ctErr != nil {
			return ctErr
		}
		if ct == nil {
			return fmt.Errorf("NewCancelToken returned nil")
		}
		ct.Cancel()
		ct.Close()
		return nil
	}))

	shutdownOpts := gopurego.DaggerScopeShutdownOptions{
		StructSize:         unsafe.Sizeof(gopurego.DaggerScopeShutdownOptions{}),
		ShutdownDeadlineMs: 5000,
		SettleMs:           100,
		CancelMs:           100,
		AbortMs:            100,
		FinalizeMs:         100,
		ReleaseMs:          100,
	}
	results = append(results, runBench(*backend, "scope_boot_status_shutdown", *warmup, *nSamples, func() error {
		sc, _, scErr := lib.BootScope(
			"bench-lease-001",
			"urn:ckodex:bench:root",
			60000,
			65000,
			100,
			60000,
			1048576,
			gopurego.CabiPoolIsolatedPrRo,
			gopurego.CabiCancelCauseNone,
			"",
			false,
		)
		if scErr != nil {
			return scErr
		}
		if sc == nil {
			return fmt.Errorf("BootScope returned nil")
		}
		defer sc.Close()
		if _, stErr := sc.Status(); stErr != nil {
			return stErr
		}
		if _, shErr := sc.Shutdown(shutdownOpts); shErr != nil {
			return shErr
		}
		return nil
	}))

	client, cErr := lib.OpenClient("tls://bench.internal:1234")
	if cErr != nil || client == nil {
		fmt.Fprintf(os.Stderr, "OpenClient failed (%s): %v\n", *backend, cErr)
		os.Exit(1)
	}
	secretBytes := []byte("benchmark-secret-payload-32bytes")
	results = append(results, runBench(*backend, "secret_set_release", *warmup, *nSamples, func() error {
		h, sErr := client.SetSecret("vault://secret/bench", "bench-sec-1", secretBytes)
		if sErr != nil {
			return sErr
		}
		if h == 0 {
			return fmt.Errorf("SetSecret returned 0 handle")
		}
		lib.ReleaseHandle(h)
		return nil
	}))
	client.Close()

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(results); err != nil {
		fmt.Fprintf(os.Stderr, "encode json: %v\n", err)
		os.Exit(1)
	}
}
