package dagger

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

func TestDaggerGenGoWireCapture(t *testing.T) {
	var mu sync.Mutex
	var queries []string
	var authHeaders []string
	returnGqlError := false

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		authHeaders = append(authHeaders, r.Header.Get("Authorization"))
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Query string `json:"query"`
		}
		_ = json.Unmarshal(body, &req)
		queries = append(queries, req.Query)
		injectErr := returnGqlError
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		if injectErr {
			_, _ = w.Write([]byte(`{"data":null,"errors":[{"message":"injected gql failure"}]}`))
			return
		}
		switch {
		case strings.Contains(req.Query, "cacheVolume("):
			_, _ = w.Write([]byte(`{"data":{"cacheVolume":{"id":"cv-id-42"}}}`))
		case strings.Contains(req.Query, "withMountedDirectory") && strings.Contains(req.Query, "stdout"):
			_, _ = w.Write([]byte(`{"data":{"container":{"from":{"withMountedDirectory":{"withMountedCache":{"stdout":"ok-wire"}}}}}}`))
		case strings.Contains(req.Query, "directory") && strings.Contains(req.Query, "{id}"):
			_, _ = w.Write([]byte(`{"data":{"directory":{"id":"dir-id-99"}}}`))
		default:
			_, _ = w.Write([]byte(`{"data":{"stdout":"fallback"}}`))
		}
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse server url: %v", err)
	}
	t.Setenv("DAGGER_SESSION_PORT", u.Port())
	t.Setenv("DAGGER_SESSION_TOKEN", "test-session-token")

	c := Connect()
	src := c.Directory()
	cache := c.CacheVolume("my-raw-cache-key")
	out, err := c.Container().
		From("registry.internal.corp/test@sha256:0000000000000000000000000000000000000000000000000000000000000001").
		WithMountedDirectory("/src", src).
		WithMountedCache("/cache", cache, ContainerWithMountedCacheOpts{Sharing: CacheSharingModeLocked}).
		Stdout(context.Background())
	if err != nil {
		t.Fatalf("expected success, got error: %v", err)
	}
	if out != "ok-wire" {
		t.Fatalf("expected stdout ok-wire, got %q", out)
	}

	mu.Lock()
	qCopy := append([]string(nil), queries...)
	ahCopy := append([]string(nil), authHeaders...)
	mu.Unlock()
	if len(qCopy) < 3 {
		t.Fatalf("expected at least 3 queries (dir ID, cache ID, stdout), got %d: %v", len(qCopy), qCopy)
	}
	finalQ := qCopy[len(qCopy)-1]
	opens := strings.Count(finalQ, "{")
	closes := strings.Count(finalQ, "}")
	if opens != closes {
		t.Fatalf("unbalanced GraphQL braces: opens=%d closes=%d query=%s", opens, closes, finalQ)
	}
	if !strings.Contains(finalQ, `source:"dir-id-99"`) {
		t.Fatalf("expected resolved DirectoryID source:\"dir-id-99\" in query: %s", finalQ)
	}
	if !strings.Contains(finalQ, `cache:"cv-id-42"`) {
		t.Fatalf("expected resolved CacheVolumeID cache:\"cv-id-42\" in query: %s", finalQ)
	}
	if strings.Contains(finalQ, "my-raw-cache-key") {
		t.Fatalf("raw cache key leaked instead of CacheVolumeID: %s", finalQ)
	}
	for _, ah := range ahCopy {
		if !strings.HasPrefix(ah, "Basic ") {
			t.Fatalf("expected Basic auth header, got %q", ah)
		}
	}

	// HTTP 200 GraphQL error must return non-nil Go error
	mu.Lock()
	returnGqlError = true
	mu.Unlock()
	_, err = c.Container().From("img").Stdout(context.Background())
	if err == nil || !strings.Contains(err.Error(), "injected gql failure") {
		t.Fatalf("expected GraphQL error on HTTP 200, got: %v", err)
	}
}

func TestConnectEmptyTokenFailsClosed(t *testing.T) {
	t.Setenv("DAGGER_SESSION_PORT", "12345")
	t.Setenv("DAGGER_SESSION_TOKEN", "")
	c := Connect()
	_, err := c.Container().From("img").Stdout(context.Background())
	if err == nil {
		t.Fatal("expected error when DAGGER_SESSION_TOKEN is empty")
	}
}
