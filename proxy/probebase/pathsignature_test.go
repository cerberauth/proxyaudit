package probebase_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cerberauth/proxyaudit/proxy/probebase"
	"github.com/cerberauth/proxyaudit/proxy/scanctx"
)

func TestBasePath(t *testing.T) {
	const v1 = "/api/v1"
	for url, want := range map[string]string{
		"https://example.com":                     "",
		"https://example.com/":                    "",
		"https://example.com/index.html":          "",
		"https://example.com/api/v1":              v1,
		"https://example.com/api/v1/":             v1,
		"https://example.com/api/v1/openapi.json": v1,
		"https://example.com/api/v1.2":            "/api/v1.2",
	} {
		got, err := probebase.BasePath(url)
		require.NoError(t, err)
		assert.Equal(t, want, got, url)
	}
}

// A signature without Match, as an embedder listing documents passes them.
func TestProbePaths_CallerSignatures(t *testing.T) {
	sigs := []probebase.PathSignature{{Path: "/openapi.json", Title: "OpenAPI", Code: "discovery.openapi", Informational: true}}
	for name, test := range map[string]struct {
		handler http.HandlerFunc
		hits    int
	}{
		"served": {func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/openapi.json" {
				w.WriteHeader(http.StatusNotFound)
			}
		}, 1},
		"soft 404": {func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("app")) }, 0},
		"missing":  {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) }, 0},
	} {
		srv := httptest.NewServer(test.handler)
		observations, err := probebase.ProbePaths(context.Background(), &scanctx.ScanContext{HTTPClient: srv.Client()}, srv.URL, sigs)
		srv.Close()

		require.NoError(t, err)
		require.Len(t, observations, test.hits, name)
		for _, o := range observations {
			assert.Equal(t, "discovery.openapi", o.Metadata[probebase.MetadataCode])
			assert.True(t, o.Informational)
		}
	}
}

type limited struct {
	http.RoundTripper
}

func (limited) RateLimit() int { return 3 }

func TestProbePaths_ConcurrencyFollowsTheTransportRateLimit(t *testing.T) {
	sigs := make([]probebase.PathSignature, 9)
	for i := range sigs {
		sigs[i] = probebase.PathSignature{Path: "/" + string(rune('a'+i))}
	}

	peak := func(transport func(http.RoundTripper) http.RoundTripper) int {
		var mu sync.Mutex
		var running, highest int
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			mu.Lock()
			running++
			highest = max(highest, running)
			mu.Unlock()
			time.Sleep(20 * time.Millisecond)
			mu.Lock()
			running--
			mu.Unlock()
			w.WriteHeader(http.StatusNotFound)
		}))
		defer srv.Close()

		client := &http.Client{Transport: transport(srv.Client().Transport)}
		_, err := probebase.ProbePaths(context.Background(), &scanctx.ScanContext{HTTPClient: client}, srv.URL, sigs)
		require.NoError(t, err)
		return highest
	}

	assert.Equal(t, 1, peak(func(rt http.RoundTripper) http.RoundTripper { return rt }))
	assert.Equal(t, 3, peak(func(rt http.RoundTripper) http.RoundTripper { return limited{rt} }))
}
