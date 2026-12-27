package cors_test

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cerberauth/proxyaudit/proxy/checks/headers/cors"
	"github.com/cerberauth/proxyaudit/proxy/probebase"
	"github.com/cerberauth/proxyaudit/proxy/scanctx"
)

const corsTestPath = "/api/account"

func run(t *testing.T, srv *httptest.Server, path string) []harnessx.Observation {
	t.Helper()
	target := scanctx.NewTarget(srv.URL+path, &scanctx.ScanContext{HTTPClient: srv.Client()})
	summary, err := harnessx.New(harnessx.WithChecks(cors.Check)).Run(context.Background(), target)
	require.NoError(t, err)
	return summary.Observations
}

// corsPolicy serves a CORS policy on every path: allow returns the
// Access-Control-Allow-Origin of a request, empty to refuse it.
func corsPolicy(t *testing.T, credentials bool, allow func(origin, host string) string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Vary", "Origin")
		host, _, _ := net.SplitHostPort(r.Host)
		if acao := allow(r.Header.Get("Origin"), host); acao != "" {
			w.Header().Set("Access-Control-Allow-Origin", acao)
			if credentials {
				w.Header().Set("Access-Control-Allow-Credentials", "true")
			}
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func originHost(origin string) string {
	u, err := url.Parse(origin)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

func TestCORS_Policies(t *testing.T) {
	only := func(accept func(origin, host string) bool) func(string, string) string {
		return func(origin, host string) string {
			if accept(origin, host) {
				return origin
			}
			return ""
		}
	}
	tests := []struct {
		name        string
		credentials bool
		allow       func(origin, host string) string
		codes       []string
	}{
		{"strict allow-list", true, only(func(origin, _ string) bool { return origin == "https://app.example.com" }), nil},
		{"wildcard", false, func(string, string) string { return "*" }, []string{cors.CodeWildcard}},
		{"reflection", false, only(func(string, string) bool { return true }), []string{cors.CodeReflection, cors.CodeNullOrigin}},
		{"suffix match", true, only(func(origin, host string) bool { return strings.HasSuffix(originHost(origin), host) }), []string{cors.CodeWeakSuffixMatch}},
		{"prefix match", false, only(func(origin, host string) bool { return strings.HasPrefix(originHost(origin), host) }), []string{cors.CodeWeakPrefixMatch}},
		{"null", true, only(func(origin, _ string) bool { return origin == "null" }), []string{cors.CodeNullOrigin}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			srv := corsPolicy(t, test.credentials, test.allow)

			var got []string
			for _, o := range run(t, srv, corsTestPath) {
				got = append(got, o.Metadata[probebase.MetadataCode])
				assert.Equal(t, corsTestPath, o.Metadata["path"])
			}
			assert.Equal(t, test.codes, got)
		})
	}
}

func TestCORS_NoHeaders_InformationalOnce(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()

	obs := run(t, srv, "")
	require.Len(t, obs, 1)
	assert.Equal(t, cors.CodeMissing, obs[0].Metadata[probebase.MetadataCode])
	assert.True(t, obs[0].Informational)
}

func TestCORS_ProbeCountBounded(t *testing.T) {
	for path, requests := range map[string]int{"": 25, corsTestPath: 5} {
		var mu sync.Mutex
		var count int
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			count++
		}))
		run(t, srv, path)
		srv.Close()
		assert.Equal(t, requests, count, "path %q", path)
	}
}
