package proxy_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/proxyaudit/proxy"
	"github.com/cerberauth/proxyaudit/proxy/scanctx"
)

func costServers() map[string]http.HandlerFunc {
	return map[string]http.HandlerFunc{
		"accept": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("hello"))
		},
		"deny paths": func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/" {
				w.WriteHeader(http.StatusForbidden)
			}
		},
		"nginx": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Server", "nginx/1.18.0")
			if r.URL.Path != "/" {
				w.WriteHeader(http.StatusNotFound)
			}
		},
		"block payloads": func(w http.ResponseWriter, r *http.Request) {
			if strings.ContainsAny(r.URL.RawQuery, "%+") {
				w.WriteHeader(http.StatusForbidden)
			}
		},
		"forward proxy": func(w http.ResponseWriter, r *http.Request) {
			if r.URL.IsAbs() {
				w.WriteHeader(http.StatusBadGateway)
			}
		},
	}
}

func runCostScan(t *testing.T, server *httptest.Server, opts ...harnessx.RunOption) harnessx.ScanSummary {
	t.Helper()
	checks, _ := proxy.AllChecks()
	summary, err := harnessx.New(harnessx.WithChecks(checks...)).Run(context.Background(), scanctx.NewTarget(server.URL, &scanctx.ScanContext{
		HTTPClient: server.Client(),
		Aggressive: true,
	}), opts...)
	require.NoError(t, err)
	return summary
}

func TestAllChecks_DeclaredCostCoversRequests(t *testing.T) {
	checks, _ := proxy.AllChecks()
	declared := map[harnessx.CheckID]int{}
	for _, c := range checks {
		if !c.Internal {
			declared[c.ID] = c.Cost.Requests
		}
	}

	assertCovered := func(t *testing.T, server *httptest.Server) {
		for _, r := range runCostScan(t, server).Results {
			if limit, ok := declared[r.CheckID]; ok {
				assert.LessOrEqual(t, r.Requests, limit, r.CheckID)
			}
		}
	}

	for name, handler := range costServers() {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(handler)
			defer server.Close()
			assertCovered(t, server)
		})
	}
	t.Run("tls", func(t *testing.T) {
		server := httptest.NewTLSServer(costServers()["accept"])
		defer server.Close()
		assertCovered(t, server)
	})
}

func TestAllChecks_BudgetCapsRequests(t *testing.T) {
	const budget = 50
	for name, handler := range costServers() {
		t.Run(name, func(t *testing.T) {
			var sent atomic.Int64
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				sent.Add(1)
				handler(w, r)
			}))
			defer server.Close()

			runCostScan(t, server, harnessx.WithBudget(budget))
			assert.LessOrEqual(t, sent.Load(), int64(budget))
		})
	}
}
