package proxy_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cerberauth/proxyaudit/findings"
	"github.com/cerberauth/proxyaudit/proxy"
	"github.com/cerberauth/proxyaudit/proxy/checks/headers/csp"
	"github.com/cerberauth/proxyaudit/proxy/probebase"
	"github.com/cerberauth/proxyaudit/proxy/scanctx"
)

func TestAllChecks_RegistersWithoutError(t *testing.T) {
	checks, defs := proxy.AllChecks()
	require.NotEmpty(t, checks)

	engine := harnessx.New(harnessx.WithChecks(checks...))
	assert.NotNil(t, engine)

	// Every check with descriptive metadata (everything but the two shared
	// probes) must have a matching CheckDef.
	for _, c := range checks {
		if c.Internal {
			continue
		}
		_, ok := defs[c.ID]
		assert.True(t, ok, "missing CheckDef for %s", c.ID)
	}
}

func TestFindings_CatalogIsValid(t *testing.T) {
	require.NoError(t, findings.Catalog.Validate())
	for _, def := range findings.Catalog.All() {
		assert.NoError(t, def.ValidateCVSS(), def.ID)
	}
}

func TestAllChecks_EveryCheckReportsAFinding(t *testing.T) {
	checks, _ := proxy.AllChecks()
	for _, c := range checks {
		if !c.Internal {
			assert.NotEmpty(t, c.Findings, c.ID)
		}
	}
}

func TestAllChecks_EveryCheckHasOneScope(t *testing.T) {
	checks, _ := proxy.AllChecks()
	for _, c := range checks {
		if c.Internal {
			continue
		}
		var scopes int
		for _, tag := range c.Tags {
			if tag == proxy.TagScopeHost || tag == proxy.TagScopeResource {
				scopes++
			}
		}
		assert.Equal(t, 1, scopes, c.ID)
	}
}

func TestChecksTagged_IncludesDependencies(t *testing.T) {
	var ids []harnessx.CheckID
	for _, c := range proxy.ChecksTagged(proxy.TagScopeResource) {
		ids = append(ids, c.ID)
	}
	assert.Contains(t, ids, probebase.HTTPFetchCheckID)
	assert.Contains(t, ids, harnessx.CheckID("proxy.headers.csp"))
	assert.NotContains(t, ids, harnessx.CheckID("proxy.tls.certificate"))
}

func TestResolveCheckID(t *testing.T) {
	assert.Equal(t, "proxy.headers.csp", proxy.ResolveCheckID("headers.csp"))
	assert.Equal(t, "proxy.caching.cache_poisoning", proxy.ResolveCheckID("caching.cache_poisoning"))
	assert.Equal(t, "proxy.headers.csp", proxy.ResolveCheckID("proxy.headers.csp"))
	assert.Equal(t, "missing-hsts", proxy.ResolveCheckID("missing-hsts"))
}

func TestRequestFactory_ControlsProbes(t *testing.T) {
	var mu sync.Mutex
	var requests []string
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		requests = append(requests, r.Method+" "+r.Header.Get("Authorization"))
	}))
	defer server.Close()

	sctx := &scanctx.ScanContext{
		HTTPClient: server.Client(),
		NewRequest: func(ctx context.Context, method, url string) (*http.Request, error) {
			if method == http.MethodGet {
				method = http.MethodPost
			}
			req, err := http.NewRequestWithContext(ctx, method, url, nil)
			if err == nil {
				req.Header.Set("Authorization", "Bearer secret")
			}
			return req, err
		},
	}

	_, err := probebase.ProbeRawPath(context.Background(), sctx, server.URL, http.MethodGet, "//admin")
	require.NoError(t, err)
	_, err = probebase.ProbeCORS(context.Background(), sctx, server.URL, http.MethodOptions, nil)
	require.NoError(t, err)
	_, err = probebase.ProbePath(context.Background(), sctx, server.URL, "/.env")
	require.NoError(t, err)

	assert.Equal(t, []string{"POST Bearer secret", "OPTIONS Bearer secret", "POST Bearer secret"}, requests)
}

func TestHTTPFetch_PrefetchedResponse_SendsNoRequest(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("unexpected request")
	}))
	defer server.Close()

	target := scanctx.NewTarget(server.URL, &scanctx.ScanContext{Response: &scanctx.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"content-security-policy": {"default-src 'self'; frame-ancestors 'none'"}},
	}})
	engine := harnessx.New(harnessx.WithChecks(probebase.HTTPFetchCheck, csp.Check))
	summary, err := engine.Run(context.Background(), target)
	require.NoError(t, err)
	assert.Empty(t, summary.Observations)
}
