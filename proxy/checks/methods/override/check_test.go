package override_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cerberauth/proxyaudit/proxy/checks/methods/override"
	"github.com/cerberauth/proxyaudit/proxy/probebase"
	"github.com/cerberauth/proxyaudit/proxy/scanctx"
)

// api serves a GET-only resource, executing the method named by header on the
// wire methods honoring it. open lists the wire methods it serves without
// credentials.
func api(header string, honoring, open []string) (http.HandlerFunc, func() []string) {
	var mu sync.Mutex
	var requests []string
	contains := func(list []string, method string) bool {
		for _, m := range list {
			if m == method {
				return true
			}
		}
		return false
	}
	handler := func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, r.Method)
		mu.Unlock()

		if open != nil && !contains(open, r.Method) && r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		method := r.Method
		if override := r.Header.Get(header); override != "" && contains(honoring, method) {
			method = override
		}
		if method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		_, _ = w.Write([]byte("account"))
	}
	return handler, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return requests
	}
}

func run(t *testing.T, handler http.HandlerFunc, sctx scanctx.ScanContext) harnessx.ScanSummary {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	sctx.HTTPClient = srv.Client()
	summary, err := harnessx.New(harnessx.WithChecks(override.Check)).Run(context.Background(), scanctx.NewTarget(srv.URL, &sctx))
	require.NoError(t, err)
	return summary
}

func codes(summary harnessx.ScanSummary) []string {
	var out []string
	for _, o := range summary.Observations {
		out = append(out, o.Metadata[probebase.MetadataCode])
	}
	return out
}

// authorized adds credentials to every probe, executing GET probes as method.
func authorized(method string) scanctx.RequestFactory {
	return func(ctx context.Context, probe, url string) (*http.Request, error) {
		if probe == http.MethodGet {
			probe = method
		}
		req, err := http.NewRequestWithContext(ctx, probe, url, nil)
		if err == nil {
			req.Header.Set("Authorization", "Bearer token")
		}
		return req, err
	}
}

func TestCheck_UniformStatus_NoFinding(t *testing.T) {
	summary := run(t, func(http.ResponseWriter, *http.Request) {}, scanctx.ScanContext{Aggressive: true})
	assert.Empty(t, summary.Observations)
}

func TestCheck_OneHeaderHonored_OneFindingOneProbePerHeader(t *testing.T) {
	handler, requests := api("X-Method-Override", []string{http.MethodOptions}, nil)
	summary := run(t, handler, scanctx.ScanContext{})

	require.Equal(t, []string{override.CodeOverrideAccepted}, codes(summary))
	assert.Equal(t, "X-Method-Override", summary.Observations[0].Metadata["overrides"])
	// The GET baseline, the OPTIONS baseline, three headers, _method and the
	// confirmation of the accepted override.
	options := http.MethodOptions
	assert.Equal(t, []string{http.MethodGet, options, options, options, options, options, options}, requests())
}

func TestCheck_POSTOnlyOverride_NeedsAggressive(t *testing.T) {
	handler, requests := api("X-HTTP-Method-Override", []string{http.MethodPost}, nil)
	assert.Empty(t, run(t, handler, scanctx.ScanContext{}).Observations)
	assert.NotContains(t, requests(), http.MethodPost)

	assert.Equal(t, []string{override.CodeOverrideAccepted}, codes(run(t, handler, scanctx.ScanContext{Aggressive: true})))
}

func TestCheck_AuthBypass(t *testing.T) {
	// The server authenticates every method but OPTIONS, left open for CORS
	// preflights.
	handler, _ := api("X-HTTP-Method-Override", []string{http.MethodOptions}, []string{http.MethodOptions})
	summary := run(t, handler, scanctx.ScanContext{NewRequest: authorized(http.MethodGet)})
	assert.Equal(t, []string{override.CodeOverrideAccepted, override.CodeOverrideAuthBypass}, codes(summary))
}

func TestCheck_AuthEnforcedAfterOverride_NoBypass(t *testing.T) {
	handler, _ := api("X-HTTP-Method-Override", []string{http.MethodOptions}, []string{})
	summary := run(t, handler, scanctx.ScanContext{NewRequest: authorized(http.MethodGet)})
	assert.Equal(t, []string{override.CodeOverrideAccepted}, codes(summary))
}

func TestCheck_StateChangingResource_SkippedUnlessAggressive(t *testing.T) {
	handler, requests := api("X-HTTP-Method-Override", nil, nil)
	summary := run(t, handler, scanctx.ScanContext{NewRequest: authorized(http.MethodDelete)})

	require.Len(t, summary.Results, 1)
	assert.True(t, summary.Results[0].Skipped)
	assert.Empty(t, requests())
}
