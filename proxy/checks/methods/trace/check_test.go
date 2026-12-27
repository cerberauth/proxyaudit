package trace_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cerberauth/proxyaudit/proxy/checks/methods/trace"
	"github.com/cerberauth/proxyaudit/proxy/probebase"
	"github.com/cerberauth/proxyaudit/proxy/scanctx"
)

func TestCheck(t *testing.T) {
	echo := func(methods ...string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			for _, method := range methods {
				if r.Method == method {
					dump, err := httputil.DumpRequest(r, true)
					assert.NoError(t, err)
					_, _ = w.Write(dump) //nolint:gosec // echoing the request is the flaw under test
					return
				}
			}
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}
	tests := []struct {
		name    string
		handler http.HandlerFunc
		codes   []string
	}{
		{"echoes TRACE and TRACK", echo(http.MethodTrace, "TRACK"), []string{trace.CodeTraceEnabled, trace.CodeTrackEnabled}},
		{"echoes TRACE only", echo(http.MethodTrace), []string{trace.CodeTraceEnabled}},
		{"405", echo(), nil},
		{"same page for every method", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("hello")) }, nil},
		{"reflects the header only", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(r.Header.Get("X-Proxyaudit-Trace"))) //nolint:gosec // reflected on purpose
		}, nil},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			srv := httptest.NewServer(test.handler)
			defer srv.Close()

			target := scanctx.NewTarget(srv.URL, &scanctx.ScanContext{HTTPClient: srv.Client()})
			summary, err := harnessx.New(harnessx.WithChecks(trace.Check)).Run(context.Background(), target)
			require.NoError(t, err)

			var codes []string
			for _, o := range summary.Observations {
				codes = append(codes, o.Metadata[probebase.MetadataCode])
			}
			assert.Equal(t, test.codes, codes)
		})
	}
}
