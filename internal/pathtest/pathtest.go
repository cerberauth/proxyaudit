// Package pathtest runs a path probing check against a server, for the table
// tests of the disclosure checks.
package pathtest

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/require"

	"github.com/cerberauth/proxyaudit/proxy/probebase"
	"github.com/cerberauth/proxyaudit/proxy/scanctx"
)

// Files answers 200 with the content of files[path], and 404 elsewhere.
func Files(files map[string]string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, ok := files[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(body)) //nolint:gosec // fixed test fixtures
	}
}

// CatchAll answers 200 with body on every path.
func CatchAll(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }
}

// Run runs check against handler at targetPath and returns "code path" for
// each observation.
func Run(t testing.TB, check harnessx.Check, handler http.Handler, targetPath string) []string {
	t.Helper()
	srv := httptest.NewServer(handler)
	defer srv.Close()

	target := scanctx.NewTarget(srv.URL+targetPath, &scanctx.ScanContext{HTTPClient: srv.Client()})
	summary, err := harnessx.New(harnessx.WithChecks(check)).Run(context.Background(), target)
	require.NoError(t, err)

	var out []string
	for _, o := range summary.Observations {
		out = append(out, o.Metadata[probebase.MetadataCode]+" "+o.Metadata["path"])
	}
	return out
}
