// Package checktest runs one check against a test server, to assert what it
// reports with its proof, and that it drops a verdict which does not repeat.
package checktest

import (
	"bytes"
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/proxyaudit/proxy/probebase"
	"github.com/cerberauth/proxyaudit/proxy/scanctx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Repeated answers a request with handler, and with repeat when the same one is
// received again.
func Repeated(handler, repeat http.HandlerFunc) http.HandlerFunc {
	var mu sync.Mutex
	seen := map[string]bool{}
	return func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		// a multipart boundary is random, and does not identify a request
		contentType, params, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		sent := string(body)
		if boundary := params["boundary"]; boundary != "" {
			sent = strings.ReplaceAll(sent, boundary, "")
		}
		key := r.Method + " " + r.RequestURI + " " + r.Host + " " + r.Header.Get("X-Forwarded-For") + " " + contentType + " " + sent

		mu.Lock()
		again := seen[key]
		seen[key] = true
		mu.Unlock()

		if again {
			repeat(w, r)
			return
		}
		handler(w, r)
	}
}

// Run runs check against server with an aggressive scan.
func Run(t *testing.T, check harnessx.Check, server *httptest.Server) []harnessx.Observation {
	t.Helper()
	target := scanctx.NewTarget(server.URL, &scanctx.ScanContext{HTTPClient: server.Client(), Aggressive: true})
	summary, err := harnessx.New(harnessx.WithChecks(probebase.HTTPFetchCheck, check)).Run(t.Context(), target)
	require.NoError(t, err)
	return summary.Observations
}

// Confirmed asserts check reports observations carrying their proof from
// vulnerable, and nothing when a repeated request is answered by otherwise.
func Confirmed(t *testing.T, check harnessx.Check, vulnerable, otherwise http.HandlerFunc) {
	t.Helper()
	server := httptest.NewServer(vulnerable)
	defer server.Close()
	observations := Run(t, check, server)
	require.NotEmpty(t, observations)
	for _, o := range observations {
		assert.NotNil(t, o.Exchange, o.Title)
	}

	transient := httptest.NewServer(Repeated(vulnerable, otherwise))
	defer transient.Close()
	assert.Empty(t, Run(t, check, transient))
}

// Status answers every request with status.
func Status(status int) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }
}
