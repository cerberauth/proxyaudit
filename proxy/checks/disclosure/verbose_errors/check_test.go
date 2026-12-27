package verboseerrors_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/cerberauth/proxyaudit/internal/pathtest"
	verboseerrors "github.com/cerberauth/proxyaudit/proxy/checks/disclosure/verbose_errors"
	"github.com/cerberauth/proxyaudit/proxy/probebase"
)

const trace = "Traceback (most recent call last):\n"

func TestCheck(t *testing.T) {
	tests := []struct {
		name    string
		handler http.HandlerFunc
		want    []string
	}{
		{"not-found page", pathtest.CatchAll("Whitelabel Error Page"), []string{verboseerrors.CodeFrameworkPage + " "}},
		{"malformed range", func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Range") != "" {
				_, _ = w.Write([]byte(trace))
			}
		}, []string{verboseerrors.CodeStackTrace + " "}},
		{"under the base path only", pathtest.Files(map[string]string{"/api/proxyaudit-nonexistent-check-2f8a1c": trace}), []string{verboseerrors.CodeStackTrace + " "}},
		{"generic errors", pathtest.Files(nil), nil},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.want, pathtest.Run(t, verboseerrors.Check, test.handler, "/api"))
		})
	}
}

func TestInspect(t *testing.T) {
	observations := verboseerrors.Inspect("POST /users with invalid JSON", []byte(trace+"  File \"/var/www/app.py\""))
	var codes []string
	for _, o := range observations {
		codes = append(codes, o.Metadata[probebase.MetadataCode])
		assert.Contains(t, o.Evidence, "POST /users with invalid JSON")
	}
	assert.Equal(t, []string{verboseerrors.CodeStackTrace, verboseerrors.CodeInternalPath}, codes)
}

func TestCheck_EchoedRequestPath_NotABackendPath(t *testing.T) {
	echo := func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("Cannot GET " + r.URL.Path)) //nolint:gosec // echoed on purpose
	}
	assert.Empty(t, pathtest.Run(t, verboseerrors.Check, http.HandlerFunc(echo), "/home/orders"))

	leak := func(w http.ResponseWriter, r *http.Request) {
		echo(w, r)
		_, _ = w.Write([]byte(": open /var/www/app/index.php"))
	}
	assert.Equal(t, []string{verboseerrors.CodeInternalPath + " "}, pathtest.Run(t, verboseerrors.Check, http.HandlerFunc(leak), "/home/orders"))
}
