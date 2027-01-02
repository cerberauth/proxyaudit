package contenttypeconsistency_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cerberauth/proxyaudit/proxy/checks/internal/checktest"
	contenttypeconsistency "github.com/cerberauth/proxyaudit/proxy/checks/waf/content_type_consistency"
	"github.com/stretchr/testify/assert"
)

func TestContentTypeConsistency(t *testing.T) {
	vulnerable := func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.RawQuery, "%27%20OR%201%3D1") {
			w.WriteHeader(http.StatusForbidden)
		}
	}
	checktest.Confirmed(t, contenttypeconsistency.Check, vulnerable, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusForbidden)
		}
	})
	checktest.Confirmed(t, contenttypeconsistency.Check, vulnerable, checktest.Status(http.StatusTooManyRequests))
}

func TestContentTypeConsistencyUnconfirmedDelivery(t *testing.T) {
	// nothing is filtered, and only the repeated query string is rate limited:
	// that is no evidence of a filter
	limited := func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusTooManyRequests)
		}
	}
	server := httptest.NewServer(checktest.Repeated(checktest.Status(http.StatusOK), limited))
	defer server.Close()
	assert.Empty(t, checktest.Run(t, contenttypeconsistency.Check, server))
}
