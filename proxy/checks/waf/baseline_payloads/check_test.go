package baselinepayloads_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/cerberauth/proxyaudit/proxy/checks/internal/checktest"
	baselinepayloads "github.com/cerberauth/proxyaudit/proxy/checks/waf/baseline_payloads"
)

func TestBaselinePayloads(t *testing.T) {
	// the payloads get through, the benign control too: repeated, they are blocked
	blocked := func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.RawQuery, "proxyaudit-waf-probe") {
			w.WriteHeader(http.StatusForbidden)
		}
	}
	checktest.Confirmed(t, baselinepayloads.Check, checktest.Status(http.StatusOK), blocked)
	checktest.Confirmed(t, baselinepayloads.Check, checktest.Status(http.StatusOK), checktest.Status(http.StatusTooManyRequests))
}
