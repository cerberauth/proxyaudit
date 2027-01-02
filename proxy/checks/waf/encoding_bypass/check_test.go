package encodingbypass_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/cerberauth/proxyaudit/proxy/checks/internal/checktest"
	encodingbypass "github.com/cerberauth/proxyaudit/proxy/checks/waf/encoding_bypass"
)

func TestEncodingBypass(t *testing.T) {
	vulnerable := func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.RawQuery, "%3Cscript%3E") {
			w.WriteHeader(http.StatusForbidden)
		}
	}
	checktest.Confirmed(t, encodingbypass.Check, vulnerable, checktest.Status(http.StatusForbidden))
	checktest.Confirmed(t, encodingbypass.Check, vulnerable, checktest.Status(http.StatusTooManyRequests))
}
