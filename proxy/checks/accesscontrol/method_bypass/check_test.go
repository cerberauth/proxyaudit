package methodbypass_test

import (
	"net/http"
	"testing"

	methodbypass "github.com/cerberauth/proxyaudit/proxy/checks/accesscontrol/method_bypass"
	"github.com/cerberauth/proxyaudit/proxy/checks/internal/checktest"
)

func TestMethodBypass(t *testing.T) {
	vulnerable := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin" || r.Method != http.MethodHead {
			w.WriteHeader(http.StatusForbidden)
		}
	}
	checktest.Confirmed(t, methodbypass.Check, vulnerable, checktest.Status(http.StatusForbidden))
}
