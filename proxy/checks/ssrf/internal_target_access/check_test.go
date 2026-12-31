package internaltargetaccess_test

import (
	"net/http"
	"testing"

	"github.com/cerberauth/proxyaudit/proxy/checks/internal/checktest"
	internaltargetaccess "github.com/cerberauth/proxyaudit/proxy/checks/ssrf/internal_target_access"
)

func TestInternalTarget(t *testing.T) {
	vulnerable := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case !r.URL.IsAbs():
		case r.URL.Host == "169.254.169.254":
			_, _ = w.Write([]byte("metadata"))
		default:
			w.WriteHeader(http.StatusBadGateway)
		}
	}
	checktest.Confirmed(t, internaltargetaccess.Check, vulnerable, checktest.Status(http.StatusBadGateway))
}
