package pathbypass_test

import (
	"net/http"
	"testing"

	pathbypass "github.com/cerberauth/proxyaudit/proxy/checks/accesscontrol/path_bypass"
	"github.com/cerberauth/proxyaudit/proxy/checks/internal/checktest"
)

func TestPathBypass(t *testing.T) {
	vulnerable := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/admin", "/internal", "/private":
			w.WriteHeader(http.StatusForbidden)
		case "/ADMIN":
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}
	checktest.Confirmed(t, pathbypass.Check, vulnerable, checktest.Status(http.StatusForbidden))
}
