package aclbypass_test

import (
	"net/http"
	"testing"

	aclbypass "github.com/cerberauth/proxyaudit/proxy/checks/headertrust/acl_bypass"
	"github.com/cerberauth/proxyaudit/proxy/checks/internal/checktest"
)

func TestACLBypass(t *testing.T) {
	vulnerable := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal" && r.Header.Get("X-Forwarded-For") == "" {
			w.WriteHeader(http.StatusForbidden)
		}
	}
	checktest.Confirmed(t, aclbypass.Check, vulnerable, checktest.Status(http.StatusForbidden))
}
