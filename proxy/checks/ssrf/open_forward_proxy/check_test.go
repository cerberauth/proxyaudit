package openforwardproxy_test

import (
	"net/http"
	"testing"

	"github.com/cerberauth/proxyaudit/proxy/checks/internal/checktest"
	openforwardproxy "github.com/cerberauth/proxyaudit/proxy/checks/ssrf/open_forward_proxy"
)

func TestOpenForwardProxy(t *testing.T) {
	vulnerable := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.IsAbs() {
			_, _ = w.Write([]byte("Example Domain"))
		}
	}
	checktest.Confirmed(t, openforwardproxy.Check, vulnerable, checktest.Status(http.StatusForbidden))
}
