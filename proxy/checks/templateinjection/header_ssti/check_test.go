package headerssti_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/cerberauth/proxyaudit/proxy/checks/internal/checktest"
	headerssti "github.com/cerberauth/proxyaudit/proxy/checks/templateinjection/header_ssti"
)

func TestHeaderSSTI(t *testing.T) {
	vulnerable := func(w http.ResponseWriter, r *http.Request) {
		for _, value := range r.Header {
			if len(value) > 0 && strings.Contains(value[0], "7919*8039") {
				_, _ = w.Write([]byte("63660841"))
			}
		}
	}
	checktest.Confirmed(t, headerssti.Check, vulnerable, checktest.Status(http.StatusOK))
}
