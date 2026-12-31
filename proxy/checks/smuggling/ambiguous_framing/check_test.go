package ambiguousframing_test

import (
	"net/http"
	"testing"

	"github.com/cerberauth/proxyaudit/proxy/checks/internal/checktest"
	ambiguousframing "github.com/cerberauth/proxyaudit/proxy/checks/smuggling/ambiguous_framing"
)

func TestAmbiguousFraming(t *testing.T) {
	vulnerable := func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}
	checktest.Confirmed(t, ambiguousframing.Check, vulnerable, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") == "proxyaudit" && r.ContentLength != 6 {
			w.WriteHeader(http.StatusBadRequest)
		}
	})
}
