package h2authoritytrust_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cerberauth/proxyaudit/proxy/checks/internal/checktest"
	h2authoritytrust "github.com/cerberauth/proxyaudit/proxy/checks/protocol/h2_authority_trust"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestH2AuthorityTrust(t *testing.T) {
	reflect := func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(r.Host)) } //nolint:gosec // reflects the authority
	repeated := checktest.Repeated(reflect, checktest.Status(http.StatusOK))
	for name, tt := range map[string]struct {
		handler http.HandlerFunc
		found   int
	}{
		"trusted":   {handler: reflect, found: 1},
		"transient": {handler: repeated},
	} {
		server := httptest.NewUnstartedServer(tt.handler)
		server.EnableHTTP2 = true
		server.StartTLS()
		observations := checktest.Run(t, h2authoritytrust.Check, server)
		server.Close()
		require.Len(t, observations, tt.found, name)
		for _, o := range observations {
			assert.NotNil(t, o.Exchange)
			assert.NotNil(t, o.Baseline)
		}
	}
}
