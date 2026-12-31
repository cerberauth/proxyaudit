package spoofedipbypass_test

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/cerberauth/proxyaudit/proxy/checks/internal/checktest"
	spoofedipbypass "github.com/cerberauth/proxyaudit/proxy/checks/ratelimit/spoofed_ip_bypass"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSpoofedIPBypass(t *testing.T) {
	for name, tt := range map[string]struct {
		// how many spoofed requests are let through
		allowed int32
		found   int
	}{
		"bypass":    {allowed: 100, found: 1},
		"transient": {allowed: 1},
	} {
		var requests, spoofed atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-Forwarded-For") != "" && spoofed.Add(1) <= tt.allowed {
				return
			}
			if requests.Add(1) > 5 || r.Header.Get("X-Forwarded-For") != "" {
				w.WriteHeader(http.StatusTooManyRequests)
			}
		}))
		observations := checktest.Run(t, spoofedipbypass.Check, server)
		server.Close()

		// 429 is the protection under test: a throttled repeat disproves the bypass
		require.Len(t, observations, tt.found, name)
		for _, o := range observations {
			assert.NotNil(t, o.Exchange)
			assert.NotNil(t, o.Baseline)
		}
	}
}
