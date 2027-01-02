package vhostconfusion_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cerberauth/harnessx"
	vhostconfusion "github.com/cerberauth/proxyaudit/proxy/checks/headertrust/vhost_confusion"
	"github.com/cerberauth/proxyaudit/proxy/checks/internal/checktest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const adminHost = "admin.internal"

func TestVHostConfusion(t *testing.T) {
	vulnerable := func(w http.ResponseWriter, r *http.Request) {
		if r.Host == adminHost {
			_, _ = w.Write([]byte("admin"))
			return
		}
		_, _ = w.Write([]byte("home"))
	}
	checktest.Confirmed(t, vhostconfusion.Check, vulnerable, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("home")) })
}

func TestVHostConfusionRateLimited(t *testing.T) {
	admin := func(w http.ResponseWriter, r *http.Request) {
		if r.Host == adminHost {
			_, _ = w.Write([]byte("admin"))
		}
	}
	limited := func(w http.ResponseWriter, r *http.Request) {
		if r.Host == adminHost {
			w.WriteHeader(http.StatusTooManyRequests)
		}
	}
	server := httptest.NewServer(checktest.Repeated(admin, limited))
	defer server.Close()
	observations := checktest.Run(t, vhostconfusion.Check, server)
	require.Len(t, observations, 1)
	assert.Equal(t, harnessx.ConfidenceTentative, observations[0].Confidence, "a repeat which fails does not raise the default")

	// a rate limited answer is not the one of another virtual host
	throttled := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == adminHost {
			http.Error(w, "too many requests", http.StatusTooManyRequests)
		}
	}))
	defer throttled.Close()
	assert.Empty(t, checktest.Run(t, vhostconfusion.Check, throttled))
}
