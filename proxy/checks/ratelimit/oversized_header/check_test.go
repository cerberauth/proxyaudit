package oversizedheader_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cerberauth/proxyaudit/proxy/checks/internal/checktest"
	oversizedheader "github.com/cerberauth/proxyaudit/proxy/checks/ratelimit/oversized_header"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOversizedHeader(t *testing.T) {
	server := httptest.NewServer(checktest.Status(http.StatusOK))
	defer server.Close()

	observations := checktest.Run(t, oversizedheader.Check, server)

	require.Len(t, observations, 1)
	require.NotNil(t, observations[0].Baseline)
	assert.Contains(t, observations[0].Exchange.RequestHeader.Get("X-Proxyaudit-Pad"), "bytes)")
}
