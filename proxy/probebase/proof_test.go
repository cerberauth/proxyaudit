package probebase_test

import (
	"net/http"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/proxyaudit/proxy/probebase"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProofHelpers(t *testing.T) {
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com/", nil)
	require.NoError(t, err)
	req.Host = "other.example"

	exchange := probebase.Record(req, 200, nil, []byte("secret"))

	assert.Equal(t, "other.example", exchange.RequestHeader.Get("Host"))
	assert.Equal(t, "(response body withheld)", string(probebase.Withheld(exchange).ResponseBody))
	assert.Nil(t, probebase.HeadersOnly(exchange).ResponseBody)
	assert.Equal(t, "secret", string(exchange.ResponseBody))
	assert.Nil(t, probebase.Withheld(nil))
	assert.Nil(t, probebase.Record(nil, 200, nil, nil))

	observations := (&probebase.FetchResult{Exchange: exchange}).Proven([]harnessx.Observation{{}})
	require.NotNil(t, observations[0].Exchange)
}
