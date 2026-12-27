package hsts_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cerberauth/proxyaudit/internal/checktest"
	"github.com/cerberauth/proxyaudit/proxy/checks/tls/hsts"
	"github.com/cerberauth/proxyaudit/proxy/probebase"
	"github.com/cerberauth/proxyaudit/proxy/scanctx"
)

const header = "Strict-Transport-Security"

func TestCheck(t *testing.T) {
	tests := []struct {
		name   string
		header http.Header
		codes  []string
	}{
		{"missing", http.Header{}, []string{hsts.CodeMissing}},
		{"weak", http.Header{header: {"max-age=300"}}, []string{hsts.CodeMaxAgeTooLow, hsts.CodeNoIncludeSubdomains, hsts.CodeNoPreload}},
		{"not a number", http.Header{header: {"max-age=never; includeSubDomains; preload"}}, []string{hsts.CodeMaxAgeTooLow}},
		{"valid and quoted", http.Header{header: {`max-age="31536000"; includeSubDomains; preload`}}, nil},
		{"first line only", http.Header{header: {"max-age=31536000; includeSubDomains; preload", "max-age=0"}}, nil},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.codes, checktest.Codes(checktest.Observe(t, hsts.Check, test.header)))
		})
	}
}

func TestCheck_ThresholdFromContext(t *testing.T) {
	sctx := &scanctx.ScanContext{
		HSTSMinMaxAge: time.Hour,
		Response:      &scanctx.Response{Header: http.Header{header: {"max-age=3600; includeSubDomains; preload"}}},
	}
	engine := harnessx.New(harnessx.WithChecks(probebase.HTTPFetchCheck, hsts.Check))
	summary, err := engine.Run(context.Background(), scanctx.NewTarget("https://example.com", sctx))
	require.NoError(t, err)
	assert.Empty(t, summary.Observations)
}
