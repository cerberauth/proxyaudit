package serverbanner_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	serverbanner "github.com/cerberauth/proxyaudit/proxy/checks/headers/server_banner"
	"github.com/cerberauth/proxyaudit/proxy/probebase"
	"github.com/cerberauth/proxyaudit/proxy/scanctx"
)

func TestCheck(t *testing.T) {
	tests := []struct {
		name   string
		header http.Header
		codes  []string
	}{
		{"no banner", http.Header{}, nil},
		{"technology", http.Header{"Server": {"nginx"}}, []string{serverbanner.CodeTechnologyDisclosed}},
		{"version", http.Header{"Server": {"Tomcat/9.0.30"}, "X-Powered-By": {"Express"}}, []string{serverbanner.CodeVersionDisclosed, serverbanner.CodeTechnologyDisclosed}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			sctx := &scanctx.ScanContext{Response: &scanctx.Response{StatusCode: http.StatusOK, Header: test.header}}
			engine := harnessx.New(harnessx.WithChecks(probebase.HTTPFetchCheck, serverbanner.Check))
			summary, err := engine.Run(context.Background(), scanctx.NewTarget("https://example.com", sctx))
			require.NoError(t, err)

			var codes []string
			for _, o := range summary.Observations {
				codes = append(codes, o.Metadata[probebase.MetadataCode])
			}
			assert.Equal(t, test.codes, codes)
		})
	}
}
