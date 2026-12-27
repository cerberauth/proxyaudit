// Package checktest runs a header check against a fixed response, for the
// table tests of the checks reading the shared fetch.
package checktest

import (
	"context"
	"net/http"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/require"

	"github.com/cerberauth/proxyaudit/proxy/probebase"
	"github.com/cerberauth/proxyaudit/proxy/scanctx"
)

// Observe runs check against a response carrying header, fetched as is.
func Observe(t testing.TB, check harnessx.Check, header http.Header) []harnessx.Observation {
	t.Helper()
	sctx := &scanctx.ScanContext{Response: &scanctx.Response{StatusCode: http.StatusOK, Header: header}}
	engine := harnessx.New(harnessx.WithChecks(probebase.HTTPFetchCheck, check))
	summary, err := engine.Run(context.Background(), scanctx.NewTarget("https://example.com", sctx))
	require.NoError(t, err)
	return summary.Observations
}

// Codes lists the code of each observation, prefixed with the cookie name for
// cookie observations.
func Codes(observations []harnessx.Observation) []string {
	var out []string
	for _, o := range observations {
		code := o.Metadata[probebase.MetadataCode]
		if name := o.Metadata["cookie_name"]; name != "" {
			code = name + " " + code
		}
		out = append(out, code)
	}
	return out
}
