// Package trace sends TRACE and TRACK requests and checks whether the
// response echoes them back.
package trace

import (
	"bytes"
	"context"
	_ "embed"
	"io"
	"net/http"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"

	"github.com/cerberauth/proxyaudit/findings"
	"github.com/cerberauth/proxyaudit/proxy/probebase"
	"github.com/cerberauth/proxyaudit/proxy/scanctx"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("trace", checkYAML)

// Codes carried in the Metadata of this check's observations.
const (
	CodeTraceEnabled = "method.trace_enabled"
	CodeTrackEnabled = "method.track_enabled"
)

const (
	markerHeader = "X-Proxyaudit-Trace"
	marker       = "proxyaudit-trace-6b1d"
)

var methods = []struct{ name, code string }{
	{http.MethodTrace, CodeTraceEnabled},
	{"TRACK", CodeTrackEnabled},
}

var Check = checkdef.NewCheck(Def, func(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	sctx := scanctx.TargetContext(target)

	var observations []harnessx.Observation
	for _, method := range methods {
		status, echoed, exchange, err := probe(ctx, sctx, method.name, target.URL)
		if err != nil {
			return harnessx.Result{Observations: observations, Err: err}, nil
		}
		if !echoed {
			continue
		}
		observations = append(observations, harnessx.Observation{
			Exchange:    exchange,
			Title:       method.name + " method enabled",
			Description: "The response to a " + method.name + " request echoes the request, headers included, letting a script that can send it read credentials the browser otherwise hides from scripts.",
			// The echoed body is left out: it holds the request's credentials.
			Evidence: method.name + " -> " + http.StatusText(status) + ", echoing the " + markerHeader + " request header",
			Metadata: map[string]string{probebase.MetadataCode: method.code, "method": method.name},
		})
	}
	return harnessx.Result{Observations: observations}, nil
})

// probe reports whether a request with method is echoed back. A transport
// error counts as not echoed.
func probe(ctx context.Context, sctx *scanctx.ScanContext, method, url string) (int, bool, *harnessx.Exchange, error) {
	req, err := sctx.Request(ctx, method, url, nil)
	if err != nil {
		return 0, false, nil, err
	}
	// A TRACE request must not carry content.
	req.Body, req.GetBody, req.ContentLength = nil, nil, 0
	req.Header.Set(markerHeader, marker)

	harnessx.AddRequests(ctx, 1)
	resp, err := sctx.NoRedirectClient().Do(req)
	if err != nil {
		return 0, false, nil, nil
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, probebase.MaxBodyBytes))

	ok := resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices
	// The request line and the marker together tell an echo of the request
	// from a page that merely reflects a header.
	echoed := ok && bytes.Contains(body, []byte(marker)) && bytes.Contains(body, []byte(method+" "))
	return resp.StatusCode, echoed, probebase.Record(req, resp.StatusCode, resp.Header, nil), nil
}
