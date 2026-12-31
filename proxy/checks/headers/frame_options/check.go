// Package frameoptions checks for X-Frame-Options or a CSP frame-ancestors
// directive that would prevent the response from being framed.
package frameoptions

import (
	"context"
	_ "embed"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
	"github.com/cerberauth/proxyaudit/findings"
	"github.com/cerberauth/proxyaudit/proxy/probebase"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("frame_options", checkYAML)

// CodeMissing is carried in the Metadata of this check's observations.
const CodeMissing = "frame_options.missing"

var Check = checkdef.NewCheck(Def, func(_ context.Context, _ harnessx.Target, store harnessx.ResultStore) (harnessx.Result, error) {
	fetched, ok := probebase.Fetch(store)
	if !ok || fetched.Err != nil {
		return harnessx.Result{Err: probebase.ErrFetchUnavailable}, nil
	}

	if fetched.Header.Get("X-Frame-Options") != "" {
		return harnessx.Result{}, nil
	}
	for _, policy := range probebase.ParseCSP(fetched.Header.Values("Content-Security-Policy")) {
		if _, ok := policy["frame-ancestors"]; ok {
			return harnessx.Result{}, nil
		}
	}

	return harnessx.Result{Observations: fetched.Proven(probebase.WithContentType(fetched.Header, true, harnessx.Observation{
		Title:       "No clickjacking protection",
		Description: "The response sets neither X-Frame-Options nor a CSP frame-ancestors directive, so it can be embedded in a frame on an attacker-controlled page.",
		Evidence:    "no X-Frame-Options header and no frame-ancestors CSP directive in response",
		Metadata:    map[string]string{probebase.MetadataCode: CodeMissing},
	}))}, nil
}, checkdef.WithSkip(probebase.SkipUnlessFetched))
