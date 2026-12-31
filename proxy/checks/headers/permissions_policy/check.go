// Package permissionspolicy checks for the presence of a Permissions-Policy
// header.
package permissionspolicy

import (
	"context"
	_ "embed"
	"strings"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
	"github.com/cerberauth/proxyaudit/findings"
	"github.com/cerberauth/proxyaudit/proxy/probebase"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("permissions_policy", checkYAML)

const headerName = "Permissions-Policy"

// CodeMissing is carried in the Metadata of this check's observations.
const CodeMissing = "permissions_policy.missing"

var Check = checkdef.NewCheck(Def, func(_ context.Context, _ harnessx.Target, store harnessx.ResultStore) (harnessx.Result, error) {
	fetched, ok := probebase.Fetch(store)
	if !ok || fetched.Err != nil {
		return harnessx.Result{Err: probebase.ErrFetchUnavailable}, nil
	}

	if strings.TrimSpace(strings.Join(fetched.Header.Values(headerName), "")) != "" {
		return harnessx.Result{}, nil
	}

	return harnessx.Result{Observations: fetched.Proven(probebase.WithContentType(fetched.Header, true, harnessx.Observation{
		Title:       headerName + " header is missing",
		Description: "The response does not include a Permissions-Policy header, so browser features (camera, microphone, geolocation, ...) aren't restricted by policy.",
		Evidence:    "no " + headerName + " header in response",
		Metadata:    map[string]string{probebase.MetadataCode: CodeMissing},
	}))}, nil
}, checkdef.WithSkip(probebase.SkipUnlessFetched))
