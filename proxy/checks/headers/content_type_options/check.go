// Package contenttypeoptions checks for X-Content-Type-Options: nosniff.
package contenttypeoptions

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

var Def = findings.Catalog.MustParseCheckDefYAML("content_type_options", checkYAML)

const headerName = "X-Content-Type-Options"

// CodeMissing is carried in the Metadata of this check's observations.
const CodeMissing = "content_type_options.missing"

var Check = checkdef.NewCheck(Def, func(_ context.Context, _ harnessx.Target, store harnessx.ResultStore) (harnessx.Result, error) {
	fetched, ok := probebase.Fetch(store)
	if !ok || fetched.Err != nil {
		return harnessx.Result{Err: probebase.ErrFetchUnavailable}, nil
	}

	// Browsers read the first of the comma-separated values.
	value, _, _ := strings.Cut(fetched.Header.Get(headerName), ",")
	if strings.EqualFold(strings.TrimSpace(value), "nosniff") {
		return harnessx.Result{}, nil
	}

	return harnessx.Result{Observations: fetched.Proven(probebase.WithContentType(fetched.Header, false, harnessx.Observation{
		Title:       headerName + " header is missing or not set to nosniff",
		Description: "The response does not set X-Content-Type-Options: nosniff, allowing browsers to MIME-sniff the response into an unintended, potentially executable content type.",
		Evidence:    headerName + ": " + fetched.Header.Get(headerName),
		Metadata:    map[string]string{probebase.MetadataCode: CodeMissing},
	}))}, nil
}, checkdef.WithSkip(probebase.SkipUnlessFetched))
