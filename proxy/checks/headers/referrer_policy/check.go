// Package referrerpolicy checks for the presence of a Referrer-Policy
// header.
package referrerpolicy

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

var Def = findings.Catalog.MustParseCheckDefYAML("referrer_policy", checkYAML)

const headerName = "Referrer-Policy"

// Codes carried in the Metadata of this check's observations.
const (
	CodeMissing = "referrer_policy.missing"
	CodeUnsafe  = "referrer_policy.unsafe"
)

// policies are the recognised values, true for those leaking the full URL to
// other origins.
var policies = map[string]bool{
	"no-referrer":                     false,
	"no-referrer-when-downgrade":      true,
	"origin":                          false,
	"origin-when-cross-origin":        false,
	"same-origin":                     false,
	"strict-origin":                   false,
	"strict-origin-when-cross-origin": false,
	"unsafe-url":                      true,
}

var Check = checkdef.NewCheck(Def, func(_ context.Context, _ harnessx.Target, store harnessx.ResultStore) (harnessx.Result, error) {
	fetched, ok := probebase.Fetch(store)
	if !ok || fetched.Err != nil {
		return harnessx.Result{Err: probebase.ErrFetchUnavailable}, nil
	}

	value := strings.Join(fetched.Header.Values(headerName), ", ")
	var observation harnessx.Observation
	switch policy := effectivePolicy(value); {
	case policy == "":
		observation = harnessx.Observation{
			Title:       headerName + " header is missing",
			Description: "The response does not include a Referrer-Policy header with a recognised value, so browsers fall back to their default referrer behavior, potentially leaking the request URL to third parties.",
			Evidence:    "no " + headerName + " header in response",
			Metadata:    map[string]string{probebase.MetadataCode: CodeMissing},
		}
		if value != "" {
			observation.Evidence = headerName + ": " + value
		}
	case policies[policy]:
		observation = harnessx.Observation{
			Title:       headerName + " allows " + policy,
			Description: "The effective referrer policy sends the full URL, path and query included, to other origins.",
			Evidence:    headerName + ": " + value,
			Metadata:    map[string]string{probebase.MetadataCode: CodeUnsafe, "policy": policy},
		}
	default:
		return harnessx.Result{}, nil
	}

	return harnessx.Result{Observations: fetched.Proven(probebase.WithContentType(fetched.Header, true, observation))}, nil
}, checkdef.WithSkip(probebase.SkipUnlessFetched))

// effectivePolicy returns the last recognised value of a comma-separated
// list, the one browsers apply.
func effectivePolicy(value string) string {
	effective := ""
	for _, token := range strings.Split(value, ",") {
		token = strings.ToLower(strings.TrimSpace(token))
		if _, ok := policies[token]; ok {
			effective = token
		}
	}
	return effective
}
