// Package hsts checks for the presence of Strict-Transport-Security and
// sane includeSubDomains, preload, and max-age directives.
package hsts

import (
	"context"
	_ "embed"
	"strconv"
	"strings"
	"time"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
	"github.com/cerberauth/proxyaudit/findings"
	"github.com/cerberauth/proxyaudit/proxy/probebase"
	"github.com/cerberauth/proxyaudit/proxy/scanctx"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("hsts", checkYAML)

const headerName = "Strict-Transport-Security"

// MinSaneMaxAge is the commonly recommended minimum max-age (180 days) for
// an HSTS policy to meaningfully protect visitors between renewals.
const MinSaneMaxAge = 180 * 24 * 60 * 60

// Codes carried in the Metadata of this check's observations.
const (
	CodeMissing             = "hsts.missing"
	CodeMaxAgeTooLow        = "hsts.max_age_too_low"
	CodeNoIncludeSubdomains = "hsts.no_include_subdomains"
	CodeNoPreload           = "hsts.no_preload"
)

var Check = checkdef.NewCheck(Def, func(_ context.Context, target harnessx.Target, store harnessx.ResultStore) (harnessx.Result, error) {
	fetched, ok := probebase.Fetch(store)
	if !ok || fetched.Err != nil {
		return harnessx.Result{Err: probebase.ErrFetchUnavailable}, nil
	}

	minMaxAge := scanctx.TargetContext(target).HSTSMinMaxAge
	if minMaxAge <= 0 {
		minMaxAge = MinSaneMaxAge * time.Second
	}
	// Browsers only process the first of several header lines.
	observations := inspect(fetched.Header.Get(headerName), minMaxAge)
	return harnessx.Result{Observations: fetched.Proven(probebase.WithContentType(fetched.Header, false, observations...))}, nil
}, checkdef.WithSkip(probebase.SkipUnlessFetched))

func inspect(value string, minMaxAge time.Duration) []harnessx.Observation {
	if value == "" {
		return []harnessx.Observation{{
			Title:       "Strict-Transport-Security header is missing",
			Description: "The response does not include a Strict-Transport-Security header, so browsers cannot enforce HTTPS-only access to this host.",
			Evidence:    "no " + headerName + " header in response",
			Metadata:    map[string]string{probebase.MetadataCode: CodeMissing},
		}}
	}

	directives := parseDirectives(value)

	var observations []harnessx.Observation

	maxAge := directives["max-age"]
	maxAgeSeconds, err := strconv.ParseInt(maxAge, 10, 64)
	if err != nil || maxAgeSeconds < int64(minMaxAge/time.Second) {
		observations = append(observations, harnessx.Observation{
			Title:       "Strict-Transport-Security max-age is too low",
			Description: "The HSTS max-age directive is missing or below the required minimum (180 days by default), so the policy expires too quickly to protect returning visitors.",
			Evidence:    headerName + ": " + value,
			Metadata:    map[string]string{probebase.MetadataCode: CodeMaxAgeTooLow, "max_age": maxAge},
		})
	}

	if _, ok := directives["includesubdomains"]; !ok {
		observations = append(observations, harnessx.Observation{
			Title:       "Strict-Transport-Security missing includeSubDomains",
			Description: "The HSTS policy does not set includeSubDomains, leaving subdomains unprotected from protocol downgrade attacks.",
			Evidence:    headerName + ": " + value,
			Metadata:    map[string]string{probebase.MetadataCode: CodeNoIncludeSubdomains},
		})
	}

	if _, ok := directives["preload"]; !ok {
		observations = append(observations, harnessx.Observation{
			Title:       "Strict-Transport-Security missing preload",
			Description: "The HSTS policy does not set preload. This is optional but, combined with browser HSTS-preload-list submission, removes the unprotected first request entirely.",
			Evidence:    headerName + ": " + value,
			Metadata:    map[string]string{probebase.MetadataCode: CodeNoPreload},
		})
	}

	return observations
}

func parseDirectives(value string) map[string]string {
	directives := make(map[string]string)
	for _, part := range strings.Split(value, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		name, val, _ := strings.Cut(part, "=")
		directives[strings.ToLower(strings.TrimSpace(name))] = strings.Trim(strings.TrimSpace(val), `"`)
	}
	return directives
}
