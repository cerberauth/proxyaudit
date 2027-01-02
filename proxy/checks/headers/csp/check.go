// Package csp checks for the presence of a Content-Security-Policy header.
package csp

import (
	"context"
	_ "embed"
	"slices"
	"strings"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
	"github.com/cerberauth/proxyaudit/findings"
	"github.com/cerberauth/proxyaudit/proxy/probebase"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("csp", checkYAML)

const headerName = "Content-Security-Policy"

// Codes carried in the Metadata of this check's observations.
const (
	CodeMissing               = "csp.missing"
	CodeUnsafeInline          = "csp.unsafe_inline"
	CodeFrameAncestorsMissing = "csp.frame_ancestors_missing"
)

var Check = checkdef.NewCheck(Def, func(_ context.Context, _ harnessx.Target, store harnessx.ResultStore) (harnessx.Result, error) {
	fetched, ok := probebase.Fetch(store)
	if !ok || fetched.Err != nil {
		return harnessx.Result{Err: probebase.ErrFetchUnavailable}, nil
	}

	observations := inspect(fetched.Header.Values(headerName))
	return harnessx.Result{Observations: fetched.Proven(probebase.WithContentType(fetched.Header, true, observations...))}, nil
}, checkdef.WithSkip(probebase.SkipUnlessFetched))

func inspect(values []string) []harnessx.Observation {
	policies := probebase.ParseCSP(values)
	if len(policies) == 0 {
		return []harnessx.Observation{{
			FindingID:   "missing-content-security-policy",
			Title:       headerName + " header is missing",
			Description: "The response does not include a Content-Security-Policy header, leaving browsers without proxy/origin-enforced restrictions on script, style, and resource sources.",
			Evidence:    "no " + headerName + " header in response",
			Metadata:    map[string]string{probebase.MetadataCode: CodeMissing},
		}}
	}

	var observations []harnessx.Observation
	evidence := headerName + ": " + strings.Join(values, ", ")

	var unsafe []string
	for _, kind := range []string{"script", "style"} {
		if allowsInline(policies, kind+"-src-elem", kind+"-src") || allowsInline(policies, kind+"-src-attr", kind+"-src") {
			unsafe = append(unsafe, kind)
		}
	}
	if len(unsafe) > 0 {
		observations = append(observations, harnessx.Observation{
			FindingID:   "unsafe-content-security-policy",
			Title:       headerName + " allows unsafe-inline",
			Description: "The policy allows inline " + strings.Join(unsafe, " and ") + " through 'unsafe-inline', so it does not stop injected markup from running.",
			Evidence:    evidence,
			Metadata:    map[string]string{probebase.MetadataCode: CodeUnsafeInline, "directives": strings.Join(unsafe, ",")},
		})
	}

	if !slices.ContainsFunc(policies, func(p probebase.CSPPolicy) bool { _, ok := p["frame-ancestors"]; return ok }) {
		// Informational: whether the response can be framed is the finding
		// of headers.frame_options, which also honors X-Frame-Options.
		observations = append(observations, harnessx.Observation{
			Title:         headerName + " does not set frame-ancestors",
			Description:   "The policy has no frame-ancestors directive, which default-src does not cover.",
			Evidence:      evidence,
			Metadata:      map[string]string{probebase.MetadataCode: CodeFrameAncestorsMissing},
			Informational: true,
		})
	}

	return observations
}

// allowsInline reports whether inline content stays allowed once every policy
// is applied: each one restricting it keeps 'unsafe-inline', and at least one
// restricts it.
func allowsInline(policies []probebase.CSPPolicy, directives ...string) bool {
	restricted := false
	for _, policy := range policies {
		sources, ok := policy.Effective(append(directives, "default-src")...)
		if !ok {
			continue
		}
		if !keepsUnsafeInline(sources) {
			return false
		}
		restricted = true
	}
	return restricted
}

// keepsUnsafeInline reports whether a source list honors 'unsafe-inline':
// browsers ignore it next to a nonce, a hash or 'strict-dynamic'.
func keepsUnsafeInline(sources []string) bool {
	unsafeInline := false
	for _, source := range sources {
		source = strings.ToLower(source)
		switch {
		case source == "'unsafe-inline'":
			unsafeInline = true
		case source == "'strict-dynamic'",
			strings.HasPrefix(source, "'nonce-"),
			strings.HasPrefix(source, "'sha256-"),
			strings.HasPrefix(source, "'sha384-"),
			strings.HasPrefix(source, "'sha512-"):
			return false
		}
	}
	return unsafeInline
}
