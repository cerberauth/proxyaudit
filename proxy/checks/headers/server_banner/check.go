// Package serverbanner checks whether the Server or X-Powered-By response
// headers disclose the proxy/backend software and, worse, its version.
package serverbanner

import (
	"context"
	_ "embed"
	"regexp"
	"strings"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
	"github.com/cerberauth/proxyaudit/findings"
	"github.com/cerberauth/proxyaudit/proxy/probebase"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("server_banner", checkYAML)

// versionPattern matches a dotted version number, e.g. "1.18.0" in
// "nginx/1.18.0" — its presence turns a mere software-name disclosure into
// a version disclosure, which is easier to match against known CVEs.
var versionPattern = regexp.MustCompile(`\d+\.\d+`)

// Codes carried in the Metadata of this check's observations.
const (
	CodeVersionDisclosed    = "banner.version_disclosed"
	CodeTechnologyDisclosed = "banner.technology_disclosed"
)

var banners = []struct{ header, title, description string }{
	{"Server", "Server header discloses software name", "The Server response header identifies the fronting software"},
	{"X-Powered-By", "X-Powered-By header discloses backend technology", "The X-Powered-By response header identifies the backend technology"},
}

var Check = checkdef.NewCheck(Def, func(_ context.Context, _ harnessx.Target, store harnessx.ResultStore) (harnessx.Result, error) {
	fetched, ok := probebase.Fetch(store)
	if !ok || fetched.Err != nil {
		return harnessx.Result{Err: probebase.ErrFetchUnavailable}, nil
	}

	var observations []harnessx.Observation
	for _, banner := range banners {
		value := strings.Join(fetched.Header.Values(banner.header), ", ")
		if value == "" {
			continue
		}
		code, title, description := CodeTechnologyDisclosed, banner.title, banner.description
		if versionPattern.MatchString(value) {
			code, title, description = CodeVersionDisclosed, title+" and version", description+" and its version"
		}
		observations = append(observations, harnessx.Observation{
			Title:       title,
			Description: description + ", helping an attacker target known vulnerabilities.",
			Evidence:    banner.header + ": " + value,
			Metadata:    map[string]string{probebase.MetadataCode: code, "header": banner.header},
		})
	}

	return harnessx.Result{Observations: fetched.Proven(observations)}, nil
}, checkdef.WithSkip(probebase.SkipUnlessFetched))
