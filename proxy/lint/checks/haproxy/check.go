// Package haproxy reviews an HAProxy configuration.
package haproxy

import (
	"context"
	_ "embed"
	"slices"
	"strings"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"

	"github.com/cerberauth/proxyaudit/findings"
	"github.com/cerberauth/proxyaudit/proxy/lint/lintctx"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("lint_haproxy", checkYAML)

// Codes carried in the Metadata of this check's observations.
const (
	CodeStatsUnauthenticated  = "haproxy.stats_unauthenticated"
	CodeRuntimeAPIExposed     = "haproxy.runtime_api_exposed"
	CodeForwardedForPreserved = "haproxy.forwardfor_if_none"
	CodeUpstreamUnverified    = "haproxy.upstream_certificate_not_verified"
	CodeDeprecatedTLSVersion  = "haproxy.tls_deprecated_version"
)

var deprecatedVersions = []string{"SSLv3", "TLSv1.0", "TLSv1.1"}

var Check = checkdef.NewCheck(Def, func(_ context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	config, _ := lintctx.From(target)

	var observations []harnessx.Observation
	for _, section := range config.Directives {
		observations = append(observations, inspect(section)...)
	}
	return harnessx.Result{Observations: observations}, nil
}, checkdef.WithSkip(lintctx.SkipUnless(lintctx.TypeHAProxy)))

func line(d *lintctx.Directive) string {
	return strings.Join(append([]string{d.Name}, d.Args...), " ")
}

func inspect(section *lintctx.Directive) []harnessx.Observation {
	var out []harnessx.Observation
	report := func(code string, finding harnessx.FindingID, title, description string, at *lintctx.Directive) {
		o := lintctx.Observation(code, finding, title, description, line(at), at)
		if code == CodeStatsUnauthenticated {
			// An ACL or the bind address may protect the page.
			o.Confidence = harnessx.ConfidenceFirm
		}
		out = append(out, o)
	}
	name := section.Name
	if len(section.Args) > 0 {
		name += " " + section.Args[0]
	}

	var stats *lintctx.Directive
	protected := false
	for _, d := range section.Block {
		text := line(d)
		switch {
		case d.Name == "stats" && len(d.Args) > 0 && (d.Args[0] == "enable" || d.Args[0] == "uri"):
			stats = d
		case d.Name == "stats" && len(d.Args) > 0 && (d.Args[0] == "auth" || d.Args[0] == "http-request"),
			strings.HasPrefix(text, "http-request auth"), strings.HasPrefix(text, "http-request deny"), strings.HasPrefix(text, "tcp-request connection reject"):
			protected = true
		case strings.HasPrefix(text, "stats socket ") && exposedSocket(d.Args[1]):
			report(CodeRuntimeAPIExposed, "exposed-management-interface", "Runtime API listening on "+d.Args[1],
				"The runtime API changes backends and certificates without authentication. Use a unix socket or loopback.", d)
		case d.Name == "option" && len(d.Args) > 1 && d.Args[0] == "forwardfor" && slices.Contains(d.Args, "if-none"):
			report(CodeForwardedForPreserved, "client-ip-header-spoofing", "Client-supplied X-Forwarded-For kept in "+name,
				"if-none leaves the header a client sent, so the client chooses the address the backend sees.", d)
		case d.Name == "ssl-server-verify" && len(d.Args) == 1 && d.Args[0] == "none":
			report(CodeUpstreamUnverified, "upstream-certificate-not-verified", "Upstream certificates are not verified",
				"ssl-server-verify none accepts any certificate from the servers.", d)
		case (d.Name == "server" || d.Name == "default-server") && followedBy(d.Args, "verify", "none"):
			report(CodeUpstreamUnverified, "upstream-certificate-not-verified", "Certificate of "+d.Args[0]+" not verified in "+name,
				"verify none accepts any certificate from the server.", d)
		}
		for _, version := range deprecatedVersions {
			if followedBy(d.Args, "ssl-min-ver", version) {
				report(CodeDeprecatedTLSVersion, "tls-deprecated-protocol", version+" allowed in "+name, "SSL 3.0, TLS 1.0 and 1.1 are deprecated.", d)
			}
		}
	}
	if stats != nil && !protected {
		report(CodeStatsUnauthenticated, "exposed-management-interface", "Statistics page without authentication in "+name,
			"The statistics page discloses backends and their health. Add stats auth or restrict who can reach it.", stats)
	}
	return out
}

func followedBy(args []string, key, value string) bool {
	i := slices.Index(args, key)
	return i >= 0 && i+1 < len(args) && args[i+1] == value
}

// exposedSocket reports a runtime API socket bound to a TCP address other
// than loopback.
func exposedSocket(address string) bool {
	if strings.HasPrefix(address, "/") || strings.HasPrefix(address, "unix@") || strings.HasPrefix(address, "abns@") || strings.HasPrefix(address, "fd@") {
		return false
	}
	address = strings.TrimPrefix(strings.TrimPrefix(address, "ipv4@"), "ipv6@")
	return strings.Contains(address, ":") &&
		!strings.HasPrefix(address, "127.") && !strings.HasPrefix(address, "localhost:") && !strings.HasPrefix(address, "::1:")
}
