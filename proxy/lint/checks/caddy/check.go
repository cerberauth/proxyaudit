// Package caddy reviews a Caddyfile.
package caddy

import (
	"context"
	_ "embed"
	"net"
	"slices"
	"strings"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"

	"github.com/cerberauth/proxyaudit/findings"
	"github.com/cerberauth/proxyaudit/proxy/lint/lintctx"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("lint_caddy", checkYAML)

// Codes carried in the Metadata of this check's observations.
const (
	CodeTemplates            = "caddy.templates"
	CodeClientHeaderUpstream = "caddy.client_header_forwarded"
	CodeBrowse               = "caddy.directory_browsing"
	CodeAdminExposed         = "caddy.admin_exposed"
	CodeTrustedProxies       = "caddy.trusted_proxies_any"
	CodeUpstreamUnverified   = "caddy.upstream_certificate_not_verified"
	CodeDeprecatedTLSVersion = "caddy.tls_deprecated_version"
)

// confidences lowers templates, which are only exploitable when one of them
// renders a request value, and a forwarded header the backend may ignore.
var confidences = map[string]harnessx.Confidence{
	CodeTemplates:            harnessx.ConfidenceTentative,
	CodeClientHeaderUpstream: harnessx.ConfidenceFirm,
}

var forwardedHeaders = map[string]harnessx.FindingID{
	"host":             "host-header-injection",
	"x-forwarded-host": "x-forwarded-host-trust",
}

var Check = checkdef.NewCheck(Def, func(_ context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	config, _ := lintctx.From(target)

	var observations []harnessx.Observation
	lintctx.Walk(config.Directives, func(d *lintctx.Directive, parents []*lintctx.Directive) {
		observations = append(observations, inspect(d, parents)...)
	})
	return harnessx.Result{Observations: observations}, nil
}, checkdef.WithSkip(lintctx.SkipUnless(lintctx.TypeCaddy)))

// inGlobalOptions reports whether a directive belongs to the block without an
// address that opens a Caddyfile.
func inGlobalOptions(parents []*lintctx.Directive) bool {
	return len(parents) == 1 && parents[0].Name == ""
}

func inspect(d *lintctx.Directive, parents []*lintctx.Directive) []harnessx.Observation {
	var out []harnessx.Observation
	report := func(code string, finding harnessx.FindingID, title, description string) {
		statement := strings.Join(append([]string{d.Name}, d.Args...), " ")
		o := lintctx.Observation(code, finding, title, description, statement, d)
		o.Confidence = confidences[code]
		out = append(out, o)
	}

	switch d.Name {
	case "templates":
		report(CodeTemplates, "header-template-injection", "Templates enabled on responses",
			"Responses are evaluated as Go templates, so a reflected request value can run template functions.")
	case "header_up":
		if len(d.Args) != 2 {
			break
		}
		finding, ok := forwardedHeaders[strings.ToLower(d.Args[0])]
		if ok && fromClientHeader(d.Args[1]) {
			report(CodeClientHeaderUpstream, finding, "Client-controlled "+d.Args[0]+" header sent upstream",
				"The value is copied from a request header the client chooses. Set the canonical host instead.")
		}
	case "file_server":
		browse := slices.Contains(d.Args, "browse") || slices.ContainsFunc(d.Block, func(c *lintctx.Directive) bool { return c.Name == "browse" })
		if browse {
			report(CodeBrowse, "directory-listing", "File server lists directories", "file_server browse exposes the files of the directories it serves.")
		}
	case "admin":
		if inGlobalOptions(parents) && len(d.Args) > 0 && !isLocalAdmin(d.Args[0]) {
			report(CodeAdminExposed, "exposed-management-interface", "Admin API listening on "+d.Args[0],
				"The admin API replaces the running configuration and has no authentication by default. Keep it on loopback.")
		}
	case "trusted_proxies":
		if slices.Contains(d.Args, "0.0.0.0/0") || slices.Contains(d.Args, "::/0") {
			report(CodeTrustedProxies, "client-ip-header-spoofing", "Every client is a trusted proxy",
				"Forwarded headers are believed whoever sends them, so a client chooses the address the backend sees.")
		}
	case "tls_insecure_skip_verify":
		report(CodeUpstreamUnverified, "upstream-certificate-not-verified", "Upstream certificates are not verified", "Any certificate is accepted from the backend.")
	case "protocols":
		if len(d.Args) > 0 && (d.Args[0] == "tls1.0" || d.Args[0] == "tls1.1") {
			report(CodeDeprecatedTLSVersion, "tls-deprecated-protocol", "TLS "+strings.TrimPrefix(d.Args[0], "tls")+" allowed", "TLS 1.0 and 1.1 are deprecated.")
		}
	}
	return out
}

// fromClientHeader reports a placeholder reading a request header.
func fromClientHeader(value string) bool {
	return strings.Contains(value, "{header.") || strings.Contains(value, "{http.request.header.")
}

// isLocalAdmin reports whether an admin address can't be reached from another
// machine.
func isLocalAdmin(address string) bool {
	if address == "off" || strings.HasPrefix(address, "unix/") {
		return true
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = address
	}
	ip := net.ParseIP(host)
	return host == "localhost" || ip != nil && ip.IsLoopback()
}
