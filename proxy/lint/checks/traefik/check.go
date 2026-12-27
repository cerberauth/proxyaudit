// Package traefik reviews a Traefik static or dynamic configuration.
package traefik

import (
	"context"
	_ "embed"
	"slices"
	"sort"
	"strings"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"

	"github.com/cerberauth/proxyaudit/findings"
	"github.com/cerberauth/proxyaudit/proxy/lint/document"
	"github.com/cerberauth/proxyaudit/proxy/lint/lintctx"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("lint_traefik", checkYAML)

// Codes carried in the Metadata of this check's observations.
const (
	CodeAPIInsecure          = "traefik.api_insecure"
	CodeForwardedHeaders     = "traefik.forwarded_headers_insecure"
	CodeProxyProtocol        = "traefik.proxy_protocol_insecure"
	CodeCORSAnyOrigin        = "traefik.cors_any_origin_with_credentials"
	CodeUpstreamUnverified   = "traefik.upstream_certificate_not_verified"
	CodeDeprecatedTLSVersion = "traefik.tls_deprecated_version"
)

var deprecatedVersions = []string{"VersionTLS10", "VersionTLS11"}

var Check = checkdef.NewCheck(Def, func(_ context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	config, _ := lintctx.From(target)
	root := document.Node{Value: config.Document}

	var observations []harnessx.Observation
	report := func(code string, finding harnessx.FindingID, title, description, evidence string) {
		observations = append(observations, lintctx.Observation(code, finding, title, description, evidence, nil))
	}

	if root.Get("api", "insecure").True() {
		report(CodeAPIInsecure, "exposed-management-interface", "Traefik API and dashboard exposed without authentication",
			"api.insecure serves the API and dashboard unauthenticated on the traefik entry point, disclosing routers, services and backends.", "api.insecure: true")
	}

	for name, entryPoint := range root.Get("entrypoints").Map() {
		if entryPoint.Get("forwardedheaders", "insecure").True() {
			report(CodeForwardedHeaders, "client-ip-header-spoofing", "Entry point "+name+" trusts forwarded headers from any client",
				"X-Forwarded-* headers are kept whoever sends them, so a client chooses the address and host the backend sees. List the upstream proxies in trustedIPs instead.",
				"entryPoints."+name+".forwardedHeaders.insecure: true")
		}
		if entryPoint.Get("proxyprotocol", "insecure").True() {
			report(CodeProxyProtocol, "client-ip-header-spoofing", "Entry point "+name+" accepts PROXY protocol from any client",
				"Any client can declare its own source address through the PROXY protocol.", "entryPoints."+name+".proxyProtocol.insecure: true")
		}
	}

	for name, middleware := range root.Get("http", "middlewares").Map() {
		headers := middleware.Get("headers")
		origins := headers.Get("accesscontrolalloworiginlist").Strings()
		regexes := headers.Get("accesscontrolalloworiginlistregex").Strings()
		anyOrigin := slices.Contains(origins, "*") || slices.ContainsFunc(regexes, matchesEverything)
		if anyOrigin && headers.Get("accesscontrolallowcredentials").True() {
			report(CodeCORSAnyOrigin, "cors-misconfiguration", "Middleware "+name+" allows credentialed requests from any origin",
				"Any site can read authenticated responses in a visitor's browser.", "http.middlewares."+name+".headers: any origin with credentials")
		}
	}

	insecure := root.Get("serverstransport", "insecureskipverify").True()
	if insecure {
		report(CodeUpstreamUnverified, "upstream-certificate-not-verified", "Upstream certificates are not verified",
			"serversTransport.insecureSkipVerify accepts any certificate from the backends.", "serversTransport.insecureSkipVerify: true")
	}
	for name, transport := range root.Get("http", "serverstransports").Map() {
		if transport.Get("insecureskipverify").True() {
			report(CodeUpstreamUnverified, "upstream-certificate-not-verified", "Transport "+name+" does not verify upstream certificates",
				"insecureSkipVerify accepts any certificate from the backends.", "http.serversTransports."+name+".insecureSkipVerify: true")
		}
	}

	for name, options := range root.Get("tls", "options").Map() {
		if version := options.Get("minversion").String(); slices.Contains(deprecatedVersions, version) {
			report(CodeDeprecatedTLSVersion, "tls-deprecated-protocol", "TLS options "+name+" allow a deprecated version",
				"TLS 1.0 and 1.1 are deprecated.", "tls.options."+name+".minVersion: "+version)
		}
	}

	// Maps are iterated in random order.
	sort.SliceStable(observations, func(i, j int) bool { return observations[i].Title < observations[j].Title })
	return harnessx.Result{Observations: observations}, nil
}, checkdef.WithSkip(lintctx.SkipUnless(lintctx.TypeTraefik)))

func matchesEverything(regex string) bool {
	regex = strings.TrimSuffix(strings.TrimPrefix(regex, "^"), "$")
	return regex == ".*" || regex == ".+" || regex == "(.*)" || regex == "(.+)"
}
