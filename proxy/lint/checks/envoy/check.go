// Package envoy reviews an Envoy bootstrap configuration.
package envoy

import (
	"context"
	_ "embed"
	"net/netip"
	"slices"
	"strings"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"

	"github.com/cerberauth/proxyaudit/findings"
	"github.com/cerberauth/proxyaudit/proxy/lint/document"
	"github.com/cerberauth/proxyaudit/proxy/lint/lintctx"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("lint_envoy", checkYAML)

// Codes carried in the Metadata of this check's observations.
const (
	CodeClientAddressUntrusted = "envoy.use_remote_address_disabled"
	CodeAdminExposed           = "envoy.admin_exposed"
	CodeDeprecatedTLSVersion   = "envoy.tls_deprecated_version"
)

var deprecatedVersions = []string{"TLSv1_0", "TLSv1_1"}

var Check = checkdef.NewCheck(Def, func(_ context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	config, _ := lintctx.From(target)
	root := document.Node{Value: config.Document}

	var observations []harnessx.Observation
	report := func(code string, finding harnessx.FindingID, title, description, evidence string) {
		o := lintctx.Observation(code, finding, title, description, evidence, nil)
		if code == CodeClientAddressUntrusted {
			// Meshes and listeners behind a trusted balancer leave it off.
			o.Confidence = harnessx.ConfidenceFirm
		}
		observations = append(observations, o)
	}

	address := root.Get("admin", "address", "socketaddress", "address").String()
	if address != "" && !isLoopback(address) {
		report(CodeAdminExposed, "exposed-management-interface", "Envoy admin interface bound to "+address,
			"The admin interface dumps the configuration and can shut Envoy down, and has no authentication. Bind it to loopback.",
			"admin.address.socket_address.address: "+address)
	}

	root.Walk(func(n document.Node) {
		if strings.HasSuffix(n.Get("@type").String(), ".HttpConnectionManager") && !n.Get("useremoteaddress").True() {
			name := n.Get("statprefix").String()
			report(CodeClientAddressUntrusted, "client-ip-header-spoofing", "Connection manager "+name+" trusts the client's X-Forwarded-For",
				"Without use_remote_address, the client address is read from the X-Forwarded-For the client sent. An edge proxy must set use_remote_address: true and xff_num_trusted_hops to the number of proxies in front of it.",
				"http_connection_manager "+name+": use_remote_address is not true")
		}
		if version := n.Get("tlsminimumprotocolversion").String(); slices.Contains(deprecatedVersions, version) {
			report(CodeDeprecatedTLSVersion, "tls-deprecated-protocol", "TLS context allows "+version,
				"TLS 1.0 and 1.1 are deprecated.", "tls_minimum_protocol_version: "+version)
		}
	})

	return harnessx.Result{Observations: observations}, nil
}, checkdef.WithSkip(lintctx.SkipUnless(lintctx.TypeEnvoy)))

func isLoopback(address string) bool {
	if address == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(address)
	return err == nil && ip.IsLoopback()
}
