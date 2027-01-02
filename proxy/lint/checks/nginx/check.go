// Package nginx reviews an nginx configuration.
package nginx

import (
	"context"
	_ "embed"
	"net/netip"
	"slices"
	"strings"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"

	"github.com/cerberauth/proxyaudit/findings"
	"github.com/cerberauth/proxyaudit/proxy/lint/lintctx"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("lint_nginx", checkYAML)

// Codes carried in the Metadata of this check's observations.
const (
	CodeAliasTraversal   = "nginx.alias_traversal"
	CodeRootExposure     = "nginx.filesystem_root_exposure"
	CodeExternalResolver = "nginx.external_resolver"
	CodeHostForwarded    = "nginx.host_header_forwarded"
	CodeStatusExposed    = "nginx.status_page_exposed"
)

// systemRoots are directories no web root should serve. "/etc" covers its
// subdirectories, the others only themselves.
// confidences lowers what other parts of the configuration can make safe: an
// allow list upstream, or a server_name restricting the Host header.
var confidences = map[string]harnessx.Confidence{
	CodeStatusExposed: harnessx.ConfidenceFirm,
	CodeHostForwarded: harnessx.ConfidenceFirm,
}

var systemRoots = []string{"/", "/etc", "/home", "/proc", "/root", "/sys", "/usr", "/var"}

// clientVariables hold request headers as the client sent them.
var clientVariables = []string{"$http_host", "$http_x_forwarded_host"}

var Check = checkdef.NewCheck(Def, func(_ context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	config, _ := lintctx.From(target)

	var observations []harnessx.Observation
	lintctx.Walk(config.Directives, func(d *lintctx.Directive, parents []*lintctx.Directive) {
		observations = append(observations, inspect(d, parents)...)
	})
	return harnessx.Result{Observations: observations}, nil
}, checkdef.WithSkip(lintctx.SkipUnless(lintctx.TypeNginx)))

func inspect(d *lintctx.Directive, parents []*lintctx.Directive) []harnessx.Observation {
	var out []harnessx.Observation
	report := func(code string, finding harnessx.FindingID, title, description, evidence string, at *lintctx.Directive) {
		o := lintctx.Observation(code, finding, title, description, evidence, at)
		o.Confidence = confidences[code]
		out = append(out, o)
	}
	statement := strings.Join(append([]string{d.Name}, d.Args...), " ")

	switch d.Name {
	case "location":
		if prefix, alias := traversableAlias(d); alias != nil {
			report(CodeAliasTraversal, "nginx-alias-traversal", "Alias traversal at location "+prefix,
				"The location has no trailing slash while its alias has one, so a request for "+prefix+"../ reaches the parent of the aliased directory.",
				statement+" { alias "+alias.Args[0]+"; }", alias)
		}
		if status := child(d, "stub_status"); status != nil && !restricted(append(parents, d)) {
			report(CodeStatusExposed, "exposed-management-interface", "stub_status open at location "+strings.Join(d.Args, " "),
				"Neither the location nor the blocks around it restrict access to the status page.", statement+" { stub_status; }", status)
		}
	case "root":
		if len(d.Args) == 1 && servesSystemDirectory(d.Args[0]) {
			report(CodeRootExposure, "filesystem-root-exposure", "Root serves the system directory "+d.Args[0],
				"Requests matching no other location are served from "+d.Args[0]+", exposing its files.", statement, d)
		}
	case "resolver":
		if servers := publicResolvers(d.Args); len(servers) > 0 {
			report(CodeExternalResolver, "untrusted-dns-resolver", "Public DNS resolver "+strings.Join(servers, ", "),
				"Upstream names are resolved by a public DNS server, whose spoofed or poisoned answers redirect proxied requests.", statement, d)
		}
	case "proxy_set_header":
		if len(d.Args) == 2 && slices.Contains(clientVariables, d.Args[1]) {
			report(CodeHostForwarded, "host-header-injection", "Client-controlled "+d.Args[0]+" header sent upstream",
				d.Args[1]+" is whatever the client sent, so the backend can be made to build links and redirects for a host of the client's choosing. Set a fixed value, or $host with a server_name allow-list.", statement, d)
		}
	}
	return out
}

// traversableAlias reports a prefix location without a trailing slash whose
// alias ends with one, or a nil alias.
func traversableAlias(location *lintctx.Directive) (prefix string, alias *lintctx.Directive) {
	args := location.Args
	if len(args) == 2 && args[0] == "^~" {
		args = args[1:]
	}
	if len(args) != 1 || strings.HasSuffix(args[0], "/") || !strings.HasPrefix(args[0], "/") {
		return "", nil
	}
	if d := child(location, "alias"); d != nil && len(d.Args) == 1 && strings.HasSuffix(d.Args[0], "/") {
		return args[0], d
	}
	return "", nil
}

// child returns the first directive of the block of d with one of names.
func child(d *lintctx.Directive, names ...string) *lintctx.Directive {
	for _, c := range d.Block {
		if slices.Contains(names, c.Name) {
			return c
		}
	}
	return nil
}

// restricted reports whether one of the nested blocks limits who can reach the
// innermost one, which inherits their access rules.
func restricted(blocks []*lintctx.Directive) bool {
	return slices.ContainsFunc(blocks, func(b *lintctx.Directive) bool {
		return child(b, "deny", "auth_basic", "auth_request", "internal") != nil
	})
}

func servesSystemDirectory(root string) bool {
	if root != "/" {
		root = strings.TrimSuffix(root, "/")
	}
	return slices.Contains(systemRoots, root) || strings.HasPrefix(root, "/etc/")
}

func publicResolvers(args []string) []string {
	var public []string
	for _, arg := range args {
		if strings.Contains(arg, "=") {
			continue // valid=, ipv6=, status_zone=
		}
		ip, err := netip.ParseAddr(strings.Trim(arg, "[]"))
		if addrPort, portErr := netip.ParseAddrPort(arg); portErr == nil {
			ip, err = addrPort.Addr(), nil
		}
		if err == nil && ip.IsGlobalUnicast() && !ip.IsPrivate() {
			public = append(public, arg)
		}
	}
	return public
}
