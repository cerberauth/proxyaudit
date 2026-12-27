// Package proxy is a detection engine for testing whether a reverse proxy
// or API gateway is securely configured. It builds on harnessx for check
// orchestration/dependency wiring and harnessx/checkdef for declarative
// check metadata (CVSS/CWE/OWASP); proxy itself only adds the domain
// layer: the proxy-specific ScanContext (in the scanctx subpackage), the
// individual checks under checks/, and AllChecks, which registers them.
package proxy

import (
	"slices"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
	"github.com/cerberauth/harnessx/embed"

	methodbypass "github.com/cerberauth/proxyaudit/proxy/checks/accesscontrol/method_bypass"
	nginxaliastraversal "github.com/cerberauth/proxyaudit/proxy/checks/accesscontrol/nginx_alias_traversal"
	pathbypass "github.com/cerberauth/proxyaudit/proxy/checks/accesscontrol/path_bypass"
	"github.com/cerberauth/proxyaudit/proxy/checks/caching"
	configexposure "github.com/cerberauth/proxyaudit/proxy/checks/disclosure/config_exposure"
	directorylisting "github.com/cerberauth/proxyaudit/proxy/checks/disclosure/directory_listing"
	exposedmanagement "github.com/cerberauth/proxyaudit/proxy/checks/disclosure/exposed_management"
	verboseerrors "github.com/cerberauth/proxyaudit/proxy/checks/disclosure/verbose_errors"
	contenttypeoptions "github.com/cerberauth/proxyaudit/proxy/checks/headers/content_type_options"
	cookieflags "github.com/cerberauth/proxyaudit/proxy/checks/headers/cookie_flags"
	"github.com/cerberauth/proxyaudit/proxy/checks/headers/cors"
	"github.com/cerberauth/proxyaudit/proxy/checks/headers/csp"
	frameoptions "github.com/cerberauth/proxyaudit/proxy/checks/headers/frame_options"
	permissionspolicy "github.com/cerberauth/proxyaudit/proxy/checks/headers/permissions_policy"
	referrerpolicy "github.com/cerberauth/proxyaudit/proxy/checks/headers/referrer_policy"
	serverbanner "github.com/cerberauth/proxyaudit/proxy/checks/headers/server_banner"
	aclbypass "github.com/cerberauth/proxyaudit/proxy/checks/headertrust/acl_bypass"
	forwardedconsistency "github.com/cerberauth/proxyaudit/proxy/checks/headertrust/forwarded_consistency"
	hostheaderinjection "github.com/cerberauth/proxyaudit/proxy/checks/headertrust/host_header_injection"
	trueclientip "github.com/cerberauth/proxyaudit/proxy/checks/headertrust/true_client_ip"
	vhostconfusion "github.com/cerberauth/proxyaudit/proxy/checks/headertrust/vhost_confusion"
	xforwardedfor "github.com/cerberauth/proxyaudit/proxy/checks/headertrust/x_forwarded_for"
	xforwardedhost "github.com/cerberauth/proxyaudit/proxy/checks/headertrust/x_forwarded_host"
	xrealip "github.com/cerberauth/proxyaudit/proxy/checks/headertrust/x_real_ip"
	methodoverride "github.com/cerberauth/proxyaudit/proxy/checks/methods/override"
	methodtrace "github.com/cerberauth/proxyaudit/proxy/checks/methods/trace"
	h2authoritytrust "github.com/cerberauth/proxyaudit/proxy/checks/protocol/h2_authority_trust"
	missingthrottling "github.com/cerberauth/proxyaudit/proxy/checks/ratelimit/missing_throttling"
	oversizedheader "github.com/cerberauth/proxyaudit/proxy/checks/ratelimit/oversized_header"
	spoofedipbypass "github.com/cerberauth/proxyaudit/proxy/checks/ratelimit/spoofed_ip_bypass"
	ambiguousframing "github.com/cerberauth/proxyaudit/proxy/checks/smuggling/ambiguous_framing"
	internaltargetaccess "github.com/cerberauth/proxyaudit/proxy/checks/ssrf/internal_target_access"
	openforwardproxy "github.com/cerberauth/proxyaudit/proxy/checks/ssrf/open_forward_proxy"
	headerssti "github.com/cerberauth/proxyaudit/proxy/checks/templateinjection/header_ssti"
	"github.com/cerberauth/proxyaudit/proxy/checks/tls/certificate"
	cipherstrength "github.com/cerberauth/proxyaudit/proxy/checks/tls/cipher_strength"
	"github.com/cerberauth/proxyaudit/proxy/checks/tls/drown"
	"github.com/cerberauth/proxyaudit/proxy/checks/tls/heartbleed"
	"github.com/cerberauth/proxyaudit/proxy/checks/tls/hsts"
	httpsredirect "github.com/cerberauth/proxyaudit/proxy/checks/tls/https_redirect"
	protocolversion "github.com/cerberauth/proxyaudit/proxy/checks/tls/protocol_version"
	"github.com/cerberauth/proxyaudit/proxy/checks/tls/robot"
	baselinepayloads "github.com/cerberauth/proxyaudit/proxy/checks/waf/baseline_payloads"
	contenttypeconsistency "github.com/cerberauth/proxyaudit/proxy/checks/waf/content_type_consistency"
	encodingbypass "github.com/cerberauth/proxyaudit/proxy/checks/waf/encoding_bypass"
	"github.com/cerberauth/proxyaudit/proxy/probebase"
)

// Tags telling an embedder how often to run a check: once per host:port, or
// once per resource URL.
const (
	TagScopeHost     = "scope:host"
	TagScopeResource = "scope:resource"
)

// ChecksTagged returns the checks carrying tag, along with the checks they
// depend on.
func ChecksTagged(tag string) []harnessx.Check {
	checks, _ := AllChecks()
	var ids []harnessx.CheckID
	for _, c := range checks {
		if slices.Contains(c.Tags, tag) {
			ids = append(ids, c.ID)
		}
	}
	selected, err := embed.Select(checks, ids...)
	if err != nil {
		panic(err) // every ID comes from checks itself
	}
	return selected
}

// ResolveCheckID returns the ID of the check named id, which may omit the
// "proxy." prefix. It looks among the scan checks and extra. An id naming no
// check is returned unchanged.
func ResolveCheckID(id string, extra ...harnessx.Check) string {
	checks, _ := AllChecks()
	for _, c := range append(checks, extra...) {
		if string(c.ID) == "proxy."+id {
			return string(c.ID)
		}
	}
	return id
}

// AllChecks returns every v0.1 proxy check (shared probes first, in
// dependency order) along with their CheckDef metadata (CVSS/CWE/OWASP),
// keyed by CheckID since harnessx.Check itself doesn't carry that
// metadata. Callers register the returned checks on a harnessx.Engine
// directly; AllChecks itself has no CLI or reporting dependencies.
func AllChecks() ([]harnessx.Check, map[harnessx.CheckID]checkdef.CheckDef) {
	checks := []harnessx.Check{
		// Shared probes other checks depend on.
		probebase.HTTPFetchCheck,
		probebase.TLSInfoCheck,

		// TLS / Transport.
		protocolversion.Check,
		cipherstrength.Check,
		certificate.Check,
		httpsredirect.Check,
		hsts.Check,
		heartbleed.Check,
		drown.Check,
		robot.Check,

		// HTTP Security Headers.
		csp.Check,
		frameoptions.Check,
		contenttypeoptions.Check,
		referrerpolicy.Check,
		permissionspolicy.Check,
		serverbanner.Check,
		cookieflags.Check,
		cors.Check,

		// Client-IP & Header Trust Boundary.
		xforwardedfor.Check,
		xrealip.Check,
		trueclientip.Check,
		xforwardedhost.Check,
		hostheaderinjection.Check,
		vhostconfusion.Check,
		forwardedconsistency.Check,
		aclbypass.Check,

		// Information Disclosure & Exposed Management Interfaces.
		exposedmanagement.Check,
		directorylisting.Check,
		configexposure.Check,
		verboseerrors.Check,

		// Path & Access Control Bypass.
		pathbypass.Check,
		methodbypass.Check,
		nginxaliastraversal.Check,

		// HTTP Method Hygiene.
		methodtrace.Check,
		methodoverride.Check,

		// WAF / Filtering Behavior Validation.
		baselinepayloads.Check,
		encodingbypass.Check,
		contenttypeconsistency.Check,

		// Proxy-Level Template Injection (Agg-tier, --aggressive).
		headerssti.Check,

		// Open Proxy / SSRF via the Proxy (Agg-tier, --aggressive).
		openforwardproxy.Check,
		internaltargetaccess.Check,
		// Request Smuggling / Desync (Agg-tier, --aggressive).
		ambiguousframing.Check,

		// Rate Limiting & DoS Resilience (Agg-tier, --aggressive).
		missingthrottling.Check,
		spoofedipbypass.Check,
		oversizedheader.Check,

		// HTTP/2 & HTTP/3 Protocol-Specific (Agg-tier, --aggressive).
		h2authoritytrust.Check,
	}

	// Caching Behavior & Web Cache Deception, from cache-detective's pack.
	checks = append(checks, caching.Checks()...)

	defs := map[harnessx.CheckID]checkdef.CheckDef{
		protocolversion.Check.ID: protocolversion.Def,
		cipherstrength.Check.ID:  cipherstrength.Def,
		certificate.Check.ID:     certificate.Def,
		httpsredirect.Check.ID:   httpsredirect.Def,
		hsts.Check.ID:            hsts.Def,
		heartbleed.Check.ID:      heartbleed.Def,
		drown.Check.ID:           drown.Def,
		robot.Check.ID:           robot.Def,

		csp.Check.ID:                csp.Def,
		frameoptions.Check.ID:       frameoptions.Def,
		contenttypeoptions.Check.ID: contenttypeoptions.Def,
		referrerpolicy.Check.ID:     referrerpolicy.Def,
		permissionspolicy.Check.ID:  permissionspolicy.Def,
		serverbanner.Check.ID:       serverbanner.Def,
		cookieflags.Check.ID:        cookieflags.Def,
		cors.Check.ID:               cors.Def,

		xforwardedfor.Check.ID:        xforwardedfor.Def,
		xrealip.Check.ID:              xrealip.Def,
		trueclientip.Check.ID:         trueclientip.Def,
		xforwardedhost.Check.ID:       xforwardedhost.Def,
		hostheaderinjection.Check.ID:  hostheaderinjection.Def,
		vhostconfusion.Check.ID:       vhostconfusion.Def,
		forwardedconsistency.Check.ID: forwardedconsistency.Def,
		aclbypass.Check.ID:            aclbypass.Def,

		exposedmanagement.Check.ID: exposedmanagement.Def,
		directorylisting.Check.ID:  directorylisting.Def,
		configexposure.Check.ID:    configexposure.Def,
		verboseerrors.Check.ID:     verboseerrors.Def,

		pathbypass.Check.ID:          pathbypass.Def,
		methodbypass.Check.ID:        methodbypass.Def,
		nginxaliastraversal.Check.ID: nginxaliastraversal.Def,

		methodtrace.Check.ID:    methodtrace.Def,
		methodoverride.Check.ID: methodoverride.Def,

		baselinepayloads.Check.ID:       baselinepayloads.Def,
		encodingbypass.Check.ID:         encodingbypass.Def,
		contenttypeconsistency.Check.ID: contenttypeconsistency.Def,

		headerssti.Check.ID: headerssti.Def,

		openforwardproxy.Check.ID:     openforwardproxy.Def,
		internaltargetaccess.Check.ID: internaltargetaccess.Def,

		ambiguousframing.Check.ID: ambiguousframing.Def,

		missingthrottling.Check.ID: missingthrottling.Def,
		spoofedipbypass.Check.ID:   spoofedipbypass.Def,
		oversizedheader.Check.ID:   oversizedheader.Def,

		h2authoritytrust.Check.ID: h2authoritytrust.Def,
	}

	for _, def := range caching.Defs {
		defs[harnessx.CheckID(def.ID)] = def
	}

	return checks, defs
}
