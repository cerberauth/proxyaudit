// Package cors sends cross-origin requests from an arbitrary origin, the
// literal "null" origin and origins built around the target host, plus an
// OPTIONS preflight, and inspects the Access-Control-* response headers a
// browser would act on directly. A target without a path is probed on a fixed
// list of common API paths, any other on its own URL only.
package cors

import (
	"context"
	_ "embed"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
	"github.com/cerberauth/proxyaudit/findings"
	"github.com/cerberauth/proxyaudit/proxy/probebase"
	"github.com/cerberauth/proxyaudit/proxy/scanctx"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("cors", checkYAML)

// Codes carried in the Metadata of this check's observations.
const (
	CodeNullOrigin            = "cors.null_origin"
	CodeReflectionWithCookies = "cors.reflection_with_credentials"
	CodeWildcardWithCookies   = "cors.wildcard_with_credentials"
	CodePreflightAnyOrigin    = "cors.preflight_credentials_any_origin"
	CodePreflightMaxAge       = "cors.preflight_max_age"
	CodeWildcard              = "cors.wildcard"
	CodeReflection            = "cors.reflection"
	CodeWeakSuffixMatch       = "cors.weak_suffix_match"
	CodeWeakPrefixMatch       = "cors.weak_prefix_match"
	CodeMissing               = "cors.missing"
)

// Variants are the probes sent to each URL, one request each, in this order:
// the weak matches are only reported where the arbitrary origin was refused.
const (
	variantArbitrary = "arbitrary"
	variantNull      = "null"
	variantSuffix    = "suffix"
	variantPrefix    = "prefix"
	variantPreflight = "preflight"
)

var variants = []string{variantArbitrary, variantNull, variantSuffix, variantPrefix, variantPreflight}

// candidatePaths are the root plus common API/account endpoint conventions
// most likely to carry per-route CORS handling rather than the static
// headers a proxy applies to every response.
var candidatePaths = []string{"/", "/api", "/api/account", "/api/user", "/me"}

const (
	originHeader           = "Origin"
	allowOriginHeader      = "Access-Control-Allow-Origin"
	allowCredentialsHeader = "Access-Control-Allow-Credentials"
	maxAgeHeader           = "Access-Control-Max-Age"
	nullOrigin             = "null"
	wildcard               = "*"
	pathMetadataKey        = "path"

	findingMisconfiguration harnessx.FindingID = "cors-misconfiguration"
	findingReflection       harnessx.FindingID = "cors-origin-reflection"
	findingWildcard         harnessx.FindingID = "cors-wildcard-origin"

	// maxReasonablePreflightCacheSeconds is the Chromium preflight-cache
	// ceiling (2h) — the tightest of the major browsers' caps (Firefox
	// caps at 24h). A server advertising a longer Access-Control-Max-Age
	// than any browser will actually honor is a sign the value wasn't
	// deliberately chosen.
	maxReasonablePreflightCacheSeconds = 7200
)

var Check = checkdef.NewCheck(Def, func(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	p, err := newProber(scanctx.TargetContext(target), target.URL)
	if err != nil {
		return harnessx.Result{Err: err}, nil
	}

	result := harnessx.RunVariants(ctx, variants, harnessx.VariantsSequential, p.run)
	if p.answered && !p.configured && result.Err == nil {
		result.Observations = append(result.Observations, harnessx.Observation{
			Title:         "No CORS headers returned",
			Description:   "No cross-origin probe got an Access-Control-* header back, so browsers refuse cross-origin reads. This is expected for server-to-server APIs and only matters if a web application on another origin must call this one.",
			Evidence:      "no Access-Control-* header on " + p.urls[0],
			Metadata:      map[string]string{probebase.MetadataCode: CodeMissing},
			Informational: true,
			Exchange:      p.proof,
		})
	}
	return result, nil
})

// prober holds what the variants of one run of the check share.
type prober struct {
	sctx *scanctx.ScanContext
	urls []string
	// suffixOrigin and prefixOrigin embed the target host the way a weak
	// allow-list check would accept; empty when the host can't be embedded.
	suffixOrigin, prefixOrigin string

	reflected  map[string]bool // URLs granting the arbitrary origin
	answered   bool
	configured bool
	// proof is the answer to the arbitrary origin, which shows the absence of
	// CORS headers.
	proof *harnessx.Exchange
}

func newProber(sctx *scanctx.ScanContext, targetURL string) (*prober, error) {
	u, err := url.Parse(targetURL)
	if err != nil {
		return nil, err
	}
	p := &prober{sctx: sctx, urls: []string{targetURL}, reflected: map[string]bool{}}
	if u.Path == "" || u.Path == "/" {
		p.urls = nil
		for _, path := range candidatePaths {
			resolved, err := probebase.ResolvePath(targetURL, path)
			if err != nil {
				return nil, err
			}
			p.urls = append(p.urls, resolved)
		}
	}
	if host := u.Hostname(); host != "" && !strings.Contains(host, ":") {
		p.suffixOrigin = u.Scheme + "://evil-" + host
		p.prefixOrigin = u.Scheme + "://" + host + ".evil.example"
	}
	return p, nil
}

func (p *prober) run(ctx context.Context, variant string) (harnessx.Result, error) {
	method, headers := http.MethodGet, map[string]string{}
	switch variant {
	case variantArbitrary:
		headers[originHeader] = probebase.CORSOriginMarker
	case variantNull:
		headers[originHeader] = nullOrigin
	case variantSuffix:
		headers[originHeader] = p.suffixOrigin
	case variantPrefix:
		headers[originHeader] = p.prefixOrigin
	case variantPreflight:
		method = http.MethodOptions
		headers[originHeader] = probebase.CORSOriginMarker
		headers["Access-Control-Request-Method"] = http.MethodPut
		headers["Access-Control-Request-Headers"] = "X-Requested-With"
	}
	if headers[originHeader] == "" {
		return harnessx.Result{Skipped: true, SkipReason: "no origin can be built from the target host"}, nil
	}

	var observations []harnessx.Observation
	for _, probed := range p.urls {
		response, err := probebase.ProbeCORS(ctx, p.sctx, probed, method, headers)
		if err != nil {
			return harnessx.Result{Observations: observations}, err
		}
		if response.Err != nil {
			continue
		}
		for _, o := range p.inspect(variant, probed, headers[originHeader], response) {
			o.Exchange = response.Exchange
			observations = append(observations, o)
		}
	}
	return harnessx.Result{Observations: observations}, nil
}

func (p *prober) inspect(variant, probed, origin string, response *probebase.CORSResult) []harnessx.Observation {
	path := "/"
	if u, err := url.Parse(probed); err == nil && u.Path != "" {
		path = u.Path
	}
	acao := response.Header.Get(allowOriginHeader)
	credentials := response.Header.Get(allowCredentialsHeader) == "true"
	request := http.MethodGet + " " + path + " with Origin: " + origin
	evidence := request + " -> " + allowOriginHeader + ": " + acao
	if credentials {
		evidence += "; " + allowCredentialsHeader + ": true"
	}
	observation := func(code string, finding harnessx.FindingID, title, description string) harnessx.Observation {
		return harnessx.Observation{
			FindingID:   finding,
			Title:       title + ": " + path,
			Description: description,
			Evidence:    evidence,
			Metadata:    map[string]string{probebase.MetadataCode: code, pathMetadataKey: path},
		}
	}

	switch variant {
	case variantArbitrary:
		p.answered = true
		p.proof = response.Exchange
		p.configured = p.configured || hasCORSHeaders(response.Header)
		p.reflected[probed] = acao == origin
		return arbitraryOriginObservations(acao, origin, credentials, observation)
	case variantNull:
		if acao == nullOrigin {
			return []harnessx.Observation{observation(CodeNullOrigin, findingMisconfiguration, "CORS accepts the null origin",
				"The response to a request with Origin: null returned Access-Control-Allow-Origin: null, allowing any sandboxed iframe or file:// page (which browsers send with the literal Origin: null) to read it cross-origin.")}
		}
	case variantSuffix, variantPrefix:
		if acao != origin || p.reflected[probed] {
			return nil
		}
		finding := findingReflection
		if credentials {
			finding = findingMisconfiguration
		}
		if variant == variantSuffix {
			return []harnessx.Observation{observation(CodeWeakSuffixMatch, finding, "CORS origin check accepts a suffix match",
				"An origin merely ending with the target host was granted, so the allow-list compares suffixes: anyone can register such a domain.")}
		}
		return []harnessx.Observation{observation(CodeWeakPrefixMatch, finding, "CORS origin check accepts a prefix match",
			"An origin merely starting with the target host was granted, so the allow-list compares prefixes: anyone can create such a subdomain of their own domain.")}
	case variantPreflight:
		p.configured = p.configured || hasCORSHeaders(response.Header)
		return preflightObservations(path, response)
	}
	return nil
}

// arbitraryOriginObservations flags a reflected or wildcard
// Access-Control-Allow-Origin, told apart by credentials since a browser only
// sends them to a reflected origin, never to a literal wildcard.
func arbitraryOriginObservations(acao, origin string, credentials bool, observation func(string, harnessx.FindingID, string, string) harnessx.Observation) []harnessx.Observation {
	switch {
	case acao == origin && credentials:
		return []harnessx.Observation{observation(CodeReflectionWithCookies, findingMisconfiguration, "Reflected Origin combined with credentialed CORS response",
			"The response reflected an attacker-controlled Origin back in Access-Control-Allow-Origin and set Access-Control-Allow-Credentials: true, letting any site read this endpoint's authenticated response in a victim's browser.")}
	case acao == origin:
		return []harnessx.Observation{observation(CodeReflection, findingReflection, "CORS reflects an arbitrary Origin",
			"The response reflected an attacker-controlled Origin back in Access-Control-Allow-Origin, without credentials, letting any site read what this endpoint returns to anonymous requests.")}
	case acao == wildcard && credentials:
		return []harnessx.Observation{observation(CodeWildcardWithCookies, findingMisconfiguration, "Wildcard Access-Control-Allow-Origin combined with Access-Control-Allow-Credentials",
			"The response set Access-Control-Allow-Origin: * together with Access-Control-Allow-Credentials: true. Browsers reject this exact combination for credentialed requests, but a server sending it is still misconfigured.")}
	case acao == wildcard:
		return []harnessx.Observation{observation(CodeWildcard, findingWildcard, "CORS allows any origin with a wildcard",
			"The response set Access-Control-Allow-Origin: *, so any site can read it. This is expected for public resources only.")}
	}
	return nil
}

func hasCORSHeaders(header http.Header) bool {
	for name := range header {
		if strings.HasPrefix(name, "Access-Control-") {
			return true
		}
	}
	// An allow-list that refused the probe's origin still varies on it.
	return strings.Contains(strings.ToLower(strings.Join(header.Values("Vary"), ",")), "origin")
}

// preflightObservations flags an OPTIONS preflight that grants credentialed
// access to an arbitrary origin, and/or caches that grant (Access-Control-
// Max-Age) for longer than any browser actually honors.
func preflightObservations(path string, result *probebase.CORSResult) []harnessx.Observation {
	var observations []harnessx.Observation

	acao := result.Header.Get(allowOriginHeader)
	acac := result.Header.Get(allowCredentialsHeader)
	if acac == "true" && (acao == probebase.CORSOriginMarker || acao == wildcard) {
		observations = append(observations, harnessx.Observation{
			FindingID:   findingMisconfiguration,
			Title:       "CORS preflight allows credentialed requests from an arbitrary origin: " + path,
			Description: "The OPTIONS preflight response granted Access-Control-Allow-Credentials: true for an attacker-controlled/wildcard Access-Control-Allow-Origin, so the browser will proceed to send the credentialed actual request.",
			Evidence:    "OPTIONS " + path + " with Origin: " + probebase.CORSOriginMarker + " -> " + allowOriginHeader + ": " + acao + "; " + allowCredentialsHeader + ": " + acac,
			Metadata:    map[string]string{probebase.MetadataCode: CodePreflightAnyOrigin, pathMetadataKey: path},
		})
	}

	if maxAge, ok := parseMaxAge(result.Header.Get(maxAgeHeader)); ok && maxAge > maxReasonablePreflightCacheSeconds {
		observations = append(observations, harnessx.Observation{
			FindingID:   findingMisconfiguration,
			Title:       "CORS preflight cache duration exceeds browser ceiling: " + path,
			Description: "The OPTIONS preflight response set Access-Control-Max-Age beyond what any major browser actually caches a preflight for, a sign the value wasn't deliberately tuned — and, combined with a permissive preflight, extends how long a since-revoked grant stays cached client-side.",
			Evidence:    "OPTIONS " + path + " -> " + maxAgeHeader + ": " + result.Header.Get(maxAgeHeader) + "s",
			Metadata:    map[string]string{probebase.MetadataCode: CodePreflightMaxAge, pathMetadataKey: path},
		})
	}

	return observations
}

func parseMaxAge(raw string) (int, bool) {
	if raw == "" {
		return 0, false
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 0, false
	}
	return n, true
}
