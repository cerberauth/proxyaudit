// Package scanctx defines proxy's scenario context — ScanContext — kept
// as a separate leaf package (rather than living in the proxy root) so
// both individual checks and proxy's own check registry (which imports
// every check package) can depend on it without an import cycle.
package scanctx

import (
	"context"
	"crypto/x509"
	"io"
	"net/http"
	"time"

	"github.com/cerberauth/harnessx"
)

// ProxyEngine identifies (or hints at) the reverse proxy / gateway software
// fronting the target, so checks can adjust applicability or evidence
// paths (e.g. Traefik's /api/, Envoy's admin interface).
type ProxyEngine string

const (
	EngineUnknown ProxyEngine = "unknown"
	EngineNginx   ProxyEngine = "nginx"
	EngineTraefik ProxyEngine = "traefik"
	EngineEnvoy   ProxyEngine = "envoy"
	EngineCaddy   ProxyEngine = "caddy"
	EngineHAProxy ProxyEngine = "haproxy"
)

// ScanContext carries scenario axes so the same check can adjust
// applicability/severity based on context. It is stored as
// harnessx.Target.Data and read back by checks via TargetContext, mirroring
// how jwtop's checkbase.ProbeCtx rides along on harnessx.Target.Data.
//
// Extend this struct in later milestones (e.g. DeploymentModel,
// TLSTerminationPoint) rather than creating parallel context types.
type ScanContext struct {
	// Engine hints the fronting proxy software, either detected or
	// supplied via --engine. EngineUnknown is a valid, common value.
	Engine ProxyEngine

	// Aggressive gates Agg-tier checks not yet present in v0.1 — checks
	// that are more intrusive or more likely to produce noise/false
	// positives. Must default false.
	Aggressive bool

	// HTTPClient is the client checks use for ordinary requests. Defaults
	// to http.DefaultClient via TargetContext when nil.
	HTTPClient *http.Client

	// RootCAs overrides the trust store used to verify the target's TLS
	// certificate chain. Nil means the system trust store. Tests set this
	// to a pool containing the test server's self-signed certificate.
	RootCAs *x509.CertPool

	// NewRequest, when set, builds the base request of the probes, so an
	// embedder controls their method, body, headers and credentials; the
	// transport and rate limit come from HTTPClient. See Request.
	NewRequest RequestFactory

	// Response, when set, is a response already obtained for the target URL,
	// used instead of sending the shared fetch.
	Response *Response

	// HSTSMinMaxAge is the shortest Strict-Transport-Security max-age not
	// reported as too low. Zero means 180 days.
	HSTSMinMaxAge time.Duration
}

// RequestFactory builds the base request of a probe. method and url are what
// the probe sends by default. A GET probe stands for the request of the
// resource under test, so the factory may answer it with another method and
// a body; any other method is part of the probe and is kept.
type RequestFactory func(ctx context.Context, method, url string) (*http.Request, error)

// Response is an HTTP response an embedder already holds for the target.
type Response struct {
	StatusCode int
	Header     http.Header
	Body       []byte
}

// Request builds a probe request from NewRequest, or a bare request without
// it. The probe's own body, when not nil, replaces the factory's; the caller
// sets its headers on the result.
func (s *ScanContext) Request(ctx context.Context, method, url string, body io.Reader) (*http.Request, error) {
	bare, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil || s.NewRequest == nil {
		return bare, err
	}
	req, err := s.NewRequest(ctx, method, url)
	if err != nil {
		return nil, err
	}
	if method != http.MethodGet {
		req.Method = method
	}
	if body != nil {
		req.Body, req.GetBody, req.ContentLength = bare.Body, bare.GetBody, bare.ContentLength
	}
	return req, nil
}

// NoRedirectClient returns HTTPClient set up to return redirects instead of
// following them.
func (s *ScanContext) NoRedirectClient() *http.Client {
	client := *s.HTTPClient
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &client
}

// NewTarget builds a harnessx.Target for url carrying sctx as Target.Data,
// the shape every proxy check expects.
func NewTarget(url string, sctx *ScanContext) harnessx.Target {
	if sctx == nil {
		sctx = &ScanContext{}
	}
	return harnessx.Target{URL: url, Data: sctx}
}

// TargetContext reads the *ScanContext off target.Data, falling back to a
// zero-value context (HTTPClient defaulted) if the target wasn't built via
// NewTarget.
func TargetContext(target harnessx.Target) *ScanContext {
	sctx, ok := target.Data.(*ScanContext)
	if !ok || sctx == nil {
		sctx = &ScanContext{}
	}
	if sctx.HTTPClient == nil {
		// Checks run concurrently on the same context: default a copy.
		defaulted := *sctx
		defaulted.HTTPClient = http.DefaultClient
		return &defaulted
	}
	return sctx
}
