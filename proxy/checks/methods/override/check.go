// Package override checks whether an override header or query parameter
// changes the method a server executes, and whether doing so skips
// authentication.
//
// Each probe is sent on a "wire" method the resource answers differently from
// its own method, asking to be executed as the resource's own method. It is
// accepted when the response is the resource's own rather than the wire
// method's. OPTIONS is the wire method, and also POST with --aggressive,
// since many frameworks only honor overrides on POST.
package override

import (
	"bytes"
	"cmp"
	"context"
	_ "embed"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"

	"github.com/cerberauth/proxyaudit/findings"
	"github.com/cerberauth/proxyaudit/proxy/probebase"
	"github.com/cerberauth/proxyaudit/proxy/scanctx"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("override", checkYAML)

// Codes carried in the Metadata of this check's observations.
const (
	CodeOverrideAccepted   = "method.override_accepted"
	CodeOverrideAuthBypass = "method.override_auth_bypass"
)

const queryParameter = "_method"

var overrideHeaders = []string{"X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"}

// credentialHeaders are removed from a probe to send it anonymously.
var credentialHeaders = []string{"Authorization", "Cookie", "Proxy-Authorization"}

var safeMethods = []string{http.MethodGet, http.MethodHead, http.MethodOptions}

// override is one way of asking for another method.
type override struct {
	name  string
	apply func(req *http.Request, method string)
}

// overrides lists one entry per distinct header, names compared as net/http
// canonicalises them, and the query parameter.
func overrides() []override {
	var out []override
	seen := map[string]bool{}
	for _, header := range overrideHeaders {
		if key := http.CanonicalHeaderKey(header); !seen[key] {
			seen[key] = true
			out = append(out, override{header, func(req *http.Request, method string) { req.Header.Set(header, method) }})
		}
	}
	return append(out, override{queryParameter + " query parameter", func(req *http.Request, method string) {
		if req.URL.RawQuery != "" {
			req.URL.RawQuery += "&"
		}
		req.URL.RawQuery += queryParameter + "=" + method
	}})
}

var errNoResponse = errors.New("no response")

type response struct {
	status   int
	body     []byte
	exchange *harnessx.Exchange
}

func (r *response) equal(o *response) bool {
	return r != nil && o != nil && r.status == o.status && bytes.Equal(r.body, o.body)
}

type prober struct {
	sctx *scanctx.ScanContext
	url  string
}

// send returns nil without an error when the transport failed.
func (p *prober) send(ctx context.Context, method string, anonymous bool, o *override, asMethod string) (*response, error) {
	req, err := p.sctx.Request(ctx, method, p.url, nil)
	if err != nil {
		return nil, err
	}
	client := p.sctx.NoRedirectClient()
	if anonymous {
		for _, header := range credentialHeaders {
			req.Header.Del(header)
		}
		client.Jar = nil
	}
	if o != nil {
		o.apply(req, asMethod)
	}

	harnessx.AddRequests(ctx, 1)
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, probebase.MaxBodyBytes))
	return &response{resp.StatusCode, body, probebase.Record(req, resp.StatusCode, resp.Header, nil)}, nil
}

var Check = checkdef.NewCheck(Def, func(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	sctx := scanctx.TargetContext(target)
	p := &prober{sctx: sctx, url: target.URL}

	// The resource's own request: the request factory may give it another
	// method than GET, and credentials.
	own, err := sctx.Request(ctx, http.MethodGet, target.URL, nil)
	if err != nil {
		return harnessx.Result{Err: err}, nil
	}
	method := own.Method
	if !sctx.Aggressive && !slices.Contains(safeMethods, method) {
		return harnessx.Result{Skipped: true, SkipReason: "overriding to " + method + " changes state — rerun with --aggressive"}, nil
	}
	wires := []string{http.MethodOptions}
	if sctx.Aggressive {
		wires = append(wires, http.MethodPost)
	}

	baseline, err := p.send(ctx, http.MethodGet, false, nil, "")
	if err != nil || baseline == nil {
		return harnessx.Result{Err: err}, nil
	}

	for _, wire := range wires {
		if wire == method {
			continue
		}
		observations, err := p.probeWire(ctx, wire, method, baseline, authenticated(own))
		if err != nil || len(observations) > 0 {
			return harnessx.Result{Observations: observations, Err: err}, nil
		}
	}
	return harnessx.Result{}, nil
})

func authenticated(req *http.Request) bool {
	return slices.ContainsFunc(credentialHeaders, func(header string) bool { return req.Header.Get(header) != "" })
}

// probeWire sends every override on wire, asking for method, whose own
// response is baseline.
func (p *prober) probeWire(ctx context.Context, wire, method string, baseline *response, withCredentials bool) ([]harnessx.Observation, error) {
	// Without a difference between the two methods, an accepted override
	// can't be told apart from an ignored one.
	rejected, err := p.send(ctx, wire, false, nil, "")
	if err != nil || rejected == nil || rejected.equal(baseline) {
		return nil, err
	}

	var accepted []string
	var first override
	var proof *response
	for _, o := range overrides() {
		overridden, err := p.send(ctx, wire, false, &o, method)
		if err != nil {
			return nil, err
		}
		if overridden.equal(baseline) {
			if len(accepted) == 0 {
				first, proof = o, overridden
			}
			accepted = append(accepted, o.name)
		}
	}
	if len(accepted) == 0 {
		return nil, nil
	}
	repeat := func(anonymous bool) func() (int, bool, error) {
		return func() (int, bool, error) {
			again, err := p.send(ctx, wire, anonymous, &first, method)
			if err != nil || again == nil {
				return 0, false, cmp.Or(err, errNoResponse)
			}
			return again.status, again.equal(baseline), nil
		}
	}
	confidence, confirmed := harnessx.Confirm("", repeat(false))
	if !confirmed {
		return nil, nil
	}

	evidence := wire + " -> " + http.StatusText(rejected.status) + "; " + wire + " overridden to " + method + " -> " + http.StatusText(baseline.status) + ", the " + method + " response"
	observations := []harnessx.Observation{{
		Confidence:  confidence,
		Exchange:    proof.exchange,
		Baseline:    baseline.exchange,
		FindingID:   "http-method-override-accepted",
		Title:       "HTTP method override accepted",
		Description: "A " + wire + " request is executed as " + method + " when asked through " + strings.Join(accepted, ", ") + ", so rules that only look at the method on the request line can be sidestepped.",
		Evidence:    evidence,
		Metadata:    map[string]string{probebase.MetadataCode: CodeOverrideAccepted, "method": wire, "overrides": strings.Join(accepted, ", ")},
	}}

	if !withCredentials {
		return observations, nil
	}
	anonymous, err := p.send(ctx, http.MethodGet, true, nil, "")
	if err != nil || anonymous == nil || anonymous.equal(baseline) {
		// Nothing to bypass: the response doesn't depend on the credentials.
		return observations, err
	}
	bypass, err := p.send(ctx, wire, true, &first, method)
	if err != nil || !bypass.equal(baseline) {
		return observations, err
	}
	confidence, confirmed = harnessx.Confirm("", repeat(true))
	if !confirmed {
		return observations, nil
	}
	return append(observations, harnessx.Observation{
		Confidence:  confidence,
		Exchange:    bypass.exchange,
		Baseline:    baseline.exchange,
		FindingID:   "http-method-override-auth-bypass",
		Title:       "HTTP method override bypasses authentication",
		Description: "A " + wire + " request without credentials, overridden to " + method + " through " + first.name + ", receives the response the authenticated " + method + " request receives.",
		Evidence:    evidence + ", without credentials",
		Metadata:    map[string]string{probebase.MetadataCode: CodeOverrideAuthBypass, "method": wire, "overrides": first.name},
	}), nil
}
