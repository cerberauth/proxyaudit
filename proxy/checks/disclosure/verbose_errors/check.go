// Package verboseerrors triggers error responses via a nonexistent path and a
// malformed Range header, and matches the bodies against
// proxy/errorsignatures.
package verboseerrors

import (
	"bytes"
	"context"
	_ "embed"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
	"github.com/cerberauth/proxyaudit/findings"
	"github.com/cerberauth/proxyaudit/proxy/errorsignatures"
	"github.com/cerberauth/proxyaudit/proxy/probebase"
	"github.com/cerberauth/proxyaudit/proxy/scanctx"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("verbose_errors", checkYAML)

// Codes carried in the Metadata of this check's observations.
const (
	CodeStackTrace    = "errors.stack_trace"
	CodeFrameworkPage = "errors.framework_page"
	CodeInternalPath  = "errors.internal_path"
)

var disclosures = map[errorsignatures.Kind]struct{ code, title string }{
	errorsignatures.StackTrace:    {CodeStackTrace, "Error response discloses a stack trace"},
	errorsignatures.FrameworkPage: {CodeFrameworkPage, "Error response is a framework error page"},
	errorsignatures.InternalPath:  {CodeInternalPath, "Error response discloses a backend path"},
}

// nonexistentPath is a distinctive, deterministic path unlikely to exist on
// a real deployment, used to trigger the target's default not-found/error
// handler.
const nonexistentPath = "/proxyaudit-nonexistent-check-2f8a1c"

// Inspect reports what the body of a response discloses. request describes
// what was sent, for the evidence. An embedder generating its own malformed
// requests passes their responses here.
func Inspect(request string, body []byte) []harnessx.Observation {
	var observations []harnessx.Observation
	for _, signature := range errorsignatures.Match(body) {
		disclosure := disclosures[signature.Kind]
		var confidence harnessx.Confidence
		if signature.Kind == errorsignatures.InternalPath {
			confidence = harnessx.ConfidenceFirm
		}
		observations = append(observations, harnessx.Observation{
			Confidence:  confidence,
			Title:       disclosure.title,
			Description: "A response discloses internal details (" + signature.Name + ") instead of a generic error.",
			Evidence:    request + " matched: " + signature.Name,
			Metadata:    map[string]string{probebase.MetadataCode: disclosure.code, "signature": signature.Name},
		})
	}
	return observations
}

var Check = checkdef.NewCheck(Def, func(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	sctx := scanctx.TargetContext(target)

	base, err := probebase.BasePath(target.URL)
	if err != nil {
		return harnessx.Result{Err: err}, nil
	}
	targetURL, err := url.Parse(target.URL)
	if err != nil {
		return harnessx.Result{Err: err}, nil
	}
	missing := []string{nonexistentPath}
	if base != "" {
		missing = append(missing, base+nonexistentPath)
	}

	var observations []harnessx.Observation
	reported := map[string]bool{}
	report := func(request string, body []byte, exchange *harnessx.Exchange) {
		for _, o := range Inspect(request, body) {
			o.Exchange = exchange
			if code := o.Metadata[probebase.MetadataCode]; !reported[code] {
				reported[code] = true
				observations = append(observations, o)
			}
		}
	}

	for _, path := range missing {
		notFound, err := probebase.ProbePath(ctx, sctx, target.URL, path)
		if err == nil && notFound.Err == nil {
			report("GET "+path, withoutEcho(notFound.Body, path), notFound.Exchange)
		}
	}
	if body, exchange, err := probeMalformedRange(ctx, sctx, target.URL); err == nil {
		report("GET the target with Range: bytes=abc-xyz", withoutEcho(body, targetURL.Path), exchange)
	}

	return harnessx.Result{Observations: observations}, nil
})

// withoutEcho removes the requested path from body: an error page repeating
// "/home/orders" doesn't disclose a backend path.
func withoutEcho(body []byte, path string) []byte {
	if strings.Trim(path, "/") == "" {
		return body
	}
	return bytes.ReplaceAll(body, []byte(path), nil)
}

func probeMalformedRange(ctx context.Context, sctx *scanctx.ScanContext, targetURL string) ([]byte, *harnessx.Exchange, error) {
	req, err := sctx.Request(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Range", "bytes=abc-xyz")

	harnessx.AddRequests(ctx, 1)
	resp, err := sctx.HTTPClient.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, probebase.MaxBodyBytes))
	return body, probebase.Record(req, resp.StatusCode, resp.Header, body), err
}
