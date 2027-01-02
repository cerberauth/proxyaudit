package probebase

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/cerberauth/harnessx"

	"github.com/cerberauth/proxyaudit/proxy/scanctx"
)

// PathResult is the outcome of a single GET to a specific path on the
// target, used by checks/disclosure to probe a fixed list of
// exposure-prone paths.
type PathResult struct {
	Path       string
	StatusCode int
	Header     http.Header
	Body       []byte
	Err        error
	Exchange   *harnessx.Exchange
}

// ProbePath sends one GET to path resolved against baseURL (query and
// fragment stripped).
func ProbePath(ctx context.Context, sctx *scanctx.ScanContext, baseURL, path string) (*PathResult, error) {
	return ProbePathWithHeaders(ctx, sctx, baseURL, path, nil)
}

// ProbePathWithHeaders sends one GET to path resolved against baseURL
// (query and fragment stripped) with every entry in headers set. Used by
// checks that need to compare a path's behavior with and without a
// client-supplied header (e.g. an ACL bypassed via a spoofed client-IP
// header).
func ProbePathWithHeaders(ctx context.Context, sctx *scanctx.ScanContext, baseURL, path string, headers map[string]string) (*PathResult, error) {
	resolved, err := ResolvePath(baseURL, path)
	if err != nil {
		return nil, err
	}

	req, err := sctx.Request(ctx, http.MethodGet, resolved, nil)
	if err != nil {
		return nil, err
	}
	for name, value := range headers {
		req.Header.Set(name, value)
	}

	fetched, err := do(sctx.HTTPClient, req)
	if err != nil {
		return nil, err
	}
	return &PathResult{
		Path:       path,
		StatusCode: fetched.StatusCode,
		Header:     fetched.Header,
		Body:       fetched.Body,
		Err:        fetched.Err,
		Exchange:   fetched.Exchange,
	}, nil
}

// ResolvePath replaces baseURL's path and query with those of path, strips
// the fragment, and returns the resulting URL as a string.
func ResolvePath(baseURL, path string) (string, error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return "", err
	}
	u.Path, u.RawQuery, _ = strings.Cut(path, "?")
	u.RawPath = ""
	u.Fragment = ""
	return u.String(), nil
}

func (r *PathResult) failure() error {
	if r == nil {
		return nil
	}
	return r.Err
}
