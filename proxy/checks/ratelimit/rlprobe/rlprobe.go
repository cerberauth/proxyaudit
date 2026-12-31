// Package rlprobe holds the small request helpers the rate-limit checks
// share: a single GET that reports only its status, a bounded burst, and
// the predicate for a throttled response. Bursts are deliberately small so
// the probe measures throttling behaviour without approximating a flood.
package rlprobe

import (
	"context"
	"net/http"

	"github.com/cerberauth/proxyaudit/proxy/probebase"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/proxyaudit/proxy/scanctx"
)

// BurstSize is the number of requests a burst sends — enough to cross a
// modest per-IP limit, not enough to be a denial-of-service in itself.
const BurstSize = 20

// Throttled reports whether status is a rate-limit rejection.
func Throttled(status int) bool {
	return status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable
}

// Get sends one GET to url with the given headers set and returns the
// response status code (0 on a transport error).
func Get(ctx context.Context, sctx *scanctx.ScanContext, url string, headers map[string]string) (int, error) {
	status, _, err := Exchange(ctx, sctx, url, headers)
	return status, err
}

// Exchange is Get returning the request and the response as well, without its
// body.
func Exchange(ctx context.Context, sctx *scanctx.ScanContext, url string, headers map[string]string) (int, *harnessx.Exchange, error) {
	req, err := sctx.Request(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	// Don't follow redirects to another origin; the status of the proxy's
	// own immediate response is what matters.
	harnessx.AddRequests(ctx, 1)
	resp, err := sctx.NoRedirectClient().Do(req)
	if err != nil {
		return 0, nil, err
	}
	_ = resp.Body.Close()
	return resp.StatusCode, probebase.Record(req, resp.StatusCode, resp.Header, nil), nil
}

// Burst sends n sequential GETs to url and returns each status (0 for a
// transport error) and the last exchange. It stops early once a throttled
// status appears, since callers only need to know whether and when throttling
// kicks in.
func Burst(ctx context.Context, sctx *scanctx.ScanContext, url string, n int) ([]int, *harnessx.Exchange, error) {
	statuses := make([]int, 0, n)
	var last *harnessx.Exchange
	for range n {
		status, exchange, err := Exchange(ctx, sctx, url, nil)
		if err != nil {
			return statuses, last, err
		}
		statuses, last = append(statuses, status), exchange
		if Throttled(status) {
			break
		}
	}
	return statuses, last, nil
}

// AnyThrottled reports whether any status in the slice is a throttle.
func AnyThrottled(statuses []int) bool {
	for _, s := range statuses {
		if Throttled(s) {
			return true
		}
	}
	return false
}
