package probebase

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"sync"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/proxyaudit/proxy/scanctx"
)

// PathSignature is a single path to probe plus how to recognize a genuine
// exposure hit rather than an ordinary 404/403 (many proxies/apps return
// 200 for unknown paths, so status alone isn't reliable).
type PathSignature struct {
	// Path may carry a query string. It is probed under the host root and
	// under the target's base path.
	Path        string
	Title       string
	Description string
	// Match recognises the content of a hit. Nil accepts any successful
	// response that differs from the answer to a missing path.
	Match func(status int, header http.Header, body []byte) bool

	// Code and FindingID are set on the observation of a hit.
	Code          string
	FindingID     harnessx.FindingID
	Informational bool
	// Confidence lowers the observation of a hit whose content match is loose.
	Confidence harnessx.Confidence
	// Absolute probes Path as it is, never under the base path.
	Absolute bool
}

// RateLimited is implemented by a transport limiting its request rate. The
// path probes then run that many requests at once, and one at a time without
// it.
type RateLimited interface {
	// RateLimit is the number of requests per second the transport lets
	// through.
	RateLimit() int
}

// fileExtensions end a target path naming a document rather than a base path.
var fileExtensions = []string{".asp", ".aspx", ".htm", ".html", ".json", ".jsp", ".php", ".txt", ".xml"}

// BasePath returns the path of rawURL without a trailing slash or document
// name, empty for the host root.
func BasePath(rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	base := u.Path
	if slices.Contains(fileExtensions, strings.ToLower(path.Ext(base))) {
		base = path.Dir(base)
	}
	base = path.Clean("/" + base)
	if base == "/" {
		return "", nil
	}
	return base, nil
}

type pathProbe struct {
	signature PathSignature
	path      string
}

// ProbePaths probes every signature under the host root and under the base
// path of baseURL, and returns one Observation per hit. A hit must match its
// signature while a random path next to it doesn't, so that a catch-all
// answering every path alike reports nothing.
func ProbePaths(ctx context.Context, sctx *scanctx.ScanContext, baseURL string, sigs []PathSignature) ([]harnessx.Observation, error) {
	base, err := BasePath(baseURL)
	if err != nil {
		return nil, err
	}

	var probes []pathProbe
	seen := map[string]bool{}
	for _, sig := range sigs {
		prefixes := []string{""}
		if !sig.Absolute && base != "" {
			prefixes = append(prefixes, base)
		}
		for _, prefix := range prefixes {
			if p := prefix + sig.Path; !seen[p] {
				seen[p] = true
				probes = append(probes, pathProbe{sig, p})
			}
		}
	}

	baselines := &baselines{sctx: sctx, url: baseURL, results: map[string]*baselineEntry{}}
	observations := make([]*harnessx.Observation, len(probes))
	errs := make([]error, len(probes))

	var wg sync.WaitGroup
	slots := make(chan struct{}, concurrency(sctx))
	for i, p := range probes {
		slots <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-slots; wg.Done() }()
			observations[i], errs[i] = probeSignature(ctx, sctx, baseURL, p, baselines)
		}()
	}
	wg.Wait()

	var out []harnessx.Observation
	for i, o := range observations {
		if errs[i] != nil {
			return out, errs[i]
		}
		if o != nil {
			out = append(out, *o)
		}
	}
	return out, nil
}

func concurrency(sctx *scanctx.ScanContext) int {
	if limited, ok := sctx.HTTPClient.Transport.(RateLimited); ok {
		return max(limited.RateLimit(), 1)
	}
	return 1
}

func probeSignature(ctx context.Context, sctx *scanctx.ScanContext, baseURL string, p pathProbe, baselines *baselines) (*harnessx.Observation, error) {
	result, err := ProbePath(ctx, sctx, baseURL, p.path)
	if err != nil || result.Err != nil {
		return nil, err
	}
	sig := p.signature
	if !matches(sig, result) {
		return nil, nil
	}

	// The baseline is only requested for a candidate, to keep probes few.
	missing, err := baselines.get(ctx, p.path)
	if err != nil || missing == nil {
		return nil, err
	}
	if sig.Match != nil && sig.Match(missing.StatusCode, missing.Header, missing.Body) {
		return nil, nil
	}
	if sig.Match == nil && missing.StatusCode == result.StatusCode && bytes.Equal(missing.Body, result.Body) {
		return nil, nil
	}

	metadata := map[string]string{"path": p.path}
	if sig.Code != "" {
		metadata[MetadataCode] = sig.Code
	}
	confidence, confirmed := harnessx.Confirm(sig.Confidence, func() (int, bool, error) {
		again, err := ProbePath(ctx, sctx, baseURL, p.path)
		if err != nil || again.Err != nil {
			return 0, false, errors.Join(err, again.failure())
		}
		return again.StatusCode, matches(sig, again), nil
	})
	if !confirmed {
		return nil, nil
	}

	return &harnessx.Observation{
		// the content of a hit is what the check found, so it is withheld
		Exchange:      Withheld(result.Exchange),
		Baseline:      HeadersOnly(missing.Exchange),
		FindingID:     sig.FindingID,
		Title:         sig.Title,
		Description:   sig.Description,
		Evidence:      "GET " + p.path + " -> " + http.StatusText(result.StatusCode),
		Metadata:      metadata,
		Informational: sig.Informational,
		Confidence:    confidence,
	}, nil
}

func matches(sig PathSignature, result *PathResult) bool {
	if sig.Match == nil {
		return result.StatusCode >= http.StatusOK && result.StatusCode < http.StatusMultipleChoices
	}
	return sig.Match(result.StatusCode, result.Header, result.Body)
}

// baselines answers, once per directory, how the target responds to a path
// that doesn't exist.
type baselines struct {
	sctx    *scanctx.ScanContext
	url     string
	mu      sync.Mutex
	results map[string]*baselineEntry
}

type baselineEntry struct {
	once   sync.Once
	result *PathResult
	err    error
}

// get returns nil without an error when the baseline request failed.
func (b *baselines) get(ctx context.Context, probed string) (*PathResult, error) {
	probed, _, _ = strings.Cut(probed, "?")
	trailingSlash := strings.HasSuffix(probed, "/")
	prefix := path.Dir(strings.TrimSuffix(probed, "/"))
	key := prefix
	if trailingSlash {
		key += " /"
	}

	b.mu.Lock()
	entry, ok := b.results[key]
	if !ok {
		entry = &baselineEntry{}
		b.results[key] = entry
	}
	b.mu.Unlock()

	entry.once.Do(func() {
		random := make([]byte, 8)
		if _, err := rand.Read(random); err != nil {
			entry.err = err
			return
		}
		missing := path.Join("/", prefix, "proxyaudit-"+hex.EncodeToString(random))
		if trailingSlash {
			missing += "/"
		}
		result, err := ProbePath(ctx, b.sctx, b.url, missing)
		if err != nil || result.Err != nil {
			entry.err = err
			return
		}
		entry.result = result
	})
	return entry.result, entry.err
}
