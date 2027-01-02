// Package cookieflags checks every Set-Cookie header in the response for
// the Secure, HttpOnly, and SameSite attributes.
package cookieflags

import (
	"context"
	_ "embed"
	"net/http"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
	"github.com/cerberauth/proxyaudit/findings"
	"github.com/cerberauth/proxyaudit/proxy/probebase"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("cookie_flags", checkYAML)

// Codes carried in the Metadata of this check's observations.
const (
	CodeNotSecure       = "cookie.not_secure"
	CodeNotHTTPOnly     = "cookie.not_http_only"
	CodeWithoutSameSite = "cookie.without_same_site"
	CodeSameSiteNone    = "cookie.same_site_none"
	CodeWithoutExpires  = "cookie.without_expires"
)

var Check = checkdef.NewCheck(Def, func(_ context.Context, _ harnessx.Target, store harnessx.ResultStore) (harnessx.Result, error) {
	fetched, ok := probebase.Fetch(store)
	if !ok || fetched.Err != nil {
		return harnessx.Result{Err: probebase.ErrFetchUnavailable}, nil
	}

	var observations []harnessx.Observation
	for _, c := range cookies(fetched.Header) {
		for _, flaw := range flaws(c) {
			observations = append(observations, harnessx.Observation{
				FindingID:     flaw.finding,
				Title:         flaw.title + ": " + c.Name,
				Description:   flaw.description,
				Evidence:      "Set-Cookie: " + c.Name + " (" + flaw.evidence + ")",
				Metadata:      map[string]string{probebase.MetadataCode: flaw.code, "cookie_name": c.Name},
				Informational: flaw.finding == "",
			})
		}
	}

	return harnessx.Result{Observations: fetched.Proven(probebase.WithContentType(fetched.Header, false, observations...))}, nil
}, checkdef.WithSkip(probebase.SkipUnlessFetched))

// cookies returns the cookies of every Set-Cookie line. A cookie set again
// replaces the earlier one, as in a browser.
func cookies(header http.Header) []*http.Cookie {
	var out []*http.Cookie
	index := map[[3]string]int{}
	for _, c := range (&http.Response{Header: header}).Cookies() {
		key := [3]string{c.Name, c.Domain, c.Path}
		if i, ok := index[key]; ok {
			out[i] = c
			continue
		}
		index[key] = len(out)
		out = append(out, c)
	}
	return out
}

// cookieFlaw is one weak attribute of a cookie. It is informational when it
// names no finding.
type cookieFlaw struct {
	code        string
	finding     harnessx.FindingID
	title       string
	evidence    string
	description string
}

func flaws(c *http.Cookie) []cookieFlaw {
	var out []cookieFlaw
	if !c.Secure {
		out = append(out, cookieFlaw{CodeNotSecure, "cookie-missing-secure", "Cookie missing Secure", "missing: Secure", "The response sets a cookie without the Secure attribute, so browsers also send it over plain HTTP where it can be intercepted."})
	}
	if !c.HttpOnly {
		out = append(out, cookieFlaw{CodeNotHTTPOnly, "cookie-missing-httponly", "Cookie missing HttpOnly", "missing: HttpOnly", "The response sets a cookie without the HttpOnly attribute, so scripts running in the page, including injected ones, can read it."})
	}
	switch c.SameSite {
	case 0, http.SameSiteDefaultMode:
		out = append(out, cookieFlaw{CodeWithoutSameSite, "cookie-weak-samesite", "Cookie missing SameSite", "missing: SameSite", "The response sets a cookie without the SameSite attribute, so browsers may send it with cross-site requests and expose it to cross-site request forgery."})
	case http.SameSiteNoneMode:
		out = append(out, cookieFlaw{CodeSameSiteNone, "cookie-weak-samesite", "Cookie sets SameSite=None", "SameSite=None", "The response sets a cookie with SameSite=None, so browsers send it with every cross-site request and expose it to cross-site request forgery."})
	}
	if c.RawExpires == "" && c.MaxAge == 0 {
		out = append(out, cookieFlaw{CodeWithoutExpires, "", "Cookie without expiration", "no Expires or Max-Age", "The cookie sets neither Expires nor Max-Age, so it lasts as long as the browser session, which restoring tabs can extend indefinitely."})
	}
	return out
}
