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

var Check = checkdef.NewCheck(Def, func(_ context.Context, _ harnessx.Target, store harnessx.ResultStore) (harnessx.Result, error) {
	fetched, ok := probebase.Fetch(store)
	if !ok || fetched.Err != nil {
		return harnessx.Result{Err: probebase.ErrFetchUnavailable}, nil
	}

	cookies := (&http.Response{Header: fetched.Header}).Cookies()

	var observations []harnessx.Observation
	for _, c := range cookies {
		for _, attr := range missingAttributes(c) {
			observations = append(observations, harnessx.Observation{
				FindingID:   attr.finding,
				Title:       "Cookie missing " + attr.name + ": " + c.Name,
				Description: attr.description,
				Evidence:    "Set-Cookie: " + c.Name + " (missing: " + attr.name + ")",
				Metadata:    map[string]string{"cookie_name": c.Name},
			})
		}
	}

	return harnessx.Result{Observations: observations}, nil
}, checkdef.WithSkip(probebase.SkipUnlessFetched))

type missingAttribute struct {
	name        string
	finding     harnessx.FindingID
	description string
}

func missingAttributes(c *http.Cookie) []missingAttribute {
	var out []missingAttribute
	if !c.Secure {
		out = append(out, missingAttribute{"Secure", "cookie-missing-secure", "The response sets a cookie without the Secure attribute, so browsers also send it over plain HTTP where it can be intercepted."})
	}
	if !c.HttpOnly {
		out = append(out, missingAttribute{"HttpOnly", "cookie-missing-httponly", "The response sets a cookie without the HttpOnly attribute, so scripts running in the page, including injected ones, can read it."})
	}
	if c.SameSite == 0 || c.SameSite == http.SameSiteDefaultMode {
		out = append(out, missingAttribute{"SameSite", "cookie-weak-samesite", "The response sets a cookie without the SameSite attribute, so browsers may send it with cross-site requests and expose it to cross-site request forgery."})
	}
	return out
}
