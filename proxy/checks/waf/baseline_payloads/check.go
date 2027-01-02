// Package baselinepayloads sends a baseline set of textbook SQL injection,
// cross-site scripting, and path traversal payloads and checks that a WAF
// or filtering layer in front of the backend blocks them, rather than
// passing them through. A payload counts as blocked when the response
// differs from a benign control request's with a rejection status (or the
// connection is dropped).
package baselinepayloads

import (
	"context"
	_ "embed"
	"fmt"
	"net/http"
	"strings"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
	"github.com/cerberauth/proxyaudit/findings"
	"github.com/cerberauth/proxyaudit/proxy/probebase"
	"github.com/cerberauth/proxyaudit/proxy/scanctx"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("baseline_payloads", checkYAML)

func status(r *probebase.FetchResult) string {
	return fmt.Sprintf("%d %s", r.StatusCode, http.StatusText(r.StatusCode))
}

// Code carried in the Metadata of this check's observations.
const CodePayloadNotBlocked = "waf.payload_not_blocked"

var Check = checkdef.NewCheck(Def, func(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	sctx := scanctx.TargetContext(target)
	param := probebase.WAFParamFor(target.URL)

	control, err := probebase.ProbeWAF(ctx, sctx, target.URL, probebase.QueryDelivery.Build(param, probebase.WAFBenignValue))
	if err != nil {
		return harnessx.Result{Err: err}, nil
	}
	if !probebase.WAFControlUsable(control) {
		return harnessx.Result{Skipped: true, SkipReason: "benign control request failed or was itself rejected — cannot tell blocked payloads apart"}, nil
	}

	var categories []string
	passed := map[string][]string{} // category -> evidence of each payload passed through
	proofs := map[string]harnessx.Observation{}
	blockedAny := false
	for _, p := range probebase.WAFPayloads {
		result, err := probebase.ProbeWAF(ctx, sctx, target.URL, probebase.QueryDelivery.Build(param, p.Value))
		if err != nil {
			return harnessx.Result{Err: err}, nil
		}
		if probebase.WAFBlocked(control, result) {
			blockedAny = true
			continue
		}
		if _, ok := passed[p.Category]; !ok {
			confidence, confirmed := harnessx.ConfirmVerdict(harnessx.Confidence(Def.Confidence), func() (bool, error) {
				again, err := probebase.ProbeWAF(ctx, sctx, target.URL, probebase.QueryDelivery.Build(param, p.Value))
				if err != nil {
					return false, err
				}
				return !probebase.WAFBlocked(control, again), nil
			})
			if !confirmed {
				blockedAny = true
				continue
			}
			categories = append(categories, p.Category)
			proofs[p.Category] = harnessx.Observation{Confidence: confidence, Exchange: probebase.HeadersOnly(result.Exchange), Baseline: probebase.HeadersOnly(control.Exchange)}
		}
		passed[p.Category] = append(passed[p.Category], fmt.Sprintf("%s -> %s", p.Value, status(result)))
	}

	var observations []harnessx.Observation
	for _, category := range categories {
		label := probebase.WAFCategoryLabel(category)
		description := label + " payloads sent as a query parameter were passed through to the backend instead of being blocked (the benign control request returned " + status(control) + ", and so did the payload)."
		if blockedAny {
			description += " Other payloads were blocked, so a filtering layer is present but its coverage of this attack class is incomplete."
		} else {
			description += " No baseline payload of any category was blocked, so no WAF or request filtering appears to be in front of the backend."
		}
		observations = append(observations, harnessx.Observation{
			Confidence:  proofs[category].Confidence,
			Exchange:    proofs[category].Exchange,
			Baseline:    proofs[category].Baseline,
			Title:       label + " payload not blocked",
			Description: description,
			Evidence:    "GET ?" + param + "=<payload>: " + strings.Join(passed[category], "; "),
			Metadata:    map[string]string{probebase.MetadataCode: CodePayloadNotBlocked, "category": category},
		})
	}
	return harnessx.Result{Observations: observations}, nil
})
