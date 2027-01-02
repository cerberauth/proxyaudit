package checktest_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/proxyaudit/proxy/checks/internal/checktest"
	"github.com/cerberauth/proxyaudit/proxy/probebase"
	"github.com/cerberauth/proxyaudit/proxy/scanctx"
)

func TestConfirmed(t *testing.T) {
	check := harnessx.Check{
		ID:    "test",
		Scope: harnessx.ScopeGlobal,
		Run: func(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
			sctx := scanctx.TargetContext(target)
			first, err := probebase.ProbePath(ctx, sctx, target.URL, "/a")
			if err != nil || first.StatusCode != http.StatusOK {
				return harnessx.Result{}, err
			}
			confidence, confirmed := harnessx.Confirm("", func() (int, bool, error) {
				again, err := probebase.ProbePath(ctx, sctx, target.URL, "/a")
				if err != nil {
					return 0, false, err
				}
				return again.StatusCode, again.StatusCode == http.StatusOK, nil
			})
			if !confirmed {
				return harnessx.Result{}, nil
			}
			return harnessx.Result{Observations: []harnessx.Observation{{Title: "a", Confidence: confidence, Exchange: first.Exchange}}}, nil
		},
	}

	checktest.Confirmed(t, check, checktest.Status(http.StatusOK), checktest.Status(http.StatusForbidden))
}
