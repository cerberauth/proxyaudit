package proxy_test

import (
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/proxyaudit/proxy"
	"github.com/cerberauth/proxyaudit/proxy/lint"
)

func TestEveryCheckReportingFindingsHasAConfidence(t *testing.T) {
	scan, _ := proxy.AllChecks()
	for _, c := range append(append([]harnessx.Check{}, scan...), lint.Checks()...) {
		if !c.Internal && len(c.Findings) > 0 && c.Confidence == "" {
			t.Errorf("%s has no default confidence", c.ID)
		}
	}
}
