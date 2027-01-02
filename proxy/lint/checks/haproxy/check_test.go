package haproxy

import (
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/proxyaudit/proxy/lint/lintctx"
	"github.com/stretchr/testify/assert"
)

func TestInspectConfidence(t *testing.T) {
	section := &lintctx.Directive{Name: "listen", Args: []string{"stats"}, Block: []*lintctx.Directive{
		{Name: "stats", Args: []string{"enable"}},
		{Name: "ssl-server-verify", Args: []string{"none"}},
	}}
	got := map[harnessx.FindingID]harnessx.Confidence{}
	for _, o := range inspect(section) {
		got[o.FindingID] = o.Confidence
	}
	assert.Equal(t, harnessx.ConfidenceFirm, got["exposed-management-interface"])
	assert.Empty(t, got["upstream-certificate-not-verified"])
}
