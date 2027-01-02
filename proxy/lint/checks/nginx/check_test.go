package nginx

import (
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/proxyaudit/proxy/lint/lintctx"
	"github.com/stretchr/testify/assert"
)

func TestInspectConfidence(t *testing.T) {
	stub := &lintctx.Directive{Name: "stub_status"}
	location := &lintctx.Directive{Name: "location", Args: []string{"/status"}, Block: []*lintctx.Directive{stub}}
	host := &lintctx.Directive{Name: "proxy_set_header", Args: []string{"Host", "$http_host"}}
	root := &lintctx.Directive{Name: "root", Args: []string{"/etc"}}

	assert.Equal(t, harnessx.ConfidenceFirm, inspect(location, nil)[0].Confidence)
	assert.Equal(t, harnessx.ConfidenceFirm, inspect(host, nil)[0].Confidence)
	assert.Empty(t, inspect(root, nil)[0].Confidence)
}
