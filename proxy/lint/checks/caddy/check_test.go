package caddy

import (
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/proxyaudit/proxy/lint/lintctx"
	"github.com/stretchr/testify/assert"
)

func TestInspectConfidence(t *testing.T) {
	templates := &lintctx.Directive{Name: "templates"}
	forwarded := &lintctx.Directive{Name: "header_up", Args: []string{"X-Forwarded-Host", "{header.X-Forwarded-Host}"}}
	insecure := &lintctx.Directive{Name: "tls_insecure_skip_verify"}

	assert.Equal(t, harnessx.ConfidenceTentative, inspect(templates, nil)[0].Confidence)
	assert.Equal(t, harnessx.ConfidenceFirm, inspect(forwarded, nil)[0].Confidence)
	assert.Empty(t, inspect(insecure, nil)[0].Confidence)
}
