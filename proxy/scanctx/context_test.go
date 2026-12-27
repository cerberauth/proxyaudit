package scanctx_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/cerberauth/proxyaudit/proxy/scanctx"
)

func TestTargetContext_DefaultsClientWithoutChangingTheSharedContext(t *testing.T) {
	shared := &scanctx.ScanContext{Aggressive: true}
	sctx := scanctx.TargetContext(scanctx.NewTarget("https://example.com", shared))

	assert.Same(t, http.DefaultClient, sctx.HTTPClient)
	assert.True(t, sctx.Aggressive)
	assert.Nil(t, shared.HTTPClient)
}
