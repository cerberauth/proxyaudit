package envoy_test

import (
	"context"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/proxyaudit/proxy/lint"
	"github.com/cerberauth/proxyaudit/proxy/lint/checks/envoy"
	"github.com/cerberauth/proxyaudit/proxy/lint/lintctx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConfidence(t *testing.T) {
	config, err := lint.Load("../../testdata/envoy-vulnerable.yaml", lintctx.TypeEnvoy)
	require.NoError(t, err)
	result, err := envoy.Check.Run(context.Background(), lint.NewTarget(config), nil)
	require.NoError(t, err)

	got := map[harnessx.FindingID]harnessx.Confidence{}
	for _, o := range result.Observations {
		got[o.FindingID] = o.Confidence
	}
	assert.Equal(t, harnessx.ConfidenceFirm, got["client-ip-header-spoofing"])
	assert.Empty(t, got["exposed-management-interface"])
}
