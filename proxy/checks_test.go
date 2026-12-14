package proxy_test

import (
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cerberauth/proxyaudit/findings"
	"github.com/cerberauth/proxyaudit/proxy"
)

func TestAllChecks_RegistersWithoutError(t *testing.T) {
	checks, defs := proxy.AllChecks()
	require.NotEmpty(t, checks)

	engine := harnessx.New(harnessx.WithChecks(checks...))
	assert.NotNil(t, engine)

	// Every check with descriptive metadata (everything but the two shared
	// probes) must have a matching CheckDef.
	for _, c := range checks {
		if c.Internal {
			continue
		}
		_, ok := defs[c.ID]
		assert.True(t, ok, "missing CheckDef for %s", c.ID)
	}
}

func TestFindings_CatalogIsValid(t *testing.T) {
	require.NoError(t, findings.Catalog.Validate())
	for _, def := range findings.Catalog.All() {
		assert.NoError(t, def.ValidateCVSS(), def.ID)
	}
}

func TestAllChecks_EveryCheckReportsAFinding(t *testing.T) {
	checks, _ := proxy.AllChecks()
	for _, c := range checks {
		if !c.Internal {
			assert.NotEmpty(t, c.Findings, c.ID)
		}
	}
}
