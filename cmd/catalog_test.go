package cmd

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCatalogCmd(t *testing.T) {
	cmd := newCatalogCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"checks", "--json"})
	require.NoError(t, cmd.Execute())
	assert.Contains(t, out.String(), `"findings"`)
}

func TestCatalogCmd_ShowAcceptsShortCheckID(t *testing.T) {
	for _, id := range []string{"headers.csp", "lint.nginx"} {
		cmd := newCatalogCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetArgs([]string{"show", id, "--json"})
		require.NoError(t, cmd.Execute())
		assert.Contains(t, out.String(), "proxy."+id)
	}
}
