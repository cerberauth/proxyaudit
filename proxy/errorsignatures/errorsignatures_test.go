package errorsignatures_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cerberauth/proxyaudit/proxy/errorsignatures"
)

// samples maps each testdata file to its content. A file in match/ is named
// "<kind>-<framework>".
func samples(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join("testdata", dir))
	require.NoError(t, err)
	out := map[string][]byte{}
	for _, e := range entries {
		body, err := os.ReadFile(filepath.Join("testdata", dir, e.Name()))
		require.NoError(t, err)
		out[e.Name()] = body
	}
	return out
}

func TestMatch(t *testing.T) {
	for name, body := range samples(t, "match") {
		kind, _, _ := strings.Cut(name, "-")
		var kinds []string
		for _, s := range errorsignatures.Match(body) {
			kinds = append(kinds, string(s.Kind))
		}
		assert.Contains(t, kinds, kind, name)
		if kind == string(errorsignatures.StackTrace) {
			assert.True(t, errorsignatures.ContainsStackTrace(body), name)
		}
	}
}

func TestMatch_OrdinaryErrors(t *testing.T) {
	for name, body := range samples(t, "nomatch") {
		assert.Empty(t, errorsignatures.Match(body), name)
	}
}
