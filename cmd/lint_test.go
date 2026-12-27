package cmd

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
)

func runLint(args ...string) error {
	cmd := newLintCmd()
	cmd.SetArgs(append(args, "--quiet"))
	return cmd.Execute()
}

func TestLintCmd(t *testing.T) {
	const testdata = "../proxy/lint/testdata/"
	assert.ErrorIs(t, runLint(testdata+"nginx-vulnerable.conf", "--gixy", "off"), errFindingsPresent)
	assert.NoError(t, runLint(testdata+"nginx-fixed.conf", "--gixy", "off"))

	var runtimeErr *RuntimeError
	for name, args := range map[string][]string{
		"missing file": {testdata + "missing.conf"},
		"missing gixy": {testdata + "nginx-fixed.conf", "--gixy", "/nonexistent/gixy"},
		"wrong type":   {testdata + "nginx-fixed.conf", "--type", "envoy"},
	} {
		assert.True(t, errors.As(runLint(args...), &runtimeErr), name)
	}
	assert.ErrorContains(t, runLint(testdata+"nginx-fixed.conf", "--type", "apache"), "unknown --type")
}
