package gixy_test

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cerberauth/proxyaudit/proxy/lint/checks/gixy"
	"github.com/cerberauth/proxyaudit/proxy/lint/checks/nginx"
	"github.com/cerberauth/proxyaudit/proxy/lint/lintctx"
)

// fakeGixy is a gixy executable printing report and exiting with code.
func fakeGixy(t *testing.T, report string, code string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs a shell script")
	}
	path := filepath.Join(t.TempDir(), "gixy")
	script := "#!/bin/sh\ncat <<'REPORT'\n" + report + "\nREPORT\nexit " + code + "\n"
	require.NoError(t, os.WriteFile(path, []byte(script), 0o700)) //nolint:gosec // the test runs it
	return path
}

func run(t *testing.T, executable string) harnessx.ScanSummary {
	t.Helper()
	config := &lintctx.Config{Path: "nginx.conf", Type: lintctx.TypeNginx, Gixy: executable, Directives: []*lintctx.Directive{
		{Name: "resolver", Args: []string{"8.8.8.8"}, File: "nginx.conf", Line: 1},
	}}
	summary, err := harnessx.New(harnessx.WithChecks(nginx.Check, gixy.Check)).Run(context.Background(), lintctx.NewTarget(config))
	require.NoError(t, err)
	return summary
}

func TestCheck(t *testing.T) {
	absolute, err := filepath.Abs("nginx.conf")
	require.NoError(t, err)
	report := `[
		{"plugin": "resolver_external", "severity": "MEDIUM", "summary": "Resolver.", "file": ` + strconv.Quote(absolute) + `, "line": 1},
		{"plugin": "resolver_external", "severity": "MEDIUM", "summary": "Other resolver.", "file": ` + strconv.Quote(absolute) + `, "line": 9},
		{"plugin": "ssrf", "severity": "HIGH", "summary": "SSRF.", "reason": "variable host", "file": "nginx.conf", "line": 4},
		{"plugin": "version_disclosure", "severity": "LOW", "summary": "Version."}
	]`
	summary := run(t, fakeGixy(t, report, "1"))

	var titles []string
	for _, o := range summary.Observations {
		titles = append(titles, o.Title)
	}
	// The resolver of line 1 is already reported by the built-in review.
	assert.Equal(t, []string{"Public DNS resolver 8.8.8.8", "Gixy resolver_external: Other resolver. (line 9)", "Gixy ssrf: SSRF. (line 4)", "Gixy version_disclosure: Version."}, titles)
	assert.False(t, summary.Observations[1].Informational)
	assert.True(t, summary.Observations[3].Informational)
}

func TestCheck_Errors(t *testing.T) {
	for name, executable := range map[string]string{
		"analysis failure": fakeGixy(t, "[]", "2"),
		"invalid report":   fakeGixy(t, "not JSON", "0"),
		"not executable":   filepath.Join(t.TempDir(), "missing"),
	} {
		summary := run(t, executable)
		var failed bool
		for _, r := range summary.Results {
			failed = failed || r.CheckID == gixy.Check.ID && r.Err != nil
		}
		assert.True(t, failed, name)
	}
}

func TestCheck_WithoutGixy_Skipped(t *testing.T) {
	summary := run(t, "")
	for _, r := range summary.Results {
		if r.CheckID == gixy.Check.ID {
			assert.True(t, r.Skipped)
		}
	}
}
