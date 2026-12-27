// Package gixy runs the Gixy nginx configuration analyzer and converts its
// report into observations.
package gixy

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"

	"github.com/cerberauth/proxyaudit/findings"
	"github.com/cerberauth/proxyaudit/proxy/lint/checks/nginx"
	"github.com/cerberauth/proxyaudit/proxy/lint/lintctx"
	"github.com/cerberauth/proxyaudit/proxy/probebase"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("lint_gixy", checkYAML)

// codePrefix precedes the Gixy plugin name in the code of an observation.
const codePrefix = "nginx.gixy."

const timeout = time.Minute

// pluginFindings names the finding of the plugins that have their own, the
// others being general configuration weaknesses.
var pluginFindings = map[string]harnessx.FindingID{
	"alias_traversal":          "nginx-alias-traversal",
	"filesystem_root_exposure": "filesystem-root-exposure",
	"host_spoofing":            "host-header-injection",
	"resolver_external":        "untrusted-dns-resolver",
	"status_page_exposed":      "exposed-management-interface",
}

type issue struct {
	Plugin    string `json:"plugin"`
	Severity  string `json:"severity"`
	Summary   string `json:"summary"`
	Reason    string `json:"reason"`
	Reference string `json:"reference"`
	File      string `json:"file"`
	Line      int    `json:"line"`
}

var Check = checkdef.NewCheck(Def, func(ctx context.Context, target harnessx.Target, store harnessx.ResultStore) (harnessx.Result, error) {
	config, _ := lintctx.From(target)

	issues, err := run(ctx, config.Gixy, config.Path)
	if err != nil {
		return harnessx.Result{Err: err}, nil
	}

	// What the built-in review already reports at a line isn't repeated.
	reported := map[string]bool{}
	if native, ok := store.Get(nginx.Check.ID); ok {
		for _, o := range native.Observations {
			reported[location(o.FindingID, o.Metadata["file"], o.Metadata["line"])] = true
		}
	}

	var observations []harnessx.Observation
	for _, i := range issues {
		finding, specific := pluginFindings[i.Plugin]
		if !specific {
			finding = "nginx-configuration-weakness"
		}
		if specific && reported[location(finding, i.File, strconv.Itoa(i.Line))] {
			continue
		}
		observations = append(observations, observation(i, finding))
	}
	return harnessx.Result{Observations: observations}, nil
}, checkdef.WithSkip(harnessx.SkipWhen(func(_ context.Context, target harnessx.Target, _ harnessx.ResultStore) string {
	config, ok := lintctx.From(target)
	switch {
	case !ok || config.Type != lintctx.TypeNginx:
		return "not an nginx configuration"
	case config.Gixy == "":
		return "gixy is not installed or was disabled"
	}
	return ""
})))

// location identifies a finding at a line. Gixy names files by their absolute
// path, the built-in review by the path it was given.
func location(finding harnessx.FindingID, file, line string) string {
	if absolute, err := filepath.Abs(file); err == nil {
		file = absolute
	}
	return string(finding) + " " + file + ":" + line
}

func run(ctx context.Context, executable, path string) ([]issue, error) {
	// An absolute path can't be mistaken for an option.
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, executable, "-f", "json", absolute) //nolint:gosec // the executable is chosen by the user
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	runErr := cmd.Run()

	// Gixy exits with 1 when it reports issues, and above when it fails.
	var exit *exec.ExitError
	if runErr != nil && (!errors.As(runErr, &exit) || exit.ExitCode() != 1) {
		return nil, fmt.Errorf("running %s: %w: %s", executable, runErr, firstLine(stderr.String()))
	}
	var issues []issue
	if err := json.Unmarshal(stdout.Bytes(), &issues); err != nil {
		return nil, fmt.Errorf("reading the report of %s: %w", executable, err)
	}
	return issues, nil
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(s), "\n")
	return line
}

// observation converts an issue. The low severities, mostly tuning advice,
// are informational.
func observation(i issue, finding harnessx.FindingID) harnessx.Observation {
	description := i.Reason
	if description == "" {
		description = i.Summary
	}
	o := harnessx.Observation{
		FindingID:     finding,
		Title:         "Gixy " + i.Plugin + ": " + i.Summary,
		Description:   description,
		Evidence:      i.Reference,
		Metadata:      map[string]string{probebase.MetadataCode: codePrefix + i.Plugin, "gixy_severity": i.Severity},
		Informational: !slices.Contains([]string{"MEDIUM", "HIGH"}, i.Severity),
	}
	if i.Line > 0 {
		o.Title += " (line " + strconv.Itoa(i.Line) + ")"
		o.Metadata["file"], o.Metadata["line"] = i.File, strconv.Itoa(i.Line)
	}
	return o
}
