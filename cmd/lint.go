package cmd

import (
	"fmt"
	"os/exec"
	"slices"
	"strings"

	"github.com/cerberauth/harnessx"
	cobrareportx "github.com/cerberauth/x/cobrax/reportx"
	"github.com/cerberauth/x/reportx/harnessreport"
	"github.com/spf13/cobra"

	"github.com/cerberauth/proxyaudit/proxy/lint"
	"github.com/cerberauth/proxyaudit/proxy/lint/lintctx"
)

const (
	gixyAuto = "auto"
	gixyOff  = "off"
)

// findGixy resolves the --gixy flag to the executable to run, empty for none.
func findGixy(flag string) (string, error) {
	switch flag {
	case gixyOff:
		return "", nil
	case gixyAuto:
		for _, name := range []string{"gixy", "gixy-next"} {
			if path, err := exec.LookPath(name); err == nil {
				return path, nil
			}
		}
		return "", nil
	default:
		return exec.LookPath(flag)
	}
}

func newLintCmd() *cobra.Command {
	var (
		typeFlag string
		gixyFlag string
	)

	types := make([]string, len(lint.Types))
	for i, t := range lint.Types {
		types[i] = string(t)
	}

	lintCmd := &cobra.Command{
		Use:   "lint [config]",
		Short: "Check a reverse proxy configuration file for misconfigurations",
		Long: `Lint reads an nginx, Traefik, Envoy, Caddy or HAProxy configuration file and
reports misconfigurations, without running or contacting the proxy.

An nginx configuration is also analyzed with Gixy (or Gixy-Next) when it is
installed.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if typeFlag != "" && !slices.Contains(types, typeFlag) {
				return fmt.Errorf("unknown --type %q (want one of: %s)", typeFlag, strings.Join(types, ", "))
			}

			config, err := lint.Load(args[0], lintctx.Type(typeFlag))
			if err != nil {
				return &RuntimeError{err: err}
			}
			if config.Gixy, err = findGixy(gixyFlag); err != nil {
				return &RuntimeError{err: fmt.Errorf("--gixy: %w", err)}
			}

			ctx := cmd.Context()
			sinks, cleanup, err := cobrareportx.SinksFromFlags(cmd)
			if err != nil {
				return err
			}
			defer cleanup()

			showAllFindings, err := cobrareportx.ShowAllFindingsFromFlags(cmd)
			if err != nil {
				return err
			}

			minConfidence, err := cobrareportx.MinConfidenceFromFlags(cmd)
			if err != nil {
				return err
			}

			checks := lint.Checks()
			reporter := harnessreport.New(ctx, harnessreport.Config{
				ToolName:        name,
				ToolVersion:     toolVersion,
				Title:           "Reverse Proxy Configuration Lint",
				Sinks:           sinks,
				Checks:          checks,
				ShowAllFindings: showAllFindings,
				MinConfidence:   minConfidence,
			})

			summary, err := newEngine(checks, harnessx.WithReporters(reporter)).Run(ctx, lint.NewTarget(config))
			if err != nil {
				return &RuntimeError{err: fmt.Errorf("linting: %w", err)}
			}
			if err := reporter.Err(); err != nil {
				return &RuntimeError{err: fmt.Errorf("reporting: %w", err)}
			}
			for _, result := range summary.Results {
				if result.Err != nil {
					return &RuntimeError{err: fmt.Errorf("%s: %w", result.CheckID, result.Err)}
				}
			}

			// Informational observations alone don't fail the command.
			if len(cobrareportx.FailingObservations(summary.Observations, minConfidence)) > 0 {
				return errFindingsPresent
			}
			return nil
		},
	}

	lintCmd.Flags().StringVar(&typeFlag, "type", "", "Configuration type: "+strings.Join(types, ", ")+" (detected from the file by default)")
	lintCmd.Flags().StringVar(&gixyFlag, "gixy", gixyAuto, `Gixy executable run on nginx configurations, "auto" to use it when installed or "off"`)
	cobrareportx.RegisterFormatFlags(lintCmd)
	cobrareportx.RegisterTransportFlags(lintCmd)
	cobrareportx.RegisterConfidenceFlag(lintCmd)

	return lintCmd
}
