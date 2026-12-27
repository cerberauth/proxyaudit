package cmd

import (
	"context"
	"fmt"
	"slices"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/reporters"
	"github.com/cerberauth/proxyaudit/proxy"
	"github.com/cerberauth/proxyaudit/proxy/probebase"
	"github.com/cerberauth/proxyaudit/proxy/scanctx"
	cobrareportx "github.com/cerberauth/x/cobrax/reportx"
	"github.com/cerberauth/x/reportx/harnessreport"
	"github.com/cerberauth/x/telemetryx"
	"github.com/cerberauth/x/telemetryx/scanmetrics"
	"github.com/getargvio/argvio-go"
	"github.com/spf13/cobra"
	"go.opentelemetry.io/otel"
)

const scanOtelName = "github.com/cerberauth/proxyaudit/cmd/scan"

var engineNames = map[string]scanctx.ProxyEngine{
	"":        scanctx.EngineUnknown,
	"nginx":   scanctx.EngineNginx,
	"traefik": scanctx.EngineTraefik,
	"envoy":   scanctx.EngineEnvoy,
	"caddy":   scanctx.EngineCaddy,
	"haproxy": scanctx.EngineHAProxy,
}

// engineCounter counts scans by the --engine hint, "unknown" without one
// (Argvio catalog). Values come from engineNames only.
var engineCounter = argvio.NewCounter("scan.engine", argvio.Dims("engine"))

func NewScanCmd() *cobra.Command {
	var (
		aggressive   bool
		shortCircuit string
		budget       int
		engineFlag   string
	)

	scanCmd := &cobra.Command{
		Use:   "scan [url]",
		Short: "Scan a reverse proxy / API gateway for common misconfigurations",
		Long: `Scan runs every proxyaudit check against the target URL: TLS/transport,
HTTP security headers, client-IP/header trust boundaries, information
disclosure via exposed management interfaces, path/access-control bypass,
caching behavior, and WAF/filtering behavior.

--aggressive threads harnessx.ScanContext.Aggressive through to checks that
opt into it — currently the two caching checks that plant content in a
shared cache (caching.cache_poisoning, caching.cache_deception) — and skips
them by default.

Use only against systems you own or have explicit written permission to test.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			target := args[0]

			engine, ok := engineNames[engineFlag]
			if !ok {
				return fmt.Errorf("unknown --engine %q (want one of: nginx, traefik, envoy, caddy, haproxy)", engineFlag)
			}

			ctx := cmd.Context()

			// OpenTelemetry keeps the scan and check spans and timings for
			// observability; the product metrics below go to Argvio.
			otelReporter, _ := reporters.NewOTelReporter(
				ctx,
				otel.Tracer(scanOtelName),
				telemetryx.GetMeterProvider().Meter(scanOtelName),
				reporters.WithPrefix("proxyaudit.scan"),
			)

			sinks, cleanup, err := cobrareportx.SinksFromFlags(cmd)
			if err != nil {
				return err
			}
			defer cleanup()

			showAllFindings, err := cobrareportx.ShowAllFindingsFromFlags(cmd)
			if err != nil {
				return err
			}

			switch harnessx.ShortCircuitMode(shortCircuit) {
			case harnessx.ShortCircuitOff, harnessx.ShortCircuitShadow, harnessx.ShortCircuitOn:
			default:
				return fmt.Errorf("--short-circuit must be one of: off, shadow, on")
			}

			checks, _ := proxy.AllChecks()
			var fetchErr error
			recordFetchErr(checks, &fetchErr)

			reportxReporter := harnessreport.New(ctx, harnessreport.Config{
				ToolName:        name,
				ToolVersion:     toolVersion,
				Title:           "Reverse Proxy Security Scan",
				Sinks:           sinks,
				Checks:          checks,
				ShowAllFindings: showAllFindings,
			})

			metricsReporter := scanmetrics.New(ctx, scanmetrics.Config{Checks: checks})
			hxEngine := newEngine(checks, harnessx.WithReporters(otelReporter, reportxReporter, metricsReporter))
			engineCounter.Add(ctx, 1, string(engine))

			scanTarget := scanctx.NewTarget(target, &scanctx.ScanContext{
				Engine:     engine,
				Aggressive: aggressive,
			})

			summary, err := hxEngine.Run(ctx, scanTarget,
				harnessx.WithShortCircuit(harnessx.ShortCircuitMode(shortCircuit)),
				harnessx.WithBudget(budget),
			)
			if err != nil {
				return &RuntimeError{err: fmt.Errorf("scanning: %w", err)}
			}

			if err := reportxReporter.Err(); err != nil {
				return &RuntimeError{err: fmt.Errorf("reporting: %w", err)}
			}

			// The shared HTTP fetch failing outright (DNS, connection
			// refused, TLS handshake failure, ...) means the target
			// couldn't be reached at all — every dependent check then
			// skips rather than erroring, which would otherwise look
			// exactly like "reached the target, found nothing".
			if fetchErr != nil {
				return &RuntimeError{err: fmt.Errorf("connecting to target: %w", fetchErr)}
			}

			if hasFindings(summary.Observations) {
				return errFindingsPresent
			}
			return nil
		},
	}

	scanCmd.Flags().BoolVar(&aggressive, "aggressive", false, "Enable Agg-tier checks that plant content in a shared cache (cache poisoning, cache deception) or change state")
	scanCmd.Flags().StringVar(&shortCircuit, "short-circuit", string(harnessx.ShortCircuitOff), "Skip checks whose findings are already found: off, shadow (run everything and record what would be skipped) or on")
	scanCmd.Flags().IntVar(&budget, "budget", 0, "Maximum number of requests the scan may send, cheapest and most useful checks first (0 = unlimited)")
	scanCmd.Flags().StringVar(&engineFlag, "engine", "", "Hint the fronting proxy engine: nginx, traefik, envoy, caddy, or haproxy (optional, overrides auto-detection)")
	cobrareportx.RegisterFormatFlags(scanCmd)
	cobrareportx.RegisterTransportFlags(scanCmd)

	return scanCmd
}

// hasFindings reports whether any observation is more than informational.
func hasFindings(observations []harnessx.Observation) bool {
	return slices.ContainsFunc(observations, func(o harnessx.Observation) bool { return !o.Informational })
}

// recordFetchErr makes the internal shared fetch report its underlying error
// to dst: it stores it on Result.Data rather than Result.Err (so dependent
// checks can Skip cleanly instead of erroring), which would otherwise make
// total unreachability indistinguishable from "reached the target, found
// nothing".
func recordFetchErr(checks []harnessx.Check, dst *error) {
	for i, c := range checks {
		if c.ID != probebase.HTTPFetchCheckID {
			continue
		}
		run := c.Run
		checks[i].Run = func(ctx context.Context, target harnessx.Target, store harnessx.ResultStore) (harnessx.Result, error) {
			r, err := run(ctx, target, store)
			if fetched, ok := harnessx.DataAs[*probebase.FetchResult](r); ok {
				*dst = fetched.Err
			}
			return r, err
		}
	}
}

// RuntimeError marks an error as a runtime/connection failure (exit code 2)
// rather than "findings present" (exit code 1) — see Execute in root.go.
type RuntimeError struct{ err error }

func (e *RuntimeError) Error() string { return e.err.Error() }
func (e *RuntimeError) Unwrap() error { return e.err }

// errFindingsPresent is a sentinel used only to drive the process exit
// code (1) — its message is never shown, since the report itself has
// already been written to every configured sink by the time it's returned.
type errFindingsPresentType struct{}

func (errFindingsPresentType) Error() string { return "" }

var errFindingsPresent = errFindingsPresentType{}
