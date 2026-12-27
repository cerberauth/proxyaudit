package cmd

import (
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/x/cobrax/catalog"
	"github.com/spf13/cobra"

	"github.com/cerberauth/proxyaudit/findings"
	"github.com/cerberauth/proxyaudit/proxy"
	"github.com/cerberauth/proxyaudit/proxy/lint"
)

func newEngine(checks []harnessx.Check, opts ...harnessx.Option) *harnessx.Engine {
	return harnessx.New(append([]harnessx.Option{harnessx.WithChecks(checks...)}, opts...)...)
}

func newCatalogCmd() *cobra.Command {
	checks, _ := proxy.AllChecks()
	checks = append(checks, lint.Checks()...)
	cmd := catalog.NewCommand(catalog.New(name, newEngine(checks), catalog.Findings(findings.Catalog)...))
	acceptShortIDs(cmd, checks)
	return cmd
}

// acceptShortIDs lets "catalog show" take a check ID without its "proxy."
// prefix.
func acceptShortIDs(catalogCmd *cobra.Command, checks []harnessx.Check) {
	for _, sub := range catalogCmd.Commands() {
		if sub.Name() != "show" {
			continue
		}
		run := sub.RunE
		sub.RunE = func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				args[0] = proxy.ResolveCheckID(args[0], checks...)
			}
			return run(cmd, args)
		}
	}
}
