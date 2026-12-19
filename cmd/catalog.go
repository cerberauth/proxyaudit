package cmd

import (
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/x/cobrax/catalog"
	"github.com/spf13/cobra"

	"github.com/cerberauth/proxyaudit/findings"
	"github.com/cerberauth/proxyaudit/proxy"
)

func newEngine(checks []harnessx.Check, opts ...harnessx.Option) *harnessx.Engine {
	return harnessx.New(append([]harnessx.Option{harnessx.WithChecks(checks...)}, opts...)...)
}

func newCatalogCmd() *cobra.Command {
	checks, _ := proxy.AllChecks()
	return catalog.NewCommand(catalog.New(name, newEngine(checks), catalog.Findings(findings.Catalog)...))
}
