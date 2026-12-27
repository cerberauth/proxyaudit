// Package findings holds the finding types proxyaudit's checks report, one
// definition file per finding, merged with the cache-detective findings its
// caching checks report.
package findings

import (
	"embed"

	cdfindings "github.com/cerberauth/cache-detective/findings"
	"github.com/cerberauth/harnessx/checkdef"
)

//go:embed *.yaml
var files embed.FS

// Catalog is the proxyaudit finding catalog, cache-detective's included.
var Catalog = checkdef.MustLoadCatalog("findings", files, "*.yaml").MustMerge("findings", cdfindings.Catalog)
