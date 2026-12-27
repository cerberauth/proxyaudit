// Package cachepoisoning holds the definition of the proxy.caching.cache_poisoning check,
// which runs cache-detective's cache.unkeyed_header_injection check (see the caching package).
package cachepoisoning

import (
	_ "embed"

	"github.com/cerberauth/proxyaudit/findings"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("cache_poisoning", checkYAML)
