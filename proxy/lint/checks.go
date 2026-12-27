package lint

import (
	"github.com/cerberauth/harnessx"

	"github.com/cerberauth/proxyaudit/proxy/lint/checks/caddy"
	"github.com/cerberauth/proxyaudit/proxy/lint/checks/envoy"
	"github.com/cerberauth/proxyaudit/proxy/lint/checks/gixy"
	"github.com/cerberauth/proxyaudit/proxy/lint/checks/haproxy"
	"github.com/cerberauth/proxyaudit/proxy/lint/checks/nginx"
	"github.com/cerberauth/proxyaudit/proxy/lint/checks/traefik"
)

// Checks returns the lint checks. Each skips the configurations of another
// type than its own.
func Checks() []harnessx.Check {
	return []harnessx.Check{nginx.Check, gixy.Check, traefik.Check, envoy.Check, caddy.Check, haproxy.Check}
}
