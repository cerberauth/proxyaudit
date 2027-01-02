// Package exposedmanagement probes a fixed list of known reverse-proxy/
// gateway management paths (Traefik dashboard/API, HAProxy stats, Envoy
// admin) to test whether they are reachable without authentication.
package exposedmanagement

import (
	"bytes"
	"context"
	_ "embed"
	"net/http"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
	"github.com/cerberauth/proxyaudit/findings"
	"github.com/cerberauth/proxyaudit/proxy/probebase"
	"github.com/cerberauth/proxyaudit/proxy/scanctx"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("exposed_management", checkYAML)

func contains(body []byte, markers ...string) bool {
	for _, m := range markers {
		if bytes.Contains(body, []byte(m)) {
			return true
		}
	}
	return false
}

// Codes carried in the Metadata of this check's observations.
const (
	CodeTraefikAPI       = "management.traefik_api"
	CodeTraefikDashboard = "management.traefik_dashboard"
	CodeHAProxyStats     = "management.haproxy_stats"
	CodeEnvoyClusters    = "management.envoy_clusters"
	CodeEnvoyConfigDump  = "management.envoy_config_dump"
	CodeEnvoyServerInfo  = "management.envoy_server_info"
	CodeNginxStatus      = "management.nginx_status"
	CodeApacheStatus     = "management.apache_status"
	CodeActuator         = "management.actuator"
)

const (
	// findingInterface is an interface returning configuration, environment
	// or runtime data, findingEndpoint one that only lists what exists.
	findingInterface harnessx.FindingID = "exposed-management-interface"
	findingEndpoint  harnessx.FindingID = "exposed-management-endpoint"
)

func actuator(path, what string, finding harnessx.FindingID, match func([]byte) bool) probebase.PathSignature {
	return probebase.PathSignature{
		Path:        "/actuator" + path,
		Code:        CodeActuator,
		FindingID:   finding,
		Title:       "Spring Boot actuator " + what + " reachable without authentication",
		Description: "The Spring Boot actuator " + what + " endpoint responded without authentication.",
		Match: func(status int, _ http.Header, body []byte) bool {
			return status == http.StatusOK && match(body)
		},
	}
}

func actuators() []probebase.PathSignature {
	return []probebase.PathSignature{
		actuator("", "index", findingEndpoint, func(body []byte) bool {
			return contains(body, `"_links"`) && contains(body, "/actuator")
		}),
		actuator("/env", "environment", findingInterface, func(body []byte) bool {
			return contains(body, `"propertySources"`, `"systemProperties"`, `"systemEnvironment"`)
		}),
		actuator("/configprops", "configuration properties", findingInterface, func(body []byte) bool {
			return contains(body, `"contexts"`) && contains(body, `"beans"`)
		}),
		actuator("/heapdump", "heap dump", findingInterface, func(body []byte) bool {
			return bytes.HasPrefix(body, []byte("JAVA PROFILE")) || bytes.HasPrefix(body, []byte("\x1f\x8b"))
		}),
		actuator("/mappings", "mappings", findingEndpoint, func(body []byte) bool {
			return contains(body, `"dispatcherServlet`, `"dispatcherHandler`)
		}),
	}
}

// Signatures are the management interfaces and endpoints probed.
var Signatures = append([]probebase.PathSignature{
	{
		Path:        "/api/rawdata",
		Code:        CodeTraefikAPI,
		FindingID:   findingInterface,
		Title:       "Traefik API reachable without authentication",
		Confidence:  harnessx.ConfidenceFirm,
		Description: "The Traefik API (/api/rawdata) responded successfully without authentication, exposing routing configuration and backend addresses.",
		Match: func(status int, _ http.Header, body []byte) bool {
			return status == http.StatusOK && contains(body, "\"routers\"", "\"services\"")
		},
	},
	{
		Path:        "/dashboard/",
		Code:        CodeTraefikDashboard,
		FindingID:   findingInterface,
		Title:       "Traefik dashboard reachable without authentication",
		Confidence:  harnessx.ConfidenceFirm,
		Description: "The Traefik dashboard (/dashboard/) responded successfully without authentication.",
		Match: func(status int, _ http.Header, body []byte) bool {
			return status == http.StatusOK && contains(body, "Traefik")
		},
	},
	{
		Path:        "/haproxy?stats",
		Code:        CodeHAProxyStats,
		FindingID:   findingInterface,
		Title:       "HAProxy stats page reachable without authentication",
		Confidence:  harnessx.ConfidenceFirm,
		Description: "The HAProxy statistics page responded successfully without authentication, exposing backend pool health and traffic details.",
		Match: func(status int, _ http.Header, body []byte) bool {
			return status == http.StatusOK && contains(body, "HAProxy Statistics", "haproxy")
		},
	},
	{
		Path:        "/clusters",
		Code:        CodeEnvoyClusters,
		FindingID:   findingInterface,
		Title:       "Envoy admin interface reachable without authentication",
		Description: "The Envoy admin interface (/clusters) responded successfully without authentication, exposing upstream cluster configuration.",
		Match: func(status int, _ http.Header, body []byte) bool {
			return status == http.StatusOK && (contains(body, "::observability_name::") || contains(body, "cx_active"))
		},
	},
	{
		Path:        "/config_dump",
		Code:        CodeEnvoyConfigDump,
		FindingID:   findingInterface,
		Title:       "Envoy admin config dump reachable without authentication",
		Confidence:  harnessx.ConfidenceFirm,
		Description: "The Envoy admin config dump (/config_dump) responded successfully without authentication, exposing the full runtime configuration.",
		Match: func(status int, _ http.Header, body []byte) bool {
			return status == http.StatusOK && contains(body, "\"configs\"", "bootstrap")
		},
	},
	{
		Path:        "/server_info",
		Code:        CodeEnvoyServerInfo,
		FindingID:   findingInterface,
		Title:       "Envoy admin server_info reachable without authentication",
		Confidence:  harnessx.ConfidenceFirm,
		Description: "The Envoy admin server_info endpoint responded successfully without authentication, exposing version and uptime information.",
		Match: func(status int, _ http.Header, body []byte) bool {
			return status == http.StatusOK && contains(body, "\"version\"", "envoy")
		},
	},
	{
		Path:        "/nginx_status",
		Code:        CodeNginxStatus,
		FindingID:   findingInterface,
		Title:       "nginx stub_status reachable without authentication",
		Description: "The nginx stub_status page responded successfully without authentication, exposing connection counts.",
		Match: func(status int, _ http.Header, body []byte) bool {
			return status == http.StatusOK && contains(body, "Active connections")
		},
	},
	{
		Path:        "/server-status",
		Code:        CodeApacheStatus,
		FindingID:   findingInterface,
		Title:       "Apache/httpd mod_status reachable without authentication",
		Confidence:  harnessx.ConfidenceFirm,
		Description: "The Apache server-status page responded successfully without authentication, exposing worker/request details.",
		Match: func(status int, _ http.Header, body []byte) bool {
			return status == http.StatusOK && contains(body, "Server Status", "Apache Server Status")
		},
	},
}, actuators()...)

var Check = checkdef.NewCheck(Def, func(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	sctx := scanctx.TargetContext(target)
	observations, err := probebase.ProbePaths(ctx, sctx, target.URL, Signatures)
	return harnessx.Result{Observations: observations, Err: err}, nil
})
