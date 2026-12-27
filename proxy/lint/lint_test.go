package lint_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cerberauth/proxyaudit/proxy/lint"
	"github.com/cerberauth/proxyaudit/proxy/lint/checks/caddy"
	"github.com/cerberauth/proxyaudit/proxy/lint/checks/envoy"
	"github.com/cerberauth/proxyaudit/proxy/lint/checks/haproxy"
	"github.com/cerberauth/proxyaudit/proxy/lint/checks/nginx"
	"github.com/cerberauth/proxyaudit/proxy/lint/checks/traefik"
	"github.com/cerberauth/proxyaudit/proxy/lint/lintctx"
	"github.com/cerberauth/proxyaudit/proxy/probebase"
)

func run(t *testing.T, path string) []string {
	t.Helper()
	config, err := lint.Load(path, "")
	require.NoError(t, err)
	summary, err := harnessx.New(harnessx.WithChecks(lint.Checks()...)).Run(context.Background(), lint.NewTarget(config))
	require.NoError(t, err)

	var codes []string
	for _, r := range summary.Results {
		require.NoError(t, r.Err, r.CheckID)
	}
	for _, o := range summary.Observations {
		codes = append(codes, o.Metadata[probebase.MetadataCode])
		assert.NotEmpty(t, o.FindingID, o.Title)
	}
	return codes
}

func write(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

// The nginx, Traefik, Envoy and Caddy samples are those of the
// proxy-config-static-analysis challenge.
func TestSamples(t *testing.T) {
	for file, codes := range map[string][]string{
		"nginx-vulnerable.conf":      {nginx.CodeRootExposure, nginx.CodeAliasTraversal, nginx.CodeExternalResolver, nginx.CodeHostForwarded},
		"traefik-vulnerable.yml":     {traefik.CodeForwardedHeaders, traefik.CodeCORSAnyOrigin, traefik.CodeAPIInsecure},
		"envoy-vulnerable.yaml":      {envoy.CodeAdminExposed, envoy.CodeClientAddressUntrusted},
		"caddy-vulnerable.Caddyfile": {caddy.CodeTemplates, caddy.CodeClientHeaderUpstream, caddy.CodeBrowse},
		"haproxy-vulnerable.cfg": {
			haproxy.CodeRuntimeAPIExposed, haproxy.CodeDeprecatedTLSVersion, haproxy.CodeForwardedForPreserved,
			haproxy.CodeDeprecatedTLSVersion, haproxy.CodeStatsUnauthenticated, haproxy.CodeUpstreamUnverified,
		},
		"nginx-fixed.conf":      nil,
		"traefik-fixed.yml":     nil,
		"envoy-fixed.yaml":      nil,
		"caddy-fixed.Caddyfile": nil,
		"haproxy-fixed.cfg":     nil,
	} {
		assert.ElementsMatch(t, codes, run(t, filepath.Join("testdata", file)), file)
	}
}

const (
	nginxFile   = "a.conf"
	caddyFile   = "Caddyfile"
	haproxyFile = "haproxy.cfg"
	yamlFile    = "a.yaml"
)

func TestVariants(t *testing.T) {
	tests := []struct {
		name, file, content string
		codes               []string
	}{
		{"alias with a regex modifier is left alone", nginxFile, `server { location ~ /files { alias /srv/; } location = /a { alias /srv/; } }`, nil},
		{"alias with ^~", nginxFile, `server { location ^~ /files { alias "/srv/"; } }`, []string{nginx.CodeAliasTraversal}},
		{"slashes on both or neither", nginxFile, `server { location /a/ { alias /srv/; } location /b { alias /srv/b; } }`, nil},
		{"open and closed status pages", nginxFile, `server { location /s { stub_status; } location /t { stub_status; allow 10.0.0.0/8; deny all; } }`, []string{nginx.CodeStatusExposed}},
		{"status page restricted by its server", nginxFile, `server { allow 127.0.0.1; deny all; location /s { stub_status; } }`, nil},
		{"status page only allowing addresses", nginxFile, `server { location /s { allow 127.0.0.1; stub_status; } }`, []string{nginx.CodeStatusExposed}},
		{"variables and private resolver", nginxFile, `server { set $a "${host}x"; resolver 127.0.0.53 [::1]:53 ipv6=off; }`, nil},
		{"root of an etc subdirectory", nginxFile, `server { root /etc/ssl/; }`, []string{nginx.CodeRootExposure}},
		{"TOML Traefik", "traefik.toml", "[api]\ninsecure = true\n[serversTransport]\ninsecureSkipVerify = true\n[tls.options.default]\nminVersion = \"VersionTLS10\"\n", []string{traefik.CodeAPIInsecure, traefik.CodeUpstreamUnverified, traefik.CodeDeprecatedTLSVersion}},
		{"Traefik regex origin, PROXY protocol, transport", "dynamic.yml", "entryPoints:\n  web:\n    proxyProtocol: {insecure: true}\nhttp:\n  serversTransports:\n    t: {insecureSkipVerify: true}\n  middlewares:\n    c:\n      headers: {accessControlAllowOriginListRegex: ['^.*$'], accessControlAllowCredentials: true}\n", []string{traefik.CodeProxyProtocol, traefik.CodeUpstreamUnverified, traefik.CodeCORSAnyOrigin}},
		{"camel case Envoy and old TLS", "envoy.yaml", "staticResources:\n  listeners:\n    - tlsParams: {tlsMinimumProtocolVersion: TLSv1_1}\nadmin:\n  address:\n    socketAddress: {address: '::1'}\n", []string{envoy.CodeDeprecatedTLSVersion}},
		{"Caddy global options", caddyFile, "{\n\tadmin 0.0.0.0:2019\n\tservers {\n\t\ttrusted_proxies static 0.0.0.0/0\n\t}\n}\n(tls) {\n\ttls {\n\t\tprotocols tls1.1\n\t}\n}\nexample.com {\n\treverse_proxy https://b {\n\t\theader_up Host {header.X-Host}\n\t\ttransport http {\n\t\t\ttls_insecure_skip_verify\n\t\t}\n\t}\n}\n", []string{caddy.CodeAdminExposed, caddy.CodeTrustedProxies, caddy.CodeDeprecatedTLSVersion, caddy.CodeClientHeaderUpstream, caddy.CodeUpstreamUnverified}},
		{"Caddy local admin", caddyFile, "{\n\tadmin localhost:2019\n}\n", nil},
		{"HAProxy verify none for all servers", haproxyFile, "global\n  ssl-server-verify none\n  stats socket 127.0.0.1:9999\n", []string{haproxy.CodeUpstreamUnverified}},
		{"HAProxy restricted statistics", haproxyFile, "listen s\n  stats enable\n  http-request deny unless { src 10.0.0.0/8 }\n", nil},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.ElementsMatch(t, test.codes, run(t, write(t, test.file, test.content)))
		})
	}
}

func TestLoad_FollowsIncludes(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(dir, "conf.d"), 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "conf.d", "a.conf"), []byte("server { location /f { alias /srv/; } }"), 0o600))
	path := filepath.Join(dir, "nginx.conf")
	require.NoError(t, os.WriteFile(path, []byte("http {\n include conf.d/*.conf;\n include /nonexistent/*.conf;\n}"), 0o600))

	assert.Equal(t, []string{nginx.CodeAliasTraversal}, run(t, path))
}

func TestLoad_Errors(t *testing.T) {
	for name, content := range map[string]string{
		"a.conf":       "http { server {",
		"b.conf":       "http { } }",
		"c.conf":       `server_name "a;`,
		"nginx.conf":   "include nginx.conf;",
		"Caddyfile":    "a {\n",
		"x.Caddyfile":  "}\n",
		"haproxy.cfg":  "bind :80\n",
		"traefik.yml":  "api: [",
		"envoy.toml":   "[",
		"unknown.yaml": "name: x",
		"notes.txt":    "hello",
	} {
		_, err := lint.Load(write(t, name, content), "")
		assert.Error(t, err, name)
	}
	_, err := lint.Load(filepath.Join(t.TempDir(), "missing.conf"), "")
	assert.Error(t, err)
	_, err = lint.Load(write(t, "a.conf", ""), lintctx.Type("apache"))
	assert.Error(t, err)
}

func TestDetect(t *testing.T) {
	for _, test := range []struct {
		path, content string
		want          lintctx.Type
	}{
		{"site", "server {\n  listen 80;\n}", lintctx.TypeNginx},
		{"proxy.conf", "global\n  daemon\nfrontend web\n", lintctx.TypeHAProxy},
		{"prod.caddyfile", "", lintctx.TypeCaddy},
		{yamlFile, "static_resources: {}", lintctx.TypeEnvoy},
		{yamlFile, "entryPoints: {}", lintctx.TypeTraefik},
		{yamlFile, "foo: 1", ""},
		{yamlFile, "", ""},
	} {
		assert.Equal(t, test.want, lint.Detect(test.path, []byte(test.content)), "%s %q", test.path, test.content)
	}
}
