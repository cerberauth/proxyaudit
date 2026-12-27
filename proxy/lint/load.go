// Package lint checks reverse proxy and API gateway configuration files for
// misconfigurations, without running or contacting the proxy.
package lint

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/cerberauth/harnessx"

	"github.com/cerberauth/proxyaudit/proxy/lint/lintctx"
)

// Types lists the supported configuration types.
var Types = []lintctx.Type{lintctx.TypeNginx, lintctx.TypeTraefik, lintctx.TypeEnvoy, lintctx.TypeCaddy, lintctx.TypeHAProxy}

var (
	haproxyPattern = regexp.MustCompile(`(?m)^(global|defaults|frontend|backend|listen)\b[^{\n]*$`)
	nginxPattern   = regexp.MustCompile(`(?m)^\s*(http|server|events|upstream|location)\b[^\n;]*\{|^\s*(worker_processes|proxy_pass)\b`)
)

// Detect guesses the type of the configuration at path from its name, then
// its content. It returns an empty type when neither tells.
func Detect(path string, src []byte) lintctx.Type {
	name := strings.ToLower(filepath.Base(path))
	switch {
	case strings.Contains(name, "caddyfile"):
		return lintctx.TypeCaddy
	case name == "haproxy.cfg":
		return lintctx.TypeHAProxy
	case name == "nginx.conf":
		return lintctx.TypeNginx
	}

	switch filepath.Ext(name) {
	case ".yml", ".yaml", ".toml":
		document, err := parseDocument(path, src)
		if err != nil {
			return ""
		}
		return detectDocument(document)
	}

	switch {
	case haproxyPattern.Match(src):
		return lintctx.TypeHAProxy
	case nginxPattern.Match(src):
		return lintctx.TypeNginx
	}
	return ""
}

func detectDocument(document map[string]any) lintctx.Type {
	has := func(keys ...string) bool {
		return slices.ContainsFunc(keys, func(key string) bool {
			_, ok := document[key]
			return ok
		})
	}
	switch {
	case has("staticresources", "dynamicresources", "admin", "layeredruntime"):
		return lintctx.TypeEnvoy
	case has("entrypoints", "api", "providers", "http", "tcp", "tls", "serverstransport", "certificatesresolvers"):
		return lintctx.TypeTraefik
	}
	return ""
}

// Load reads and parses the configuration at path. An empty type is detected.
func Load(path string, t lintctx.Type) (*lintctx.Config, error) {
	src, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if t == "" {
		if t = Detect(path, src); t == "" {
			return nil, fmt.Errorf("%s: unrecognised configuration, set its type", path)
		}
	}

	config := &lintctx.Config{Path: path, Type: t}
	switch t {
	case lintctx.TypeNginx:
		p := &nginxParser{root: filepath.Dir(path)}
		config.Directives, err = p.parse(path, string(src))
	case lintctx.TypeCaddy:
		config.Directives, err = parseCaddyfile(path, string(src))
	case lintctx.TypeHAProxy:
		config.Directives, err = parseHAProxy(path, string(src))
	case lintctx.TypeTraefik, lintctx.TypeEnvoy:
		config.Document, err = parseDocument(path, src)
	default:
		err = errors.New("unsupported configuration type " + string(t))
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return config, nil
}

// NewTarget builds the harnessx.Target the lint checks expect.
func NewTarget(config *lintctx.Config) harnessx.Target {
	return lintctx.NewTarget(config)
}
