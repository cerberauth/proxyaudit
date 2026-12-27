// Package lintctx defines what the lint checks read: a parsed reverse proxy
// configuration file. It is a leaf package so that the checks and their
// registry can both depend on it.
package lintctx

import (
	"github.com/cerberauth/harnessx"

	"github.com/cerberauth/proxyaudit/proxy/probebase"
)

// Type is the software a configuration file configures.
type Type string

const (
	TypeNginx   Type = "nginx"
	TypeTraefik Type = "traefik"
	TypeEnvoy   Type = "envoy"
	TypeCaddy   Type = "caddy"
	TypeHAProxy Type = "haproxy"
)

// Directive is one statement of a line or block based configuration (nginx,
// Caddy, HAProxy). Block holds the statements of its block or section.
type Directive struct {
	Name  string
	Args  []string
	Block []*Directive
	File  string
	Line  int
}

// Walk calls fn for every directive, depth first, with its ancestors.
func Walk(directives []*Directive, fn func(d *Directive, parents []*Directive)) {
	walk(directives, nil, fn)
}

func walk(directives, parents []*Directive, fn func(*Directive, []*Directive)) {
	for _, d := range directives {
		fn(d, parents)
		walk(d.Block, append(parents, d), fn)
	}
}

// Config is a parsed configuration file.
type Config struct {
	Path string
	Type Type

	// Directives holds an nginx, Caddy or HAProxy configuration.
	Directives []*Directive
	// Document holds a Traefik or Envoy configuration, its keys lowercased
	// and stripped of underscores.
	Document map[string]any

	// Gixy is the gixy executable run on an nginx configuration, empty to
	// run none.
	Gixy string
}

// NewTarget builds the harnessx.Target the lint checks expect.
func NewTarget(config *Config) harnessx.Target {
	return harnessx.Target{URL: config.Path, Data: config}
}

// From returns the configuration of target.
func From(target harnessx.Target) (*Config, bool) {
	config, ok := target.Data.(*Config)
	return config, ok && config != nil
}

// SkipUnless skips a check on a configuration of another type.
func SkipUnless(t Type) harnessx.SkipDecision {
	return harnessx.SkipWhen(skipReason(t))
}

// Observation builds an observation found at line of file.
func Observation(code string, finding harnessx.FindingID, title, description, evidence string, at *Directive) harnessx.Observation {
	o := harnessx.Observation{
		FindingID:   finding,
		Title:       title,
		Description: description,
		Evidence:    evidence,
		Metadata:    map[string]string{probebase.MetadataCode: code},
	}
	if at != nil {
		locate(&o, at.File, at.Line)
	}
	return o
}
