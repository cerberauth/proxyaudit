package lint

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/cerberauth/proxyaudit/proxy/lint/lintctx"
)

// splitLine splits a line into words, honoring quotes, backslash escapes and
// trailing comments.
func splitLine(line string) []string {
	var words []string
	var word strings.Builder
	started := false
	var quote byte
	flush := func() {
		if started {
			words = append(words, word.String())
			word.Reset()
			started = false
		}
	}
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '\\' && i+1 < len(line) && quote != '\'':
			i++
			word.WriteByte(line[i])
			started = true
		case quote != 0:
			if c == quote {
				quote = 0
			} else {
				word.WriteByte(c)
			}
		case c == '"' || c == '\'' || c == '`':
			quote, started = c, true
		case c == ' ' || c == '\t' || c == '\r':
			flush()
		case c == '#' && !started:
			return words
		default:
			word.WriteByte(c)
			started = true
		}
	}
	flush()
	return words
}

// parseCaddyfile reads a Caddyfile: one directive per line, its block opened
// by a "{" ending the line and closed by a "}" line. Every site address or
// snippet is a directive holding its block.
func parseCaddyfile(file, src string) ([]*lintctx.Directive, error) {
	root := &lintctx.Directive{}
	stack := []*lintctx.Directive{root}
	for i, line := range strings.Split(src, "\n") {
		words := splitLine(line)
		if len(words) == 0 {
			continue
		}
		if len(words) == 1 && words[0] == "}" {
			if len(stack) == 1 {
				return nil, fmt.Errorf("line %d: unexpected \"}\"", i+1)
			}
			stack = stack[:len(stack)-1]
			continue
		}
		open := words[len(words)-1] == "{"
		if open {
			words = words[:len(words)-1]
		}
		d := &lintctx.Directive{File: file, Line: i + 1}
		if len(words) > 0 {
			d.Name, d.Args = words[0], words[1:]
		}
		parent := stack[len(stack)-1]
		parent.Block = append(parent.Block, d)
		if open {
			stack = append(stack, d)
		}
	}
	if len(stack) > 1 {
		return nil, errors.New("unexpected end of file")
	}
	return root.Block, nil
}

var haproxySections = []string{"global", "defaults", "frontend", "backend", "listen", "userlist", "peers", "resolvers", "mailers", "cache", "program", "ring", "http-errors", "log-forward", "fcgi-app", "crt-store", "traces"}

// parseHAProxy reads an HAProxy configuration: each section is a directive
// holding the lines that follow it.
func parseHAProxy(file, src string) ([]*lintctx.Directive, error) {
	var sections []*lintctx.Directive
	for i, line := range strings.Split(src, "\n") {
		words := splitLine(line)
		if len(words) == 0 {
			continue
		}
		d := &lintctx.Directive{Name: words[0], Args: words[1:], File: file, Line: i + 1}
		if slices.Contains(haproxySections, d.Name) {
			sections = append(sections, d)
			continue
		}
		if len(sections) == 0 {
			return nil, fmt.Errorf("line %d: %q outside of any section", i+1, d.Name)
		}
		section := sections[len(sections)-1]
		section.Block = append(section.Block, d)
	}
	return sections, nil
}
