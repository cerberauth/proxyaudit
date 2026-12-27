package lint

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/cerberauth/proxyaudit/proxy/lint/lintctx"
)

// maxIncludeDepth bounds nested and self-referencing include directives.
const maxIncludeDepth = 10

type token struct {
	text   string
	line   int
	quoted bool
}

// tokenizeNginx splits src into words and the "{", "}" and ";" delimiters.
func tokenizeNginx(src string) ([]token, error) {
	var tokens []token
	var word strings.Builder
	line, wordLine := 1, 1
	flush := func() {
		if word.Len() > 0 {
			tokens = append(tokens, token{text: word.String(), line: wordLine})
			word.Reset()
		}
	}
	for i := 0; i < len(src); i++ {
		c := src[i]
		switch {
		case c == '\n' || c == ' ' || c == '\t' || c == '\r':
			flush()
			if c == '\n' {
				line++
			}
		case c == '#' && word.Len() == 0:
			for i+1 < len(src) && src[i+1] != '\n' {
				i++
			}
		case (c == '"' || c == '\'') && word.Len() == 0:
			start := line
			var quoted strings.Builder
			for i++; ; i++ {
				if i >= len(src) {
					return nil, fmt.Errorf("line %d: unterminated string", start)
				}
				if src[i] == '\\' && i+1 < len(src) && (src[i+1] == c || src[i+1] == '\\') {
					i++
				} else if src[i] == c {
					break
				}
				if src[i] == '\n' {
					line++
				}
				quoted.WriteByte(src[i])
			}
			tokens = append(tokens, token{text: quoted.String(), line: start, quoted: true})
		// "${name}" is a variable, not a block.
		case c == '{' && strings.HasSuffix(word.String(), "$"):
			end := strings.IndexByte(src[i:], '}')
			if end < 0 {
				return nil, fmt.Errorf("line %d: unterminated variable", line)
			}
			word.WriteString(src[i : i+end+1])
			i += end
		case c == '{' || c == '}' || c == ';':
			flush()
			tokens = append(tokens, token{text: string(c), line: line})
		default:
			if word.Len() == 0 {
				wordLine = line
			}
			if c == '\\' && i+1 < len(src) {
				word.WriteByte(c)
				i++
				c = src[i]
			}
			word.WriteByte(c)
		}
	}
	flush()
	return tokens, nil
}

type nginxParser struct {
	root  string // directory relative includes are resolved against
	depth int
}

func (p *nginxParser) parseFile(path string) ([]*lintctx.Directive, error) {
	src, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	directives, err := p.parse(path, string(src))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return directives, nil
}

func (p *nginxParser) parse(file, src string) ([]*lintctx.Directive, error) {
	tokens, err := tokenizeNginx(src)
	if err != nil {
		return nil, err
	}

	root := &lintctx.Directive{}
	stack := []*lintctx.Directive{root}
	var words []token
	for _, t := range tokens {
		parent := stack[len(stack)-1]
		switch {
		case !t.quoted && (t.text == ";" || t.text == "{"):
			if len(words) == 0 {
				return nil, fmt.Errorf("line %d: unexpected %q", t.line, t.text)
			}
			d := &lintctx.Directive{Name: words[0].text, File: file, Line: words[0].line}
			for _, w := range words[1:] {
				d.Args = append(d.Args, w.text)
			}
			words = nil
			parent.Block = append(parent.Block, d)
			if t.text == "{" {
				stack = append(stack, d)
				continue
			}
			if d.Name == "include" && len(d.Args) == 1 {
				included, err := p.include(d.Args[0])
				if err != nil {
					return nil, err
				}
				parent.Block = append(parent.Block, included...)
			}
		case !t.quoted && t.text == "}":
			if len(stack) == 1 || len(words) > 0 {
				return nil, fmt.Errorf("line %d: unexpected \"}\"", t.line)
			}
			stack = stack[:len(stack)-1]
		default:
			words = append(words, t)
		}
	}
	if len(stack) > 1 || len(words) > 0 {
		return nil, errors.New("unexpected end of file")
	}
	return root.Block, nil
}

// include parses the files matching pattern. Files that aren't there, as
// when a single file is taken out of its server, are left out.
func (p *nginxParser) include(pattern string) ([]*lintctx.Directive, error) {
	if p.depth >= maxIncludeDepth {
		return nil, errors.New("include directives nested too deeply")
	}
	if !filepath.IsAbs(pattern) {
		pattern = filepath.Join(p.root, pattern)
	}
	paths, err := filepath.Glob(pattern)
	if err != nil {
		return nil, err
	}

	p.depth++
	defer func() { p.depth-- }()
	var out []*lintctx.Directive
	for _, path := range paths {
		if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
			continue
		}
		directives, err := p.parseFile(path)
		if err != nil {
			return nil, err
		}
		out = append(out, directives...)
	}
	return out, nil
}
