// Package document navigates a parsed YAML or TOML configuration, whose keys
// are lowercased and stripped of underscores.
package document

import (
	"sort"
	"strings"
)

// Node is a value of a document. Every accessor of a missing or differently
// typed value returns its zero value.
type Node struct{ Value any }

// Get follows keys down nested maps.
func (n Node) Get(keys ...string) Node {
	for _, key := range keys {
		m, _ := n.Value.(map[string]any)
		n = Node{m[key]}
	}
	return n
}

// Map returns the entries of a map.
func (n Node) Map() map[string]Node {
	m, _ := n.Value.(map[string]any)
	out := make(map[string]Node, len(m))
	for key, value := range m {
		out[key] = Node{value}
	}
	return out
}

// List returns the items of a list.
func (n Node) List() []Node {
	items, _ := n.Value.([]any)
	out := make([]Node, len(items))
	for i, item := range items {
		out[i] = Node{item}
	}
	return out
}

// Strings returns the string items of a list.
func (n Node) Strings() []string {
	var out []string
	for _, item := range n.List() {
		out = append(out, item.String())
	}
	return out
}

func (n Node) String() string {
	s, _ := n.Value.(string)
	return s
}

// True reports whether the value is true, or the string "true".
func (n Node) True() bool {
	b, _ := n.Value.(bool)
	return b || strings.EqualFold(n.String(), "true")
}

// Walk calls fn for every map of the document, in a stable order.
func (n Node) Walk(fn func(Node)) {
	switch v := n.Value.(type) {
	case map[string]any:
		fn(n)
		keys := make([]string, 0, len(v))
		for key := range v {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			Node{v[key]}.Walk(fn)
		}
	case []any:
		for _, item := range v {
			Node{item}.Walk(fn)
		}
	}
}
