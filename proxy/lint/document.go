package lint

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/BurntSushi/toml"
	"gopkg.in/yaml.v3"
)

// parseDocument reads a YAML or TOML configuration.
func parseDocument(path string, src []byte) (map[string]any, error) {
	document := map[string]any{}
	if strings.EqualFold(filepath.Ext(path), ".toml") {
		if _, err := toml.Decode(string(src), &document); err != nil {
			return nil, err
		}
	} else if err := yaml.NewDecoder(bytes.NewReader(src)).Decode(&document); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	normalized, _ := normalize(document).(map[string]any)
	return normalized, nil
}

// normalize lowercases every key and strips its underscores, so that a key
// matches whether written in snake or camel case.
func normalize(value any) any {
	switch v := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, item := range v {
			out[strings.ReplaceAll(strings.ToLower(key), "_", "")] = normalize(item)
		}
		return out
	case map[any]any:
		out := make(map[string]any, len(v))
		for key, item := range v {
			out[fmt.Sprint(key)] = item
		}
		return normalize(out)
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = normalize(item)
		}
		return out
	case []map[string]any: // TOML array of tables
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = normalize(item)
		}
		return out
	default:
		return v
	}
}
