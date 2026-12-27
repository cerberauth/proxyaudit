package lintctx

import (
	"context"
	"path/filepath"
	"strconv"

	"github.com/cerberauth/harnessx"
)

func skipReason(t Type) func(context.Context, harnessx.Target, harnessx.ResultStore) string {
	return func(_ context.Context, target harnessx.Target, _ harnessx.ResultStore) string {
		config, ok := From(target)
		if !ok {
			return "no configuration file to lint"
		}
		if config.Type != t {
			return "not a " + string(t) + " configuration"
		}
		return ""
	}
}

func locate(o *harnessx.Observation, file string, line int) {
	o.Metadata["file"] = file
	o.Metadata["line"] = strconv.Itoa(line)
	o.Evidence = filepath.Base(file) + ":" + strconv.Itoa(line) + ": " + o.Evidence
}
