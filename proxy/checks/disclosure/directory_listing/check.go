// Package directorylisting probes common static-asset paths for
// autoindex-style directory listings.
package directorylisting

import (
	"bytes"
	"context"
	_ "embed"
	"net/http"
	"path"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
	"github.com/cerberauth/proxyaudit/findings"
	"github.com/cerberauth/proxyaudit/proxy/probebase"
	"github.com/cerberauth/proxyaudit/proxy/scanctx"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("directory_listing", checkYAML)

// CodeEnabled is carried in the Metadata of this check's observations.
const CodeEnabled = "directory_listing.enabled"

func looksLikeListing(status int, _ http.Header, body []byte) bool {
	if status != http.StatusOK {
		return false
	}
	for _, marker := range [][]byte{
		[]byte("Index of /"),
		[]byte("<title>Directory listing for"),
		[]byte("Parent Directory</a>"),
	} {
		if bytes.Contains(body, marker) {
			return true
		}
	}
	return false
}

// paths are common asset directories, probed under the root and the base path.
var paths = []string{"/", "/static/", "/assets/", "/files/", "/public/", "/uploads/"}

// signatures adds the base path of targetURL and each of its parents to the
// common directories.
func signatures(targetURL string) ([]probebase.PathSignature, error) {
	base, err := probebase.BasePath(targetURL)
	if err != nil {
		return nil, err
	}
	var sigs []probebase.PathSignature
	add := func(path string, absolute bool) {
		sigs = append(sigs, probebase.PathSignature{
			Path:        path,
			Absolute:    absolute,
			Code:        CodeEnabled,
			Description: "The target returned an autoindex-style directory listing, exposing the file/directory structure to anyone.",
			Match:       looksLikeListing,
		})
	}
	for _, p := range paths {
		add(p, false)
	}
	for dir := base; dir != "" && dir != "/"; dir = path.Dir(dir) {
		add(dir+"/", true)
	}
	return sigs, nil
}

var Check = checkdef.NewCheck(Def, func(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	sctx := scanctx.TargetContext(target)
	sigs, err := signatures(target.URL)
	if err != nil {
		return harnessx.Result{Err: err}, nil
	}
	observations, err := probebase.ProbePaths(ctx, sctx, target.URL, sigs)
	for i := range observations {
		observations[i].Title = "Directory listing enabled at " + observations[i].Metadata["path"]
	}
	return harnessx.Result{Observations: observations, Err: err}, nil
})
