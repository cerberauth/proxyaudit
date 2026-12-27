package directorylisting_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/cerberauth/proxyaudit/internal/pathtest"
	directorylisting "github.com/cerberauth/proxyaudit/proxy/checks/disclosure/directory_listing"
)

const listing = "<title>Index of /</title>"

func TestCheck(t *testing.T) {
	tests := []struct {
		name   string
		files  map[string]string
		target string
		want   []string
	}{
		{"common directory", map[string]string{"/static/": listing}, "", []string{directorylisting.CodeEnabled + " /static/"}},
		{"under the base path", map[string]string{"/api/v1/uploads/": listing}, "/api/v1", []string{directorylisting.CodeEnabled + " /api/v1/uploads/"}},
		{"base path and its parents", map[string]string{"/a/": listing, "/a/b/": listing}, "/a/b", []string{
			directorylisting.CodeEnabled + " /a/b/",
			directorylisting.CodeEnabled + " /a/",
		}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.want, pathtest.Run(t, directorylisting.Check, pathtest.Files(test.files), test.target))
		})
	}
}

func TestCheck_CatchAll_NoFindings(t *testing.T) {
	assert.Empty(t, pathtest.Run(t, directorylisting.Check, pathtest.CatchAll(listing), "/a/b"))
}
