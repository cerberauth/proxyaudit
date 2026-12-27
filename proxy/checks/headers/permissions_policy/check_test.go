package permissionspolicy_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/cerberauth/proxyaudit/internal/checktest"
	permissionspolicy "github.com/cerberauth/proxyaudit/proxy/checks/headers/permissions_policy"
	"github.com/cerberauth/proxyaudit/proxy/probebase"
)

func TestCheck(t *testing.T) {
	tests := []struct {
		name   string
		header http.Header
		codes  []string
	}{
		{"missing", http.Header{}, []string{permissionspolicy.CodeMissing}},
		{"empty", http.Header{"Permissions-Policy": {""}}, []string{permissionspolicy.CodeMissing}},
		{"set", http.Header{"Permissions-Policy": {"camera=()"}}, nil},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.codes, checktest.Codes(checktest.Observe(t, permissionspolicy.Check, test.header)))
		})
	}
}

func TestCheck_InformationalUnlessHTML(t *testing.T) {
	for contentType, informational := range map[string]bool{
		"text/html; charset=utf-8": false,
		"application/json":         true,
		"":                         true,
	} {
		observations := checktest.Observe(t, permissionspolicy.Check, http.Header{"Content-Type": {contentType}})
		assert.NotEmpty(t, observations)
		for _, o := range observations {
			assert.Equal(t, informational, o.Informational, contentType)
			assert.Equal(t, contentType, o.Metadata[probebase.MetadataContentType])
		}
	}
}
