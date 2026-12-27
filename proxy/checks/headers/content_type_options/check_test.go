package contenttypeoptions_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/cerberauth/proxyaudit/internal/checktest"
	contenttypeoptions "github.com/cerberauth/proxyaudit/proxy/checks/headers/content_type_options"
	"github.com/cerberauth/proxyaudit/proxy/probebase"
)

const header = "X-Content-Type-Options"

func TestCheck(t *testing.T) {
	tests := []struct {
		name   string
		header http.Header
		codes  []string
	}{
		{"missing", http.Header{}, []string{contenttypeoptions.CodeMissing}},
		{"weak", http.Header{header: {"sniff"}}, []string{contenttypeoptions.CodeMissing}},
		{"valid", http.Header{header: {"NoSniff"}}, nil},
		{"repeated", http.Header{header: {"nosniff, nosniff"}}, nil},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.codes, checktest.Codes(checktest.Observe(t, contenttypeoptions.Check, test.header)))
		})
	}
}

func TestCheck_InformationalUnlessHTML(t *testing.T) {
	for contentType, informational := range map[string]bool{
		"text/html; charset=utf-8": false,
		"application/json":         false,
		"":                         false,
	} {
		observations := checktest.Observe(t, contenttypeoptions.Check, http.Header{"Content-Type": {contentType}})
		assert.NotEmpty(t, observations)
		for _, o := range observations {
			assert.Equal(t, informational, o.Informational, contentType)
			assert.Equal(t, contentType, o.Metadata[probebase.MetadataContentType])
		}
	}
}
