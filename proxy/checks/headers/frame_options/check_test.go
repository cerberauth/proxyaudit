package frameoptions_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/cerberauth/proxyaudit/internal/checktest"
	frameoptions "github.com/cerberauth/proxyaudit/proxy/checks/headers/frame_options"
	"github.com/cerberauth/proxyaudit/proxy/probebase"
)

func TestCheck(t *testing.T) {
	tests := []struct {
		name   string
		header http.Header
		codes  []string
	}{
		{"missing", http.Header{}, []string{frameoptions.CodeMissing}},
		{"x-frame-options", http.Header{"X-Frame-Options": {"DENY"}}, nil},
		{"frame-ancestors in a second line", http.Header{"Content-Security-Policy": {"default-src 'self'", "frame-ancestors 'none'"}}, nil},
		{"frame-ancestors only as a source", http.Header{"Content-Security-Policy": {"report-uri /frame-ancestors"}}, []string{frameoptions.CodeMissing}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.codes, checktest.Codes(checktest.Observe(t, frameoptions.Check, test.header)))
		})
	}
}

func TestCheck_InformationalUnlessHTML(t *testing.T) {
	for contentType, informational := range map[string]bool{
		"text/html; charset=utf-8": false,
		"application/json":         true,
		"":                         true,
	} {
		observations := checktest.Observe(t, frameoptions.Check, http.Header{"Content-Type": {contentType}})
		assert.NotEmpty(t, observations)
		for _, o := range observations {
			assert.Equal(t, informational, o.Informational, contentType)
			assert.Equal(t, contentType, o.Metadata[probebase.MetadataContentType])
		}
	}
}
