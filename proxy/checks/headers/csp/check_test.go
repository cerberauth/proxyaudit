package csp_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/cerberauth/proxyaudit/internal/checktest"
	"github.com/cerberauth/proxyaudit/proxy/checks/headers/csp"
	"github.com/cerberauth/proxyaudit/proxy/probebase"
)

const header = "Content-Security-Policy"

func TestCheck(t *testing.T) {
	tests := []struct {
		name   string
		header http.Header
		codes  []string
	}{
		{"missing", http.Header{}, []string{csp.CodeMissing}},
		{"empty", http.Header{header: {""}}, []string{csp.CodeMissing}},
		{"strict", http.Header{header: {"default-src 'none'; frame-ancestors 'none'"}}, nil},
		{"unsafe scripts", http.Header{header: {"script-src 'self' 'unsafe-inline'; frame-ancestors 'none'"}}, []string{csp.CodeUnsafeInline}},
		{"unsafe from default-src", http.Header{header: {"default-src 'UNSAFE-INLINE'; frame-ancestors 'none'"}}, []string{csp.CodeUnsafeInline}},
		{"unsafe ignored next to a nonce", http.Header{header: {"script-src 'unsafe-inline' 'nonce-abc'; frame-ancestors 'none'"}}, nil},
		{"unsafe attributes next to a strict element list", http.Header{header: {"script-src-elem 'self'; script-src 'unsafe-inline'; frame-ancestors 'none'"}}, []string{csp.CodeUnsafeInline}},
		{"second line restricts", http.Header{header: {"script-src 'unsafe-inline'", "script-src 'self'; frame-ancestors 'none'"}}, nil},
		{"comma-separated policies", http.Header{header: {"script-src 'unsafe-inline', script-src 'self'; frame-ancestors 'none'"}}, nil},
		{"without frame-ancestors", http.Header{header: {"default-src 'self'"}}, []string{csp.CodeFrameAncestorsMissing}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.codes, checktest.Codes(checktest.Observe(t, csp.Check, test.header)))
		})
	}
}

func TestCheck_InformationalUnlessHTML(t *testing.T) {
	for contentType, informational := range map[string]bool{
		"text/html; charset=utf-8": false,
		"application/json":         true,
		"":                         true,
	} {
		observations := checktest.Observe(t, csp.Check, http.Header{"Content-Type": {contentType}})
		assert.NotEmpty(t, observations)
		for _, o := range observations {
			assert.Equal(t, informational, o.Informational, contentType)
			assert.Equal(t, contentType, o.Metadata[probebase.MetadataContentType])
		}
	}
}
