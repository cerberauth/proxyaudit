package referrerpolicy_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/cerberauth/proxyaudit/internal/checktest"
	referrerpolicy "github.com/cerberauth/proxyaudit/proxy/checks/headers/referrer_policy"
	"github.com/cerberauth/proxyaudit/proxy/probebase"
)

const (
	header    = "Referrer-Policy"
	unsafeURL = "unsafe-url"
)

func TestCheck(t *testing.T) {
	tests := []struct {
		name   string
		header http.Header
		codes  []string
	}{
		{"missing", http.Header{}, []string{referrerpolicy.CodeMissing}},
		{"unrecognised", http.Header{header: {"never"}}, []string{referrerpolicy.CodeMissing}},
		{"unsafe-url", http.Header{header: {unsafeURL}}, []string{referrerpolicy.CodeUnsafe}},
		{"last value unsafe", http.Header{header: {"no-referrer, no-referrer-when-downgrade"}}, []string{referrerpolicy.CodeUnsafe}},
		{"last recognised value safe", http.Header{header: {unsafeURL, "strict-origin, never"}}, nil},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.codes, checktest.Codes(checktest.Observe(t, referrerpolicy.Check, test.header)))
		})
	}
}

func TestCheck_InformationalUnlessHTML(t *testing.T) {
	for contentType, informational := range map[string]bool{
		"text/html; charset=utf-8": false,
		"application/json":         true,
		"":                         true,
	} {
		observations := checktest.Observe(t, referrerpolicy.Check, http.Header{"Content-Type": {contentType}})
		assert.NotEmpty(t, observations)
		for _, o := range observations {
			assert.Equal(t, informational, o.Informational, contentType)
			assert.Equal(t, contentType, o.Metadata[probebase.MetadataContentType])
		}
	}
}
