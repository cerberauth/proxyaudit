package cookieflags_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/cerberauth/proxyaudit/internal/checktest"
	cookieflags "github.com/cerberauth/proxyaudit/proxy/checks/headers/cookie_flags"
)

const header = "Set-Cookie"

func TestCheck(t *testing.T) {
	tests := []struct {
		name   string
		header http.Header
		codes  []string
	}{
		{"no cookie", http.Header{}, nil},
		{"weak", http.Header{header: {"a=1"}}, []string{"a " + cookieflags.CodeNotSecure, "a " + cookieflags.CodeNotHTTPOnly, "a " + cookieflags.CodeWithoutSameSite, "a " + cookieflags.CodeWithoutExpires}},
		{"same site none", http.Header{header: {"a=1; Secure; HttpOnly; SameSite=None; Max-Age=60"}}, []string{"a " + cookieflags.CodeSameSiteNone}},
		{"expires", http.Header{header: {"a=1; Secure; HttpOnly; SameSite=Lax; Expires=Wed, 21 Oct 2015 07:28:00 GMT"}}, nil},
		{"set twice", http.Header{header: {"a=1", "a=2; Secure; HttpOnly; SameSite=Lax; Max-Age=60", "b=1; HttpOnly; SameSite=Lax; Max-Age=60"}}, []string{"b " + cookieflags.CodeNotSecure}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.codes, checktest.Codes(checktest.Observe(t, cookieflags.Check, test.header)))
		})
	}
}
