package checktest_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/cerberauth/proxyaudit/internal/checktest"
	cookieflags "github.com/cerberauth/proxyaudit/proxy/checks/headers/cookie_flags"
)

func TestObserveAndCodes(t *testing.T) {
	header := http.Header{"Set-Cookie": {"a=1; Secure; SameSite=Lax; Max-Age=60"}}
	assert.Equal(t, []string{"a cookie.not_http_only"}, checktest.Codes(checktest.Observe(t, cookieflags.Check, header)))
}
