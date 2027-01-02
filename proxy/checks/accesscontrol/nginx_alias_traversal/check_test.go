package nginxaliastraversal_test

import (
	"net/http"
	"testing"

	nginxaliastraversal "github.com/cerberauth/proxyaudit/proxy/checks/accesscontrol/nginx_alias_traversal"
	"github.com/cerberauth/proxyaudit/proxy/checks/internal/checktest"
)

func TestAliasTraversal(t *testing.T) {
	vulnerable := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx")
		switch r.URL.Path {
		case "/":
		case "/static/index.html", "/staticindex.html":
			_, _ = w.Write([]byte("the same page"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}
	checktest.Confirmed(t, nginxaliastraversal.Check, vulnerable, checktest.Status(http.StatusNotFound))
}
