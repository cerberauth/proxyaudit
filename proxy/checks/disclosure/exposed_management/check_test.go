package exposedmanagement_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/cerberauth/proxyaudit/internal/pathtest"
	exposedmanagement "github.com/cerberauth/proxyaudit/proxy/checks/disclosure/exposed_management"
)

func TestCheck(t *testing.T) {
	tests := []struct {
		name   string
		files  map[string]string
		target string
		want   []string
	}{
		{"actuator under the base path", map[string]string{
			"/api/actuator/env":      `{"propertySources":[]}`,
			"/api/actuator/heapdump": "JAVA PROFILE 1.0.2",
		}, "/api", []string{
			exposedmanagement.CodeActuator + " /api/actuator/env",
			exposedmanagement.CodeActuator + " /api/actuator/heapdump",
		}},
		{"actuator index, configprops and mappings", map[string]string{
			"/actuator":             `{"_links":{"self":{"href":"/actuator"}}}`,
			"/actuator/configprops": `{"contexts":{"a":{"beans":{}}}}`,
			"/actuator/mappings":    `{"dispatcherServlets":{}}`,
		}, "", []string{
			exposedmanagement.CodeActuator + " /actuator",
			exposedmanagement.CodeActuator + " /actuator/configprops",
			exposedmanagement.CodeActuator + " /actuator/mappings",
		}},
		{"HAProxy stats with its query string", map[string]string{"/haproxy": "HAProxy Statistics"}, "", []string{
			exposedmanagement.CodeHAProxyStats + " /haproxy?stats",
		}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.want, pathtest.Run(t, exposedmanagement.Check, pathtest.Files(test.files), test.target))
		})
	}
}

func TestCheck_CatchAll_NoFindings(t *testing.T) {
	handler := pathtest.CatchAll(`Traefik HAProxy Statistics "routers" "services" cx_active Active connections Server Status "_links" /actuator "propertySources" JAVA PROFILE`)
	assert.Empty(t, pathtest.Run(t, exposedmanagement.Check, handler, "/api/v1"))
}
