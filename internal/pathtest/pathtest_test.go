package pathtest_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/cerberauth/proxyaudit/internal/pathtest"
	configexposure "github.com/cerberauth/proxyaudit/proxy/checks/disclosure/config_exposure"
)

func TestRun(t *testing.T) {
	files := pathtest.Files(map[string]string{"/.env": "API_KEY=secret"})
	assert.Equal(t, []string{configexposure.CodeEnvFile + " /.env"}, pathtest.Run(t, configexposure.Check, files, ""))
	assert.Empty(t, pathtest.Run(t, configexposure.Check, pathtest.CatchAll("API_KEY=secret"), ""))
}
