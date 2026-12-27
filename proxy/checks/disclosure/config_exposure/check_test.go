package configexposure_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/cerberauth/proxyaudit/internal/pathtest"
	configexposure "github.com/cerberauth/proxyaudit/proxy/checks/disclosure/config_exposure"
)

func TestCheck(t *testing.T) {
	const env = "DB_PASSWORD=secret\n"
	tests := []struct {
		name   string
		files  map[string]string
		target string
		want   []string
	}{
		{"env at the root", map[string]string{"/.env": env}, "", []string{configexposure.CodeEnvFile + " /.env"}},
		{"under the base path", map[string]string{"/api/v1/.env": env}, "/api/v1", []string{configexposure.CodeEnvFile + " /api/v1/.env"}},
		{"base path of a document", map[string]string{"/app/.env": env}, "/app/index.html", []string{configexposure.CodeEnvFile + " /app/.env"}},
		{"backup files", map[string]string{"/config.php.bak": "<?php $db = 1;", "/.env~": env}, "", []string{
			configexposure.CodeBackupFile + " /.env~",
			configexposure.CodeBackupFile + " /config.php.bak",
		}},
		{"git config and DS_Store", map[string]string{"/.git/config": "[core]\n", "/.DS_Store": "\x00\x00\x00\x01Bud1"}, "", []string{
			configexposure.CodeGitConfig + " /.git/config",
			configexposure.CodeDSStore + " /.DS_Store",
		}},
		{"HTML page mentioning a password", map[string]string{"/.env": "<!DOCTYPE html>\nPASSWORD=\n"}, "", nil},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.want, pathtest.Run(t, configexposure.Check, pathtest.Files(test.files), test.target))
		})
	}
}

func TestCheck_CatchAll_NoFindings(t *testing.T) {
	handler := pathtest.CatchAll("SECRET_KEY=x\nserver {\nservices:\n[core]\n<?php <configuration")
	assert.Empty(t, pathtest.Run(t, configexposure.Check, handler, "/api/v1"))
}
