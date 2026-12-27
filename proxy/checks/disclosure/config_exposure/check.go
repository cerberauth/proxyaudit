// Package configexposure probes a fixed list of config-adjacent paths for
// content that looks like configuration or secrets, rather than the
// backend's ordinary (missing-route) response.
package configexposure

import (
	"bytes"
	"context"
	_ "embed"
	"net/http"
	"regexp"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
	"github.com/cerberauth/proxyaudit/findings"
	"github.com/cerberauth/proxyaudit/proxy/probebase"
	"github.com/cerberauth/proxyaudit/proxy/scanctx"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("config_exposure", checkYAML)

// Codes carried in the Metadata of this check's observations.
const (
	CodeEnvFile       = "config.env_file"
	CodeNginxConf     = "config.nginx_conf"
	CodeDockerCompose = "config.docker_compose"
	CodeWebConfig     = "config.web_config"
	CodeGitConfig     = "config.git_config"
	CodeBackupFile    = "config.backup_file"
	CodeDSStore       = "config.ds_store"
)

func contains(body []byte, markers ...string) bool {
	for _, m := range markers {
		if bytes.Contains(body, []byte(m)) {
			return true
		}
	}
	return false
}

// isFile rejects the HTML pages applications answer missing paths with.
func isFile(status int, body []byte) bool {
	start := bytes.ToLower(bytes.TrimSpace(body[:min(len(body), 512)]))
	return status == http.StatusOK && len(start) > 0 &&
		!bytes.HasPrefix(start, []byte("<!doctype html")) && !bytes.HasPrefix(start, []byte("<html"))
}

var envAssignment = regexp.MustCompile(`(?m)^\s*(export\s+)?[A-Z][A-Z0-9_]*=`)

func envLike(status int, _ http.Header, body []byte) bool {
	return isFile(status, body) && envAssignment.Match(body) &&
		contains(body, "SECRET", "PASSWORD", "API_KEY", "DATABASE_URL", "_KEY=", "_TOKEN=")
}

func markers(m ...string) func(int, http.Header, []byte) bool {
	return func(status int, _ http.Header, body []byte) bool {
		return isFile(status, body) && contains(body, m...)
	}
}

var (
	nginxLike   = markers("server {", "location /", "upstream ", "worker_processes")
	composeLike = markers("services:", "image:")
	webLike     = markers("<configuration", "<system.web")
	gitLike     = markers("[core]", "[remote ")
	dsStoreLike = markers("\x00\x00\x00\x01Bud1")
	sourceLike  = markers("<?php", "<%", "server {", "location /", "<configuration", "DocumentRoot")
)

// backupLike matches a copy of a source or configuration file.
func backupLike(status int, header http.Header, body []byte) bool {
	return sourceLike(status, header, body) || envLike(status, header, body)
}

func signature(path, code, title, description string, match func(int, http.Header, []byte) bool) probebase.PathSignature {
	return probebase.PathSignature{Path: path, Code: code, Title: title, Description: description, Match: match}
}

// Signatures are the configuration, backup and temporary files probed.
var Signatures = append([]probebase.PathSignature{
	signature("/.env", CodeEnvFile, "Environment file (.env) exposed", "The .env path returned content resembling environment variables (secrets, credentials, or API keys), rather than a 404.", envLike),
	signature("/nginx.conf", CodeNginxConf, "nginx.conf exposed", "The nginx.conf path returned content resembling an nginx configuration file, exposing internal routing and backend details.", nginxLike),
	signature("/docker-compose.yml", CodeDockerCompose, "docker-compose.yml exposed", "The docker-compose.yml path returned content resembling a Compose file, exposing service topology and possibly embedded secrets.", composeLike),
	signature("/web.config", CodeWebConfig, "web.config exposed", "The web.config path returned content resembling an IIS configuration file.", webLike),
	signature("/.git/config", CodeGitConfig, ".git/config exposed", "The .git/config path returned content resembling a Git config file, indicating an exposed .git directory that may allow full source reconstruction.", gitLike),
	signature("/.DS_Store", CodeDSStore, ".DS_Store exposed", "The .DS_Store file lists the names of the files of its directory, including ones nothing links to.", dsStoreLike),
}, backups(".env.bak", ".env~", "config.php.bak", "config.php~", "index.php.bak", "web.config.bak", "nginx.conf.bak")...)

func backups(names ...string) []probebase.PathSignature {
	sigs := make([]probebase.PathSignature, len(names))
	for i, name := range names {
		sigs[i] = signature("/"+name, CodeBackupFile, "Backup file "+name+" exposed", "A backup or temporary copy of "+name+" is served as a plain file, disclosing source code or configuration the original path may protect.", backupLike)
	}
	return sigs
}

var Check = checkdef.NewCheck(Def, func(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	sctx := scanctx.TargetContext(target)
	observations, err := probebase.ProbePaths(ctx, sctx, target.URL, Signatures)
	return harnessx.Result{Observations: observations, Err: err}, nil
})
