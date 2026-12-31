<div align="center">

<img src="https://www.cerberauth.com/logos/proxyaudit.png" height="150" alt="proxyaudit logo">

# proxyaudit

**A reverse proxy / API gateway security scanner — TLS, HTTP security headers, header trust boundaries, and exposed management interfaces.**

[![Join Discord](https://img.shields.io/discord/1242773130137833493?label=Discord&style=for-the-badge)](https://www.cerberauth.com/community)
[![Build](https://img.shields.io/github/actions/workflow/status/cerberauth/proxyaudit/ci.yml?branch=main&label=build&style=for-the-badge)](https://github.com/cerberauth/proxyaudit/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/cerberauth/proxyaudit?sort=semver&style=for-the-badge)](https://github.com/cerberauth/proxyaudit/releases)
[![Coverage](https://img.shields.io/codecov/c/gh/cerberauth/proxyaudit?style=for-the-badge)](https://codecov.io/gh/cerberauth/proxyaudit)
[![GoDoc](https://img.shields.io/badge/godoc-reference-5272B4.svg?style=for-the-badge)](https://godoc.org/github.com/cerberauth/proxyaudit)
[![Stars](https://img.shields.io/github/stars/cerberauth/proxyaudit?style=for-the-badge)](https://github.com/cerberauth/proxyaudit)
[![License](https://img.shields.io/github/license/cerberauth/proxyaudit?style=for-the-badge)](https://github.com/cerberauth/proxyaudit/blob/main/LICENSE)

</div>

`proxyaudit` dynamically tests whether a reverse proxy or API gateway is
securely configured: TLS/transport, HTTP security headers, client-IP/header
trust boundaries, and information disclosure via exposed management
interfaces. Its check engine (`proxy/`) is built on
[`harnessx`](https://github.com/cerberauth/harnessx), the same check
orchestration library used by [VulnAPI](https://github.com/cerberauth/vulnapi)
and [jwtop](https://github.com/cerberauth/jwtop) — part of the
[CerberAuth](https://cerberauth.com) DAST portfolio.

📖 Documentation: [www.cerberauth.com/docs/proxyaudit/](https://www.cerberauth.com/docs/proxyaudit/)

## Install

<table>
<tr><td>

**go install**

```sh
go install github.com/cerberauth/proxyaudit@latest
```

</td><td>

**Homebrew**

```sh
brew install cerberauth/tap/proxyaudit
```

</td><td>

**Docker**

```sh
docker run --rm ghcr.io/cerberauth/proxyaudit scan <url>
```

</td></tr>
</table>

See the [installation guide](https://www.cerberauth.com/docs/proxyaudit/installation/)
for more options (Scoop, apt/yum/apk, Arch, Snap, winget, Chocolatey).

## Usage

```sh
proxyaudit scan https://proxy.example.com
```

```
Flags:
      --aggressive                     Enable Agg-tier checks that plant content in a shared cache (cache poisoning, cache deception) or change state
      --engine string                  Hint the fronting proxy engine: nginx, traefik, envoy, caddy, or haproxy (optional, overrides auto-detection)
      --format string                  terminal display format (default "terminal")
      --no-color                       disable ANSI colors in terminal output
      --output string                  file path to additionally write the report to
      --output-format string           format for --output (default "json")
      --quiet                          suppress terminal display of the report
      --report-url string              HTTP endpoint to POST the report to
      --report-header stringToString   additional HTTP headers for the report transport (key=value)
      --report-format string           format for --report-url (default "json")
      --show-all-findings              show every finding on stdout, not just vulnerable ones
      --min-confidence string          tentative | firm | confirmed (default "firm")
```

Exit codes: `0` no findings (informational observations aside), `1` findings present, `2` runtime/connection
error — standard for CI usage. See the [GitHub Actions guide](https://www.cerberauth.com/docs/proxyaudit/github-actions/)
for CI examples.

Each finding carries a `confidence`: `confirmed` (verified against a control request, or a plain fact of the
response or configuration), `firm` (strong signal, not verified) or `tentative` (heuristic, or a legitimate
server could answer the same). `--min-confidence` is `firm` by default: `tentative` findings do not change the
exit code and are left out of the terminal view, which says how many. `--output` and `--report-url` always get
every finding.

A finding resting on a comparison has its decisive request sent a second time, so a transient response is not
reported; when it cannot be repeated, it is at most `firm`. Findings carry the request and response proving them,
and the one they were compared to, as evidence, with credential headers masked. Response bodies which would put an
exposed file, a secret or an internal host's answer into the report are withheld.

CSP, frame protection, Referrer-Policy and Permissions-Policy are only acted on
by browsers, so their observations are informational when the response is not
HTML. A missing `frame-ancestors` directive and a cookie without expiration are
always informational. Informational observations are reported but do not change
the exit code.

Every check is non-destructive and read-only by default (single or few
requests, no brute-forcing or state mutation). The two `--aggressive`
caching checks are the exception — they deliberately plant content in a
shared cache to confirm cache poisoning/deception, and are skipped unless
`--aggressive` is set. Use only against systems you own or have explicit
written permission to test.

### CORS probes

`proxyaudit` reports an arbitrary origin reflected or a wildcard, with and
without credentials, an accepted `null` origin, allow-lists matching on a
suffix or a prefix, and preflights cached too long. It sends at most 5 requests
per URL: an arbitrary origin, `null`, `evil-<host>`, `<host>.evil.example` and
one preflight. A target without a path is probed on `/`, `/api`,
`/api/account`, `/api/user` and `/me` (25 requests), any other URL on itself
only.

### Offline catalog

Browse the checks `scan` runs and the findings they report (severity, CVSS 4.0
vector, CWE, CAPEC, OWASP, implications, dependencies) without network access.
On a terminal it opens an interactive browser (`tab` switches tabs, `/`
filters, `1`-`9` follow links, `b` goes back).

```sh
proxyaudit catalog
proxyaudit catalog findings --tag tls
proxyaudit catalog checks --min-cvss 7 --json
proxyaudit catalog show missing-hsts
proxyaudit catalog show headers.csp   # the "proxy." prefix is optional
```

## Checks (v0.1)

See the [checks reference](https://www.cerberauth.com/docs/proxyaudit/vulnerabilities/)
for the full list with CWE/OWASP mapping and remediation.

- **TLS/Transport**: protocol version, cipher strength/forward secrecy,
  certificate chain/expiry/hostname/OCSP stapling, Heartbleed, DROWN, ROBOT,
  HTTP→HTTPS redirect, HSTS.
- **HTTP Security Headers**: CSP, X-Frame-Options/frame-ancestors,
  X-Content-Type-Options, Referrer-Policy, Permissions-Policy (missing and
  weak values: CSP `unsafe-inline`, referrer policies sending the full URL,
  short HSTS `max-age`), Server/X-Powered-By banner disclosure, cookie
  attributes (`Secure`, `HttpOnly`, `SameSite`, `SameSite=None`, expiration),
  CORS misconfiguration
  (reflected/wildcard origin with credentials, null-origin acceptance,
  preflight correctness/cache duration).
- **Client-IP & Header Trust Boundary**: X-Forwarded-For, X-Real-IP,
  True-Client-IP, X-Forwarded-Host reflection, Host header injection,
  virtual-host confusion via a crafted Host header, RFC 7239 `Forwarded` vs.
  legacy header consistency, and IP-based access control bypass via a
  spoofed client-IP header.
- **Information Disclosure & Exposed Management Interfaces**: stack traces,
  framework error pages and backend paths in error responses, exposed proxy
  admin/status interfaces (Traefik, HAProxy, Envoy, nginx, Apache), Spring
  Boot actuator endpoints, directory listing, config, backup and temporary file
  exposure. Paths are probed under the host root and the target's base path
  (`proxyaudit scan https://example.com/api/v1`). A hit must match a content
  signature that a random path next to it doesn't, so catch-all routes and
  single-page apps report nothing. Embedders can probe their own path lists
  with `probebase.ProbePaths`, match their own error responses with
  `verboseerrors.Inspect` or `proxy/errorsignatures`, and have the probes run
  concurrently by giving the client a transport with a `RateLimit() int`
  method.
- **Path & Access Control Bypass**: access control bypassed via path
  normalization (case variation, duplicate/trailing slash, encoded
  traversal, double-encoding, null byte, matrix parameter) or via an
  unexpected HTTP method reaching the same protected path; nginx
  off-by-slash alias traversal (a `location` without a trailing slash
  paired with an `alias` directive).
- **HTTP Method Hygiene**: `TRACE`/`TRACK` echoing the request, and method
  override headers (`X-HTTP-Method-Override`, `X-HTTP-Method`,
  `X-Method-Override`) or the `_method` parameter being honored, including
  whether an override skips authentication (embedded use, with credentials).
  Overrides are sent on `OPTIONS`; `--aggressive` also sends them on `POST`,
  which many frameworks require.
- **Caching Behavior & Web Cache Deception**: authenticated responses
  marked cacheable without an RFC 9111 §3.5 opt-in, undeclared cache-key
  inputs (`Vary` inconsistency), cache poisoning via an unkeyed header
  (`X-Forwarded-Host`, `X-Original-URL`, `Accept-Language`), and web cache
  deception via static-extension/path confusion. Reuses
  [`cache-detective`](https://github.com/cerberauth/cache-detective)'s
  RFC 9111 cacheability analysis and CDN cache-status detection.
- **WAF / Filtering Behavior Validation**: baseline SQLi, XSS, and path
  traversal payloads confirmed blocked rather than passed through,
  encoding-based bypass attempts (double URL-encoding, Unicode
  normalization, case variation), and filtering consistency across
  content types and encodings (form, JSON, multipart, plain text, gzip).

## Embedding the checks

Another scanner built on [`harnessx`](https://github.com/cerberauth/harnessx)
can run proxyaudit's checks in its own engine with `harnessx/embed`. See
[`examples/foreign_engine`](./examples/foreign_engine/main.go).

- `proxy.ChecksTagged` selects the checks to run once per `host:port`
  (`scope:host`) or once per resource URL (`scope:resource`).
- `ScanContext.NewRequest` builds the base request of the probes, so the
  embedder controls method, body, headers and credentials. The transport and
  rate limit come from `ScanContext.HTTPClient`. TLS handshakes, request
  smuggling, SSRF and HTTP/2 probes open their own connections; the factory's
  credentials are never sent by the SSRF, smuggling or plain-HTTP redirect
  probes.
- `ScanContext.Response` reuses a response the embedder already holds instead
  of fetching the target again.
- Every observation carries a stable code in `Metadata["code"]`. Titles may
  change, codes do not.

## Configuration lint

`lint` reads a proxy configuration file and reports misconfigurations without
running or contacting the proxy. It is kept out of `scan`.

```sh
proxyaudit lint /etc/nginx/nginx.conf
proxyaudit lint traefik.yml --format json
proxyaudit lint site.conf --type nginx
```

The type is detected from the file, or set with `--type nginx|traefik|envoy|caddy|haproxy`.
Exit codes are those of `scan`.

- **nginx**: alias traversal (a `location` without a trailing slash whose
  `alias` has one), a `root` serving a system directory, public DNS resolvers,
  `$http_host` sent upstream and open `stub_status` pages. `include` directives
  are followed. When [Gixy-Next](https://github.com/MegaManSec/Gixy-Next) or
  Gixy is installed, its rule set runs too (`--gixy <path>` to choose the
  executable, `--gixy off` to skip it); its low severity advice is informational.
- **Traefik** (YAML or TOML): unauthenticated API, forwarded headers or PROXY
  protocol trusted from any client, credentialed CORS open to any origin,
  unverified upstream certificates, TLS 1.0/1.1.
- **Envoy**: `use_remote_address` disabled, admin interface off loopback,
  TLS 1.0/1.1.
- **Caddy**: `templates`, client headers forwarded as `Host` or
  `X-Forwarded-Host`, `file_server browse`, admin API off loopback, proxies
  trusted from anywhere, unverified upstream certificates, TLS 1.0/1.1.
- **HAProxy**: statistics page or runtime API without protection,
  `option forwardfor if-none`, unverified upstream certificates, deprecated
  TLS versions.

The Traefik, Envoy, Caddy and HAProxy rules are a security baseline in the
spirit of the CIS benchmarks, not a complete one.

## Documentation

Full documentation, including installation options, the CLI reference, the
checks reference, and CI/Docker guides, is at
[cerberauth.com/docs/proxyaudit](https://www.cerberauth.com/docs/proxyaudit).

## Telemetry

The CLI collects anonymous usage data to help improve the tool: which command ran, the names (never the values) of the flags used, how the command exited and how long it took, the CLI version, OS and architecture, and basic resource usage, how often a command was mistyped (never what you typed), whether it crashed (never the crash message), plus a few counts that never contain your input: the `--engine` hint given, the outcome of each check (passed, vulnerable, skipped or error, with the check's name and severity), how long each check took and how many findings each scan reports by severity. Interactive runs also include a random install and session identifier, the shell and terminal emulator you run it in (from a fixed list) and whether its output is piped; runs in CI are fully anonymous. Targets, responses and evidence are never collected. You can opt out of telemetry by passing the `--sqa-opt-out` flag, or by setting `DO_NOT_TRACK=1` (or `ARGVIO_DISABLED=1`).

## Contributing

Issues and pull requests are welcome. Run the test suite with:

```sh
go build ./...
go vet ./...
go test ./...
```

## License

MIT — see [LICENSE](./LICENSE).
