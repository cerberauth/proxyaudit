// Package errorsignatures recognises error responses that disclose internal
// details: stack traces, framework debug or default error pages and backend
// file paths. It has no dependency on the checks, so any scanner can match
// its own responses.
package errorsignatures

import "regexp"

// Kind is what a matched signature discloses.
type Kind string

const (
	StackTrace    Kind = "stack_trace"
	FrameworkPage Kind = "framework_page"
	InternalPath  Kind = "internal_path"
)

// Signature is one recognisable disclosure.
type Signature struct {
	Name    string
	Kind    Kind
	pattern *regexp.Regexp
}

func signature(kind Kind, name, pattern string) Signature {
	return Signature{Name: name, Kind: kind, pattern: regexp.MustCompile(pattern)}
}

var signatures = []Signature{
	signature(StackTrace, "Python traceback", `Traceback \(most recent call last\)`),
	signature(StackTrace, "Go panic", `(?s)panic: .*goroutine \d+ \[`),
	signature(StackTrace, "Java stack trace", `(?m)(^|\\n|\\t)\s*at [\w$.]+\([\w$]+\.(java|kt):\d+\)|[\w$.]+\(\w+\.java:\d+\)|Exception in thread "`),
	signature(StackTrace, "Java exception", `\bjava\.(lang|io|util|sql)\.\w*(Exception|Error)\b|org\.springframework\.[\w.]+Exception`),
	signature(StackTrace, ".NET exception", `\bSystem\.[\w.]*Exception\b|\bat System\.[\w.]+\(`),
	signature(StackTrace, "Node.js stack trace", `at [\w.<>\[\] ]+ \((/|[A-Za-z]:\\|node:)[^)\n]+:\d+:\d+\)`),
	signature(StackTrace, "Ruby backtrace", `\.rb:\d+:in [`+"`"+`']`),
	signature(StackTrace, "PHP error", `(?i)(fatal error|parse error|warning|notice)(</b>)?: .{0,300}? in (<b>)?(/|[A-Za-z]:\\)[^<\n]+\.php(</b>)? on line|PHP Fatal error:|Uncaught \w*(Exception|Error):.*\.php`),
	signature(StackTrace, "Database error", `\bORA-\d{5}\b|SQLSTATE\[\w+\]|You have an error in your SQL syntax`),

	signature(FrameworkPage, "Spring Boot Whitelabel page", `Whitelabel Error Page`),
	signature(FrameworkPage, "Django debug page", `You're seeing this error because you have <code>DEBUG = True</code>|django\.core\.[\w.]+`),
	signature(FrameworkPage, "Werkzeug debugger", `Werkzeug Debugger|The debugger caught an exception in your WSGI application`),
	signature(FrameworkPage, "ASP.NET error page", `Server Error in '.*' Application\.`),
	signature(FrameworkPage, "Rails error page", `<title>Action Controller: Exception caught</title>`),
	signature(FrameworkPage, "Laravel error page", `Whoops, looks like something went wrong|Illuminate\\+[\w\\]+Exception`),
	signature(FrameworkPage, "Tomcat error report", `<title>(Apache Tomcat/[\d.]+ - Error report|HTTP Status \d{3} [–-] [^<]+</title>.*Apache Tomcat)`),

	signature(InternalPath, "Backend file path", `(/home/|/var/www/|/usr/local/)[\w.-]+|[A-Z]:\\+(Users|inetpub)\\+`),
}

// Match returns the first signature of each kind found in body.
func Match(body []byte) []Signature {
	var out []Signature
	found := map[Kind]bool{}
	for _, s := range signatures {
		if !found[s.Kind] && s.pattern.Match(body) {
			found[s.Kind] = true
			out = append(out, s)
		}
	}
	return out
}

// ContainsStackTrace reports whether body holds a stack trace.
func ContainsStackTrace(body []byte) bool {
	for _, s := range Match(body) {
		if s.Kind == StackTrace {
			return true
		}
	}
	return false
}
