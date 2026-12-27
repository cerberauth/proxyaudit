package probebase

import "strings"

// CSPPolicy is one Content-Security-Policy, mapping each directive name to
// its source list.
type CSPPolicy map[string][]string

// ParseCSP parses every policy of the Content-Security-Policy header lines. A
// line holds one policy per comma; directives are separated by ";" and their
// sources by whitespace. A repeated directive is ignored, as browsers do.
func ParseCSP(values []string) []CSPPolicy {
	var policies []CSPPolicy
	for _, value := range values {
		for _, serialized := range strings.Split(value, ",") {
			policy := CSPPolicy{}
			for _, directive := range strings.Split(serialized, ";") {
				fields := strings.Fields(directive)
				if len(fields) == 0 {
					continue
				}
				name := strings.ToLower(fields[0])
				if _, ok := policy[name]; !ok {
					policy[name] = fields[1:]
				}
			}
			if len(policy) > 0 {
				policies = append(policies, policy)
			}
		}
	}
	return policies
}

// Effective returns the sources of the first of directives p sets, following
// a fallback chain such as script-src, default-src.
func (p CSPPolicy) Effective(directives ...string) ([]string, bool) {
	for _, directive := range directives {
		if sources, ok := p[directive]; ok {
			return sources, true
		}
	}
	return nil, false
}
