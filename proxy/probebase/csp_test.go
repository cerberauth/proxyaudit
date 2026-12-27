package probebase_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/cerberauth/proxyaudit/proxy/probebase"
)

func TestParseCSP(t *testing.T) {
	policies := probebase.ParseCSP([]string{"Default-Src 'self' ; script-src a b; script-src c;", "img-src *, ;"})
	assert.Equal(t, []probebase.CSPPolicy{
		{"default-src": {"'self'"}, "script-src": {"a", "b"}},
		{"img-src": {"*"}},
	}, policies)

	sources, ok := policies[0].Effective("style-src", "default-src")
	assert.True(t, ok)
	assert.Equal(t, []string{"'self'"}, sources)

	_, ok = policies[1].Effective("style-src", "default-src")
	assert.False(t, ok)
}
