package probebase_test

import (
	"net/http"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"

	"github.com/cerberauth/proxyaudit/proxy/probebase"
)

func TestWithContentType(t *testing.T) {
	header := http.Header{"Content-Type": {"application/xhtml+xml"}}
	observations := probebase.WithContentType(header, true, harnessx.Observation{}, harnessx.Observation{Metadata: map[string]string{"a": "b"}})
	for _, o := range observations {
		assert.False(t, o.Informational)
		assert.Equal(t, "application/xhtml+xml", o.Metadata[probebase.MetadataContentType])
	}
	assert.Equal(t, "b", observations[1].Metadata["a"])
}
