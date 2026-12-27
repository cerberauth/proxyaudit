package probebase

import (
	"mime"
	"net/http"

	"github.com/cerberauth/harnessx"
)

// MetadataContentType is the observation metadata key holding the content
// type of the response it was made on.
const MetadataContentType = "content_type"

// IsHTML reports whether header describes a document a browser renders.
func IsHTML(header http.Header) bool {
	mediaType, _, err := mime.ParseMediaType(header.Get("Content-Type"))
	return err == nil && (mediaType == "text/html" || mediaType == "application/xhtml+xml")
}

// WithContentType records the response content type on every observation.
// browserOnly marks the headers only a browser acts on: their observations
// are informational when the response is not HTML.
func WithContentType(header http.Header, browserOnly bool, observations ...harnessx.Observation) []harnessx.Observation {
	for i := range observations {
		if observations[i].Metadata == nil {
			observations[i].Metadata = map[string]string{}
		}
		observations[i].Metadata[MetadataContentType] = header.Get("Content-Type")
		if browserOnly && !IsHTML(header) {
			observations[i].Informational = true
		}
	}
	return observations
}
