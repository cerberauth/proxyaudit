package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_scan_SendsAuthenticatedOperationRequests(t *testing.T) {
	var mu sync.Mutex
	bodies := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		assert.NoError(t, err)
		if r.Method == http.MethodPost && r.Header.Get("Authorization") == "Bearer secret" {
			mu.Lock()
			bodies[r.URL.Path+" "+string(body)]++
			mu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	operations := []operation{
		{URL: srv.URL + "/orders", Method: http.MethodPost, Body: `{"id":1}`},
		{URL: srv.URL + "/users", Method: http.MethodPost, Body: `{"id":2}`},
	}
	summary, err := scan(context.Background(), srv.Client(), operations, "secret")
	require.NoError(t, err)

	assert.Positive(t, bodies[`/orders {"id":1}`])
	assert.Positive(t, bodies[`/users {"id":2}`])

	resources := map[string]bool{}
	for _, r := range summary.Results {
		require.NoError(t, r.Err, r.CheckID)
		if r.CheckID == "proxy.headers.csp" && !r.Skipped {
			resources[r.ResourceID] = true
		}
	}
	assert.Len(t, resources, len(operations))
}
