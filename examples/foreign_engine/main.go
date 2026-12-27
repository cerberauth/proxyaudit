// Command foreign_engine runs proxyaudit's per-resource checks inside another
// scanner's engine, against that scanner's own resources and with its own
// authenticated requests.
//
//	go run ./examples/foreign_engine https://api.example.com/orders "$TOKEN"
package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/embed"

	"github.com/cerberauth/proxyaudit/proxy"
	"github.com/cerberauth/proxyaudit/proxy/scanctx"
)

// operation is a resource of the host scanner.
type operation struct {
	URL    string
	Method string
	Body   string
}

// discoverID is the host check listing the operations.
const discoverID harnessx.CheckID = "api.discover"

// requestFactory sends a probe as the operation would be called: proxyaudit
// asks for a GET when it means "the resource's own request".
func requestFactory(op operation, token string) scanctx.RequestFactory {
	return func(ctx context.Context, method, url string) (*http.Request, error) {
		var body io.Reader
		if method == http.MethodGet {
			method = op.Method
			if op.Body != "" {
				body = strings.NewReader(op.Body)
			}
		}
		req, err := http.NewRequestWithContext(ctx, method, url, body)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		return req, nil
	}
}

// scan runs the checks tagged scope:resource once per operation. Checks tagged
// scope:host would be run once per host:port instead.
func scan(ctx context.Context, client *http.Client, operations []operation, token string) (harnessx.ScanSummary, error) {
	discover := harnessx.Check{
		ID:       discoverID,
		Name:     "Discover operations",
		Internal: true,
		Run: func(context.Context, harnessx.Target, harnessx.ResultStore) (harnessx.Result, error) {
			resources := make([]harnessx.Resource, len(operations))
			for i, op := range operations {
				resources[i] = harnessx.Resource{ID: op.Method + " " + op.URL, URL: op.URL, Method: op.Method, Data: op}
			}
			return harnessx.Result{Resources: resources}, nil
		},
	}

	checks, err := embed.Checks(proxy.ChecksTagged(proxy.TagScopeResource), embed.Options{
		Scope:     harnessx.ScopePerResource,
		DependsOn: []harnessx.CheckID{discoverID},
		Context: func(_ context.Context, _ harnessx.Target, res *harnessx.Resource) (any, error) {
			op, ok := res.Data.(operation)
			if !ok {
				return nil, fmt.Errorf("unexpected resource %q", res.ID)
			}
			return &scanctx.ScanContext{HTTPClient: client, NewRequest: requestFactory(op, token)}, nil
		},
	})
	if err != nil {
		return harnessx.ScanSummary{}, err
	}

	engine := harnessx.New(harnessx.WithChecks(append([]harnessx.Check{discover}, checks...)...))
	return engine.Run(ctx, harnessx.Target{})
}

func main() {
	if len(os.Args) != 3 {
		log.Fatal("usage: foreign_engine <url> <token>")
	}
	operations := []operation{{URL: os.Args[1], Method: http.MethodGet}}
	summary, err := scan(context.Background(), http.DefaultClient, operations, os.Args[2])
	if err != nil {
		log.Fatal(err)
	}
	for _, o := range summary.Observations {
		fmt.Printf("%s: %s\n", o.CheckID, o.Title)
	}
}
