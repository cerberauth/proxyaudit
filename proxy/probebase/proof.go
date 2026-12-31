package probebase

import (
	"net/http"

	"github.com/cerberauth/harnessx"
)

// withheldBody replaces a body which would put what a check found, a file or a
// secret, into the report.
const withheldBody = "(response body withheld)"

// Record returns the exchange of req and the response it got, the Host header
// included when the probe overrode it.
func Record(req *http.Request, status int, header http.Header, body []byte) *harnessx.Exchange {
	exchange := harnessx.NewExchange(req, status, header, body)
	if exchange != nil && req.Host != "" && req.Host != req.URL.Host {
		if exchange.RequestHeader == nil {
			exchange.RequestHeader = http.Header{}
		}
		exchange.RequestHeader.Set("Host", req.Host)
	}
	return exchange
}

// HeadersOnly returns a copy of exchange without its response body, for a
// verdict resting on the status and headers.
func HeadersOnly(exchange *harnessx.Exchange) *harnessx.Exchange {
	if exchange == nil {
		return nil
	}
	out := *exchange
	out.ResponseBody = nil
	return &out
}

// Withheld returns a copy of exchange with its response body withheld.
func Withheld(exchange *harnessx.Exchange) *harnessx.Exchange {
	out := HeadersOnly(exchange)
	if out != nil && len(exchange.ResponseBody) > 0 {
		out.ResponseBody = []byte(withheldBody)
	}
	return out
}

// Proven sets the fetch as the proof of the observations which have none.
func (f *FetchResult) Proven(observations []harnessx.Observation) []harnessx.Observation {
	for i := range observations {
		if observations[i].Exchange == nil {
			observations[i].Exchange = HeadersOnly(f.Exchange)
		}
	}
	return observations
}
