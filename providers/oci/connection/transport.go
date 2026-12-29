// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"crypto/tls"
	"net/http"
	"net/http/httptrace"
	"reflect"
	"sync"
	"time"

	"github.com/oracle/oci-go-sdk/v65/common"
	"github.com/rs/zerolog/log"
)

// maxIdleConnsPerHost is how many idle connections are kept per OCI host. Go's
// default is 2, so a lister that sends ten requests at a time to one regional
// endpoint closed eight connections after each round and opened them again for
// the next one. Several listers of one service can run at once, hence more than
// the ten of a single one (ociScope.concurrency).
const maxIdleConnsPerHost = 32

// sharedTransport carries the requests of every OCI client in this process, so
// that connections are reused across services on one host and across the
// connections of the scanned assets. It holds no credentials: each client signs
// its own requests before they get here.
var (
	sharedTransport     http.RoundTripper
	sharedTransportOnce sync.Once
)

// useSharedTransport points an SDK client at the shared transport. client is a
// pointer to a service client. Its request timeout stays its own.
func useSharedTransport(client any) {
	base := baseClientOf(client)
	if base == nil {
		return
	}
	httpClient, ok := base.HTTPClient.(*http.Client)
	if !ok {
		return
	}
	sharedTransportOnce.Do(func() {
		sharedTransport = newTransport(httpClient.Transport)
	})
	clone := *httpClient
	clone.Transport = sharedTransport
	base.HTTPClient = &clone
}

// baseClientOf returns the BaseClient embedded in the service client that
// client points to, or nil. The SDK has no interface that gives access to it.
func baseClientOf(client any) *common.BaseClient {
	v := reflect.ValueOf(client)
	if v.Kind() != reflect.Pointer || v.Elem().Kind() != reflect.Struct {
		return nil
	}
	field := v.Elem().FieldByName("BaseClient")
	if !field.IsValid() || !field.CanAddr() {
		return nil
	}
	base, _ := field.Addr().Interface().(*common.BaseClient)
	return base
}

// newTransport derives the shared transport from the one the SDK built, which
// carries the TLS settings of OCI_DEFAULT_CERTS_PATH and the client certificate
// variables and reloads them when the files change.
func newTransport(sdk http.RoundTripper) http.RoundTripper {
	if wrapper, ok := sdk.(*common.OciHTTPTransportWrapper); ok {
		wrapper.TransportTemplate = func(tlsConfig *tls.Config) (http.RoundTripper, error) {
			transport, err := common.DefaultTransport(tlsConfig)
			if err != nil {
				return nil, err
			}
			transport.MaxIdleConnsPerHost = maxIdleConnsPerHost
			// The SDK's limit of 100 is for all hosts together, and is meant
			// for a transport with a single one.
			transport.MaxIdleConns = 0
			return transport, nil
		}
	}
	return &apiTraceTransport{base: sdk}
}

// apiTraceTransport logs every OCI API request with its method, URL, status
// and duration at debug level.
type apiTraceTransport struct {
	base http.RoundTripper
}

func (t *apiTraceTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !log.Debug().Enabled() {
		return t.base.RoundTrip(req)
	}

	start := time.Now()
	reused := false
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused },
	}))
	resp, err := t.base.RoundTrip(req)

	status := 0
	if resp != nil {
		status = resp.StatusCode
	}
	log.Debug().
		Str("method", req.Method).
		// Host and path only, so that no query value ends up in a log.
		Str("url", req.URL.Host+req.URL.Path).
		Int("status", status).
		Bool("reused_connection", reused).
		Dur("duration", time.Since(start)).
		Err(err).
		Msg("oci api call")
	return resp, err
}
