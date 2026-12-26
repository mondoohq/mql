// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package tokenauth

import (
	"net/http"
	"time"
)

// localEndpointClient returns the client for the token endpoints that a cloud
// serves to a workload on the workload's own host or network, such as the GCP
// metadata server. These endpoints are not reachable through a proxy, so the
// client always connects directly and ignores HTTP_PROXY.
func localEndpointClient(timeout time.Duration) *http.Client {
	transport := &http.Transport{}
	if def, ok := http.DefaultTransport.(*http.Transport); ok {
		transport = def.Clone()
	}
	transport.Proxy = nil
	// A client is made for one token request, so nothing reuses its connection.
	transport.DisableKeepAlives = true
	return &http.Client{Timeout: timeout, Transport: transport}
}
