// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/oracle/oci-go-sdk/v65/common"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every accessor, of any connection, must send its requests through the one
// shared transport: a client that keeps its own opens its own connections, and
// its requests are missing from the debug log.
func TestEveryClientUsesTheSharedTransport(t *testing.T) {
	conn := testConnection(t)

	clients := map[string]any{}
	for name, accessor := range regionalAccessors {
		client, err := accessor(conn, regionA)
		require.NoError(t, err, name)
		clients[name] = client
	}
	identityClient, err := conn.IdentityClient()
	require.NoError(t, err)
	clients["IdentityClient"] = &identityClient
	clients["IdentityDomainsClient"], err = conn.IdentityDomainsClient("https://idcs-aaaa.identity.oraclecloud.com")
	require.NoError(t, err)
	clients["KmsManagementClient"], err = conn.KmsManagementClient("https://aaaa-management.kms.us-ashburn-1.oci.oraclecloud.com")
	require.NoError(t, err)
	clients["another connection"], err = testConnection(t).ComputeClient(regionA)
	require.NoError(t, err)

	for name, client := range clients {
		base := baseClientOf(client)
		require.NotNil(t, base, name)
		httpClient, ok := base.HTTPClient.(*http.Client)
		require.True(t, ok, name)
		transport := httpClient.Transport
		if retry, ok := transport.(*throttleRetryTransport); ok {
			transport = retry.base
		}
		assert.IsType(t, &apiTraceTransport{}, transport, name)
		assert.Same(t, sharedTransport, transport, name)
	}
}

// Synthetic: ten requests at a time, repeated, as a compartment fan-out sends
// them. The connections of the first round have to serve the later ones.
func TestTransportKeepsTheConnectionsOfAFanOut(t *testing.T) {
	const parallel = 10
	var opened atomic.Int32
	var round sync.WaitGroup
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// Answer once the whole round is in flight, so that each request of
		// it needs a connection of its own.
		round.Done()
		round.Wait()
		w.WriteHeader(http.StatusOK)
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			opened.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()

	client := &http.Client{Transport: newTransport(&common.OciHTTPTransportWrapper{
		TLSConfigProvider: common.GetTLSConfigTemplateForTransport(),
	})}
	for range 5 {
		round.Add(parallel)
		var wg sync.WaitGroup
		for range parallel {
			wg.Go(func() {
				resp, err := client.Get(srv.URL)
				if !assert.NoError(t, err) {
					return
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			})
		}
		wg.Wait()
	}
	// Keeping two idle connections, as Go does by default, opens about eight
	// more in every round after the first. A connection can still be on its way
	// back to the pool when the next round starts, hence some leeway.
	assert.Less(t, opened.Load(), int32(2*parallel))
}

// Synthetic: the log line has what a scan needs to count its requests, and
// leaves out the query.
func TestAPITraceTransport(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	var buf bytes.Buffer
	previous := log.Logger
	log.Logger = zerolog.New(&buf).Level(zerolog.DebugLevel)
	defer func() { log.Logger = previous }()

	client := &http.Client{Transport: &apiTraceTransport{base: http.DefaultTransport}}
	resp, err := client.Get(srv.URL + "/20160918/instances?compartmentId=secret")
	require.NoError(t, err)
	resp.Body.Close()

	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	assert.Contains(t, buf.String(), `"message":"oci api call"`)
	assert.Contains(t, buf.String(), `/20160918/instances"`)
	assert.Contains(t, buf.String(), `"status":404`)
	assert.NotContains(t, buf.String(), "secret")
}
