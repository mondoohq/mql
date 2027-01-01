// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vmware/govmomi"
	"github.com/vmware/govmomi/vim25/methods"
	"github.com/vmware/govmomi/vim25/soap"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/vsphere/connection/vsimulator"
)

func TestVSphereTransport(t *testing.T) {
	vs, err := vsimulator.New()
	require.NoError(t, err)
	defer vs.Close()

	port := vs.Server.URL.Port()
	portNum, err := strconv.Atoi(port)
	require.NoError(t, err)

	conn, err := NewVsphereConnection(
		1,
		&inventory.Asset{},
		&inventory.Config{
			Type:     "vsphere",
			Host:     vs.Server.URL.Hostname(),
			Port:     int32(portNum),
			Insecure: true, // allows self-signed certificates
			Credentials: []*vault.Credential{
				{
					Type:   vault.CredentialType_password,
					User:   vsimulator.Username,
					Secret: []byte(vsimulator.Password),
				},
			},
		})
	require.NoError(t, err)

	ver := conn.Client().ServiceContent.About
	assert.Equal(t, "6.5", ver.ApiVersion)
}

// Measured: vcsim in a container announces its lookup service under the
// container's own address, which the host cannot reach, 2026-12-21. Reading the
// SSO policies took more than two minutes. A listener that accepts connections
// and stays silent stands in for that address.
func TestConnectTimeIsLimited(t *testing.T) {
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer silent.Close()

	vs, err := vsimulator.New()
	require.NoError(t, err)
	defer vs.Close()
	u := *vs.Server.URL
	client, err := govmomi.NewClient(t.Context(), &u, true)
	require.NoError(t, err)
	limitConnectTime(client.DefaultTransport(), 100*time.Millisecond, client.Thumbprint)

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	lookupService := client.NewServiceClient("https://"+silent.Addr().String()+"/lookupservice/sdk", "lookup")
	_, err = methods.GetCurrentTime(ctx, lookupService)
	require.Error(t, err)
	assert.NoError(t, ctx.Err(), "the connection attempt gives up on its own")

	// The API itself is still reachable over the same transport.
	client.DefaultTransport().CloseIdleConnections()
	_, err = methods.GetCurrentTime(ctx, client)
	assert.NoError(t, err)
}

func TestVSphereTransportVerifiesCertificate(t *testing.T) {
	vs, err := vsimulator.New()
	require.NoError(t, err)
	defer vs.Close()

	portNum, err := strconv.Atoi(vs.Server.URL.Port())
	require.NoError(t, err)

	// The simulator serves a self-signed certificate, so the default
	// (Insecure unset) must refuse it.
	_, err = NewVsphereConnection(
		1,
		&inventory.Asset{},
		&inventory.Config{
			Type: "vsphere",
			Host: vs.Server.URL.Hostname(),
			Port: int32(portNum),
			Credentials: []*vault.Credential{
				{
					Type:   vault.CredentialType_password,
					User:   vsimulator.Username,
					Secret: []byte(vsimulator.Password),
				},
			},
		})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "certificate")
	assert.Contains(t, err.Error(), "--insecure")
}

// An SSO service on another host is accepted by the thumbprint the lookup
// service gave for it, and only by that one.
func TestUntrustedCertificateIsAcceptedByItsThumbprint(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()

	dial := func(thumbprint string) error {
		transport := &http.Transport{TLSClientConfig: &tls.Config{}}
		limitConnectTime(transport, 5*time.Second, func(string) string { return thumbprint })
		conn, err := transport.DialTLSContext(context.Background(), "tcp", srv.Listener.Addr().String())
		if err == nil {
			conn.Close()
		}
		return err
	}
	assert.NoError(t, dial(soap.ThumbprintSHA1(srv.Certificate())))
	assert.NoError(t, dial(soap.ThumbprintSHA256(srv.Certificate())))
	assert.ErrorContains(t, dial("00:11"), "thumbprint")
	assert.ErrorContains(t, dial(""), "certificate")
}
