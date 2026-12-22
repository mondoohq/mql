// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"net"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	ipmiTransport "github.com/vmware/goipmi"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/ipmi/connection/client"
)

type rawAnswer []byte

func (r rawAnswer) Code() uint8                    { return r[0] }
func (r rawAnswer) MarshalBinary() ([]byte, error) { return r, nil }

// connectToSimulator connects to a simulated controller that answers Get
// System GUID with the given bytes, completion code first.
func connectToSimulator(t *testing.T, guid []byte) (*IpmiConnection, *ipmiTransport.Simulator) {
	t.Helper()
	sim := ipmiTransport.NewSimulator(net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, sim.Run())
	t.Cleanup(sim.Stop)
	sim.SetHandler(ipmiTransport.NetworkFunctionApp, client.CommandGetUUID, func(*ipmiTransport.Message) ipmiTransport.Response {
		return rawAnswer(guid)
	})

	conf := &inventory.Config{
		Type:        "ipmi",
		Host:        "127.0.0.1",
		Port:        int32(sim.LocalAddr().Port),
		Credentials: []*vault.Credential{vault.NewPasswordCredential("admin", "admin")},
	}
	conn, err := NewIpmiConnection(1, &inventory.Asset{}, conf)
	require.NoError(t, err)
	return conn, sim
}

func TestIdentifier(t *testing.T) {
	const prefix = "//platformid.api.mondoo.app/runtime/ipmi/"

	// Synthetic: two servers whose GUIDs share the first six bytes, as those of
	// one vendor do when the GUID starts with the vendor's name in ASCII.
	first := []byte{0x00, 0x44, 0x45, 0x4c, 0x4c, 0x46, 0x00, 0x10, 0x38, 0x80, 0x52, 0xb4, 0xc0, 0x4f, 0x4e, 0x32, 0x32}
	second := append([]byte{}, first...)
	second[16] = 0x33

	a, _ := connectToSimulator(t, first)
	defer a.Close()
	b, _ := connectToSimulator(t, second)
	defer b.Close()
	idA, err := a.Identifier()
	require.NoError(t, err)
	idB, err := b.Identifier()
	require.NoError(t, err)
	assert.Equal(t, prefix+"deviceid/44454C4C460010388052B4C04F4E3232", idA)
	assert.NotEqual(t, idA, idB)

	// Synthetic: controllers without a usable GUID, which only their address
	// tells apart.
	for name, answer := range map[string][]byte{
		"never programmed": make([]byte, 17),
		"not implemented":  {0xc1},
	} {
		t.Run(name, func(t *testing.T) {
			conn, sim := connectToSimulator(t, answer)
			defer conn.Close()
			id, err := conn.Identifier()
			require.NoError(t, err)
			assert.Equal(t, prefix+"host/"+sim.LocalAddr().String(), id)
		})
	}
}

// A controller holds a handful of sessions, so every scan has to give its own
// back.
func TestCloseEndsTheSession(t *testing.T) {
	conn, sim := connectToSimulator(t, make([]byte, 17))
	var closed atomic.Int32
	sim.SetHandler(ipmiTransport.NetworkFunctionApp, ipmiTransport.CommandCloseSession, func(*ipmiTransport.Message) ipmiTransport.Response {
		closed.Add(1)
		return ipmiTransport.CommandCompleted
	})

	conn.Close()
	assert.Equal(t, int32(1), closed.Load())
}
