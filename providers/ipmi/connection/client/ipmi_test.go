// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package client

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	ipmiTransport "github.com/vmware/goipmi"
)

// answer makes the simulator behind client reply to an application command
// with the given bytes, completion code first.
func answer(sim *ipmiTransport.Simulator, cmd ipmiTransport.Command, response ...byte) {
	sim.SetHandler(ipmiTransport.NetworkFunctionApp, cmd, func(*ipmiTransport.Message) ipmiTransport.Response {
		return simResponse(response)
	})
}

// Measured: OpenIPMI simulator 1.0.13 (vaporio/ipmi-simulator), 2026-12-21.
// The bytes are what `ipmitool raw` printed for each command.
func TestDeviceID(t *testing.T) {
	want := &DeviceID{
		DeviceID:         0,
		DeviceRevision:   3,
		DeviceAvailable:  true,
		FirmwareRevision: "9.08",
		IpmiVersion:      "2.0",
		ManufacturerID:   4753,
		ManufacturerName: "Unknown",
		ProductID:        3842,
		ProductName:      "Unknown",
		AdditionalDeviceSupport: AdditionalDeviceSupport{
			SensorDevice:        true,
			SDRRepositoryDevice: true,
			SELDevice:           true,
			FRUInventoryDevice:  true,
			IPMBEventReceiver:   true,
			ChassisDevice:       true,
		},
	}
	measured := []byte{0x00, 0x00, 0x03, 0x09, 0x08, 0x02, 0x9f, 0x91, 0x12, 0x00, 0x02, 0x0f, 0x00, 0x00, 0x00, 0x00}

	client, sim := newSimClientAndServer(t)
	answer(sim, ipmiTransport.CommandGetDeviceID, measured...)
	id, err := client.DeviceID()
	require.NoError(t, err)
	assert.Equal(t, want, id)

	// Synthetic: the auxiliary firmware revision is optional (IPMI 2.0 §20.1),
	// so a controller may end the response four bytes earlier.
	answer(sim, ipmiTransport.CommandGetDeviceID, measured[:12]...)
	id, err = client.DeviceID()
	require.NoError(t, err)
	assert.Equal(t, want, id)

	// Synthetic: a response cut off inside the mandatory fields.
	answer(sim, ipmiTransport.CommandGetDeviceID, measured[:11]...)
	_, err = client.DeviceID()
	assert.ErrorContains(t, err, "short device ID response")
}

func TestDeviceGUID(t *testing.T) {
	client, sim := newSimClientAndServer(t)

	// Measured: OpenIPMI simulator 1.0.13, 2026-12-21 (`ipmitool raw 0x06 0x37`).
	answer(sim, CommandGetUUID, 0x00,
		0xa1, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xa1, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef)
	guid, err := client.DeviceGUID()
	require.NoError(t, err)
	assert.Equal(t, "A123456789ABCDEFA123456789ABCDEF", guid.GUID)
	assert.True(t, guid.IsSet())

	// Synthetic: a response that ends before the 16th byte.
	answer(sim, CommandGetUUID, 0x00, 0xa1, 0x23, 0x45, 0x67, 0x89, 0xab)
	_, err = client.DeviceGUID()
	assert.ErrorContains(t, err, "short system GUID response")
}

// Synthetic: GUIDs that were never programmed; no target showed these.
func TestDeviceGUIDIsSet(t *testing.T) {
	assert.False(t, (&DeviceGUID{GUID: "00000000000000000000000000000000"}).IsSet())
	assert.False(t, (&DeviceGUID{GUID: "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"}).IsSet())
	assert.True(t, (&DeviceGUID{GUID: "0000000000000000000000000CC47A01"}).IsSet())
}

// The transport takes whatever packet comes next as the answer to its request,
// so requests that overlap read each other's answers.
func TestSendSerializesRequests(t *testing.T) {
	client := newSimClient(t)

	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			name, err := client.UserName(2)
			assert.NoError(t, err)
			assert.Equal(t, "admin", name)
		})
		wg.Go(func() {
			wd, err := client.Watchdog()
			if assert.NoError(t, err) {
				assert.Equal(t, "sms-os", wd.TimerUse)
			}
		})
	}
	wg.Wait()
}

// A controller that answers after the client gave up must not have its answer
// read as the reply to the next request. This waits out the five second timeout
// of the transport.
func TestSendRecoversFromALateAnswer(t *testing.T) {
	client, sim := newSimClientAndServer(t)

	var calls atomic.Int32
	sim.SetHandler(ipmiTransport.NetworkFunctionApp, ipmiTransport.CommandGetUserName, func(*ipmiTransport.Message) ipmiTransport.Response {
		if calls.Add(1) == 1 {
			time.Sleep(5500 * time.Millisecond)
			return simResponse(append([]byte{simCompleted}, "late"...))
		}
		return simResponse(append([]byte{simCompleted}, "admin"...))
	})

	name, err := client.UserName(2)
	require.NoError(t, err)
	assert.Equal(t, "admin", name)

	wd, err := client.Watchdog()
	require.NoError(t, err)
	assert.Equal(t, "sms-os", wd.TimerUse)
}
