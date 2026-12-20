// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/netip"
	"testing"

	"github.com/siderolabs/talos/pkg/machinery/resources/runtime"
	"github.com/siderolabs/talos/pkg/machinery/resources/siderolink"
)

func TestDecodeAPIServiceConfigSideroLink(t *testing.T) {
	// Synthetic: apid bound to SideroLink in read-only role mode; no node
	// enrolled to a SideroLink endpoint was available. Built with the Talos
	// machinery types, so the YAML is the encoding the API serves.
	r := runtime.NewAPIServiceConfig()
	spec := r.TypedSpec()
	spec.ListenAddress = "[fdae:41e4:649b:9303::1]:50000"
	spec.ReadonlyRoleMode = true
	spec.SideroLinkInterface = "siderolink"
	spec.SideroLinkInterfaceIndex = 7

	s, err := decodeAPIServiceConfig(r)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "ListenAddress", s.ListenAddress, "[fdae:41e4:649b:9303::1]:50000")
	eq(t, "ReadonlyRoleMode", s.ReadonlyRoleMode, true)
	eq(t, "SideroLinkInterface", s.SideroLinkInterface, "siderolink")
}

func TestDecodeAPIServiceConfigDefault(t *testing.T) {
	// Synthetic: apid on all interfaces, the default without SideroLink.
	r := runtime.NewAPIServiceConfig()
	r.TypedSpec().ListenAddress = "[::]:50000"

	s, err := decodeAPIServiceConfig(r)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "ListenAddress", s.ListenAddress, "[::]:50000")
	eq(t, "ReadonlyRoleMode", s.ReadonlyRoleMode, false)
	eq(t, "SideroLinkInterface", s.SideroLinkInterface, "")
}

func TestDecodeSideroLinkStatus(t *testing.T) {
	// Synthetic: a node connected to a SideroLink endpoint over the gRPC
	// tunnel; no enrolled node was available.
	r := siderolink.NewStatus()
	spec := r.TypedSpec()
	spec.Host = "omni.example.com:8090"
	spec.Connected = true
	spec.LinkName = "siderolink"
	spec.GRPCTunnel = true
	spec.NodeAddress = netip.MustParsePrefix("fdae:41e4:649b:9303::2/64")

	s, err := decodeSideroLinkStatus(r)
	if err != nil {
		t.Fatal(err)
	}
	args := sideroLinkArgs(s)
	eq(t, "host", args["host"].Value, "omni.example.com:8090")
	eq(t, "connected", args["connected"].Value, true)
	eq(t, "linkName", args["linkName"].Value, "siderolink")
	eq(t, "nodeAddress", args["nodeAddress"].Value, "fdae:41e4:649b:9303::2/64")
	eq(t, "grpcTunnelEnabled", args["grpcTunnelEnabled"].Value, true)
}

func TestDecodeSideroLinkStatusNoAddress(t *testing.T) {
	// Synthetic: a link that is down before the endpoint assigned an address.
	r := siderolink.NewStatus()
	r.TypedSpec().Host = "omni.example.com:8090"

	s, err := decodeSideroLinkStatus(r)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "Connected", s.Connected, false)
	eq(t, "NodeAddress", s.NodeAddress, "")
	eq(t, "GRPCTunnel", s.GRPCTunnel, false)
}
