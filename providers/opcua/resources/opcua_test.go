// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net"
	"strconv"
	"testing"

	"github.com/gopcua/opcua/id"
	"github.com/gopcua/opcua/server"
	"github.com/gopcua/opcua/ua"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/opcua/connection"
)

// Synthetic: a small address space shaped after the reference cases opc-plc
// 2.16.3 serves (--referencecases, seen 2026-12-23): two folders that organize
// each other and a reference to a node that does not exist.
func TestNodesWithCycleAndMissingTarget(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := listener.Addr().(*net.TCPAddr).Port
	require.NoError(t, listener.Close())

	srv := server.New(
		server.EndPoint("127.0.0.1", port),
		server.EnableSecurity("None", ua.MessageSecurityModeNone),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous),
	)
	ns := server.NewNodeNameSpace(srv, "urn:test")
	a := ns.AddNode(server.NewFolderNode(ua.NewStringNodeID(ns.ID(), "a"), "a"))
	b := ns.AddNode(server.NewFolderNode(ua.NewStringNodeID(ns.ID(), "b"), "b"))
	missing := server.NewFolderNode(ua.NewStringNodeID(ns.ID(), "missing"), "missing")
	rootNS, err := srv.Namespace(0)
	require.NoError(t, err)
	rootNS.Node(ua.NewNumericNodeID(0, id.ObjectsFolder)).AddRef(a, id.Organizes, true)
	a.AddRef(b, id.Organizes, true)
	a.AddRef(missing, id.Organizes, true)
	b.AddRef(a, id.Organizes, true)
	require.NoError(t, srv.Start(t.Context()))
	defer srv.Close()

	conf := &inventory.Config{Type: "opcua", Options: map[string]string{
		connection.OptionEndpoint: "opc.tcp://127.0.0.1:" + strconv.Itoa(port),
	}}
	conn, err := connection.NewOpcuaConnection(1, &inventory.Asset{Connections: []*inventory.Config{conf}}, conf)
	require.NoError(t, err)
	defer conn.Close()
	runtime := plugin.NewRuntime(conn, nil, false, CreateResource, NewResource, GetData, SetData, nil)
	root, err := CreateResource(runtime, "opcua", nil)
	require.NoError(t, err)

	nodes, err := root.(*mqlOpcua).nodes()
	require.NoError(t, err)
	count := map[string]int{}
	for _, n := range nodes {
		count[n.(*mqlOpcuaNode).Name.Data]++
	}
	assert.Equal(t, 1, count["a"])
	assert.Equal(t, 1, count["b"])
	assert.Zero(t, count["missing"])
}
