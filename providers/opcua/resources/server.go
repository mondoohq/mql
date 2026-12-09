// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"time"

	"github.com/gopcua/opcua/id"
	"github.com/gopcua/opcua/ua"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/opcua/connection"
)

func initOpcuaServer(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	conn := runtime.Connection.(*connection.OpcuaConnection)
	client := conn.Client()

	ctx := context.Background()
	n := client.Node(ua.NewNumericNodeID(0, id.Server))
	ndef, err := fetchNodeInfo(ctx, n)
	if err != nil {
		return nil, nil, err
	}

	// create server resource
	serverNode, err := newMqlOpcuaNodeResource(runtime, ndef)
	if err != nil {
		return nil, nil, err
	}
	args["node"] = llx.ResourceData(serverNode, "opcua.node")

	// server status variable of server
	nodeID := ua.NewNumericNodeID(0, id.Server_ServerStatus)
	v, err := client.Node(nodeID).Value(ctx)
	if err != nil {
		return nil, nil, err
	}
	for k, val := range serverStatusArgs(v) {
		args[k] = val
	}

	return args, nil, nil
}

// serverStatusArgs converts the value of the Server_ServerStatus variable into
// the opcua.server status fields. Every field is null when the variable has no
// value, or when its value isn't a ServerStatusDataType.
func serverStatusArgs(v *ua.Variant) map[string]*llx.RawData {
	res := map[string]*llx.RawData{
		"buildInfo":   llx.NilData,
		"currentTime": llx.NilData,
		"startTime":   llx.NilData,
		"state":       llx.NilData,
	}
	if v == nil {
		return res
	}
	extensionObject, ok := v.Value().(*ua.ExtensionObject)
	if !ok || extensionObject == nil {
		return res
	}
	serverStatus, ok := extensionObject.Value.(*ua.ServerStatusDataType)
	if !ok || serverStatus == nil {
		return res
	}

	if serverStatus.BuildInfo != nil {
		if buildInfo, err := convert.JsonToDict(serverStatus.BuildInfo); err == nil {
			res["buildInfo"] = llx.DictData(buildInfo)
		}
	}
	res["currentTime"] = timeOrNil(serverStatus.CurrentTime)
	res["startTime"] = timeOrNil(serverStatus.StartTime)
	res["state"] = llx.StringData(serverStatus.State.String())
	return res
}

// timeOrNil returns null for the zero time, which OPC UA uses for an unset
// DateTime.
func timeOrNil(t time.Time) *llx.RawData {
	if t.IsZero() {
		return llx.NilData
	}
	return llx.TimeData(t)
}

func (o *mqlOpcuaServer) id() (string, error) {
	if o.Node.Error != nil {
		return "", o.Node.Error
	}
	node := o.Node.Data
	return "opcua.server/" + node.Id.Data, nil
}
