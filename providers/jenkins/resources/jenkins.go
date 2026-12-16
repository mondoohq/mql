// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/jenkins/connection"
)

// initJenkins fills the controller's static fields from the connection. They
// are plain fields in jenkins.lr, so the runtime reads them from the creation
// arguments and never calls an accessor: without this they would all be unset.
func initJenkins(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 1 {
		return args, nil, nil
	}
	conn := runtime.Connection.(*connection.JenkinsConnection)
	client := conn.Client()

	args["__id"] = llx.StringData(conn.BaseUrl())
	args["url"] = llx.StringData(conn.BaseUrl())
	// The core version comes from the X-Jenkins response header of the
	// connection's first request.
	args["version"] = llx.StringData(client.Version)
	// mode (NORMAL or EXCLUSIVE) and quietingDown come from the root API
	// response read when the connection was set up.
	args["mode"] = llx.StringData(client.Raw.Mode)
	args["quietingDown"] = llx.BoolData(client.Raw.QuietingDown)
	return args, nil, nil
}

// conn returns the Jenkins connection backing this runtime.
func (r *mqlJenkins) conn() *connection.JenkinsConnection {
	return r.MqlRuntime.Connection.(*connection.JenkinsConnection)
}
