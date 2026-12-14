// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"github.com/weaviate/weaviate-go-client/v5/weaviate"
	"github.com/weaviate/weaviate-go-client/v5/weaviate/misc"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/weaviate/connection"
	"go.mondoo.com/mql/types"
)

// initWeaviateInstance fetches the server's metadata, OIDC configuration, and
// access-control mode once and populates the instance's scalar fields.
func initWeaviateInstance(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 3 {
		return args, nil, nil
	}

	conn := weaviateConnection(runtime)
	client, err := conn.Client()
	if err != nil {
		return nil, nil, err
	}
	ctx := weaviateContext()

	meta, err := client.Misc().MetaGetter().Do(ctx)
	if err != nil {
		return nil, nil, err
	}

	oidc, err := openIDConfiguration(ctx, client)
	if err != nil {
		return nil, nil, err
	}
	var oidcIssuer, oidcClientID *string
	if oidc != nil {
		oidcIssuer = nonEmpty(oidc.Href)
		oidcClientID = nonEmpty(oidc.ClientID)
	}

	rbacEnabled, err := probeRBAC(ctx, conn)
	if err != nil {
		return nil, nil, err
	}

	args["__id"] = llx.StringData(conn.ServerID())
	args["version"] = llx.StringData(meta.Version)
	args["hostname"] = llx.StringData(meta.Hostname)
	args["modules"] = llx.ArrayData(moduleNames(meta.Modules), types.String)
	anonymous, err := conn.AnonymousAccessEnabled()
	if err != nil {
		return nil, nil, err
	}
	args["anonymousAccessEnabled"] = llx.BoolData(anonymous)
	args["oidcEnabled"] = llx.BoolData(oidc != nil)
	args["oidcIssuer"] = llx.StringDataPtr(oidcIssuer)
	args["oidcClientId"] = llx.StringDataPtr(oidcClientID)
	args["rbacEnabled"] = llx.BoolData(rbacEnabled)
	return args, nil, nil
}

// openIDConfiguration reads the server's OpenID Connect configuration. The
// client answers a 404, the reply of a server without OIDC, with no
// configuration and no error, so a nil configuration means OIDC is off. Any
// other failure is returned: a server error or timeout says nothing about
// whether OIDC is configured. Without structured errors a refusal reads as
// OIDC being off, as it did in v13.
func openIDConfiguration(ctx context.Context, client *weaviate.Client) (*misc.OpenIDConfiguration, error) {
	oidc, err := client.Misc().OpenIDConfigurationGetter().Do(ctx)
	if err != nil {
		if !plugin.StructuredErrors() && isForbidden(err) {
			return nil, nil
		}
		return nil, classifyError(err)
	}
	return oidc, nil
}

// rbacProbeRole is a role every server with role-based access control
// defines; a server without it defines none.
const rbacProbeRole = "viewer"

// probeRBAC reports whether the server enforces role-based access control.
// The role list cannot answer this alone: a server without RBAC answers it with
// an empty list, and so does a server with RBAC to a caller who may read no
// role. A non-empty list proves RBAC is on. Otherwise the predefined viewer role
// decides: the server returns it when RBAC is on, answers 404 when it is off,
// and refuses (401/403) a caller who may not read roles, which only a server
// that checks permissions does. Any other failure is returned, since a server
// error or timeout says nothing about whether RBAC is on.
func probeRBAC(ctx context.Context, conn *connection.WeaviateConnection) (bool, error) {
	if roles, err := conn.Roles(); err == nil && len(roles) > 0 {
		return true, nil
	}
	_, err := conn.Role(ctx, rbacProbeRole)
	switch {
	case err == nil, isForbidden(err):
		return true, nil
	case isNotFound(err):
		return false, nil
	}
	return false, err
}

func (r *mqlWeaviateInstance) collections() ([]any, error) {
	conn := weaviateConnection(r.MqlRuntime)
	client, err := conn.Client()
	if err != nil {
		return nil, err
	}
	schema, err := client.Schema().Getter().Do(weaviateContext())
	if err != nil {
		if !plugin.StructuredErrors() && isForbidden(err) {
			return []any{}, nil
		}
		return nil, classifyError(err, "read_collections")
	}

	serverID := r.__id
	list := []any{}
	for _, class := range schema.Classes {
		if class == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "weaviate.collection", collectionArgs(serverID, class))
		if err != nil {
			return nil, err
		}
		list = append(list, res)
	}
	return list, nil
}

func (r *mqlWeaviateInstance) nodes() ([]any, error) {
	conn := weaviateConnection(r.MqlRuntime)
	client, err := conn.Client()
	if err != nil {
		return nil, err
	}
	resp, err := client.Cluster().NodesStatusGetter().WithOutput("verbose").Do(weaviateContext())
	if err != nil {
		if !plugin.StructuredErrors() && isForbidden(err) {
			return []any{}, nil
		}
		return nil, classifyError(err, "read_nodes")
	}

	serverID := r.__id
	list := []any{}
	for _, n := range resp.Nodes {
		if n == nil {
			continue
		}
		status := ""
		if n.Status != nil {
			status = *n.Status
		}
		shardCount := int64(0)
		objectCount := int64(0)
		if n.Stats != nil {
			shardCount = n.Stats.ShardCount
			objectCount = n.Stats.ObjectCount
		}
		res, err := CreateResource(r.MqlRuntime, "weaviate.node", map[string]*llx.RawData{
			"__id":        llx.StringData(nodeResourceID(serverID, n.Name)),
			"name":        llx.StringData(n.Name),
			"status":      llx.StringData(status),
			"version":     llx.StringData(n.Version),
			"gitHash":     llx.StringData(n.GitHash),
			"shardCount":  llx.IntData(shardCount),
			"objectCount": llx.IntData(objectCount),
			// The server omits the mode when it reports none.
			"operationalMode": llx.StringDataPtr(nonEmpty(n.OperationalMode)),
		})
		if err != nil {
			return nil, err
		}
		list = append(list, res)
	}
	return list, nil
}
