// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
	"go.mongodb.org/atlas-sdk/v20250312029/admin"
)

// mqlMongodbatlasStreamWorkspaceInternal carries the project the workspace was
// listed under, which its connection listing is scoped to.
type mqlMongodbatlasStreamWorkspaceInternal struct {
	cacheProjectID string
}

// mqlMongodbatlasStreamConnectionInternal carries what the certificate and
// cluster accessors resolve on demand: the PEM text of the broker and client
// certificates and the cluster reference of a Cluster connection.
type mqlMongodbatlasStreamConnectionInternal struct {
	cacheProjectID        string
	cacheBrokerCertPEM    string
	cacheClientCertPEM    string
	cacheClusterName      string
	cacheClusterProjectID string
}

// streamWorkspaces lists the project's Atlas Stream Processing workspaces.
func (r *mqlMongodbatlas) streamWorkspaces() ([]any, error) {
	pid, err := projectID(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	client := atlasClient(r.MqlRuntime)
	ctx := context.Background()

	out := []any{}
	err = forEachPage(func(page int) (int, error) {
		resp, httpResp, err := client.StreamsAPI.ListStreamWorkspaces(ctx, pid).
			ItemsPerPage(pageSize).PageNum(page).Execute()
		if err != nil {
			return 0, atlasError(httpResp, err)
		}
		results := resp.GetResults()
		for i := range results {
			res, err := newMqlMongodbatlasStreamWorkspace(r.MqlRuntime, pid, results[i])
			if err != nil {
				return 0, err
			}
			out = append(out, res)
		}
		return len(results), nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// streamWorkspaceFields maps a workspace onto the plain fields of
// mongodbatlas.streamWorkspace.
func streamWorkspaceFields(t admin.StreamsTenant) map[string]*llx.RawData {
	var cloudProvider, region *string
	if dpr, ok := t.GetDataProcessRegionOk(); ok {
		cloudProvider = &dpr.CloudProvider
		region = &dpr.Region
	}

	failover := []any{}
	for _, fr := range t.GetFailoverRegions() {
		failover = append(failover, map[string]any{
			"cloudProvider": fr.CloudProvider,
			"region":        fr.Region,
		})
	}

	var tier, maxTier *string
	if cfg, ok := t.GetStreamConfigOk(); ok {
		tier = cfg.Tier
		maxTier = cfg.MaxTierSize
	}

	return map[string]*llx.RawData{
		"id":              llx.StringDataPtr(t.Id),
		"name":            llx.StringDataPtr(t.Name),
		"cloudProvider":   llx.StringDataPtr(cloudProvider),
		"region":          llx.StringDataPtr(region),
		"failoverRegions": llx.ArrayData(failover, types.Dict),
		"hostnames":       llx.ArrayData(strSlice(t.GetHostnames()), types.String),
		"tier":            llx.StringDataPtr(tier),
		"maxTierSize":     llx.StringDataPtr(maxTier),
	}
}

func newMqlMongodbatlasStreamWorkspace(runtime *plugin.Runtime, pid string, t admin.StreamsTenant) (*mqlMongodbatlasStreamWorkspace, error) {
	args := streamWorkspaceFields(t)
	// A workspace name is unique within its project only.
	args["__id"] = llx.StringData("mongodbatlas.streamWorkspace/" + pid + "/" + t.GetName())

	res, err := CreateResource(runtime, "mongodbatlas.streamWorkspace", args)
	if err != nil {
		return nil, err
	}
	ws := res.(*mqlMongodbatlasStreamWorkspace)
	ws.cacheProjectID = pid
	return ws, nil
}

// connections lists the workspace's connection registry.
func (r *mqlMongodbatlasStreamWorkspace) connections() ([]any, error) {
	client := atlasClient(r.MqlRuntime)
	ctx := context.Background()
	pid := r.cacheProjectID
	name := r.Name.Data

	out := []any{}
	err := forEachPage(func(page int) (int, error) {
		resp, httpResp, err := client.StreamsAPI.ListStreamConnections(ctx, pid, name).
			ItemsPerPage(pageSize).PageNum(page).Execute()
		if err != nil {
			return 0, atlasError(httpResp, err)
		}
		results := resp.GetResults()
		for i := range results {
			res, err := newMqlMongodbatlasStreamConnection(r.MqlRuntime, pid, name, results[i])
			if err != nil {
				return 0, err
			}
			out = append(out, res)
		}
		return len(results), nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// streamConnectionFields maps a connection onto the plain fields of
// mongodbatlas.streamConnection. Every value is read from its pointer so a
// setting the API did not report stays null rather than becoming an empty
// string. The write-only credentials (password, client secret, SSL key and its
// password) are never read.
func streamConnectionFields(c admin.StreamsConnection) map[string]*llx.RawData {
	var protocol, mechanism, method, username, accessType *string
	if sec, ok := c.GetSecurityOk(); ok {
		protocol = sec.Protocol
	}
	if auth, ok := c.GetAuthenticationOk(); ok {
		mechanism = auth.Mechanism
		method = auth.Method
		username = auth.Username
	}
	if nw, ok := c.GetNetworkingOk(); ok {
		if access, ok := nw.GetAccessOk(); ok {
			accessType = access.Type
		}
	}

	return map[string]*llx.RawData{
		"id":                      llx.StringDataPtr(c.Id),
		"name":                    llx.StringDataPtr(c.Name),
		"type":                    llx.StringDataPtr(c.Type),
		"state":                   llx.StringDataPtr(c.State),
		"region":                  llx.StringDataPtr(c.Region),
		"errorMessage":            llx.StringDataPtr(c.ErrorMessage),
		"bootstrapServers":        llx.ArrayData(strSlice(splitBootstrapServers(c.GetBootstrapServers())), types.String),
		"securityProtocol":        llx.StringDataPtr(protocol),
		"authenticationMechanism": llx.StringDataPtr(mechanism),
		"authenticationMethod":    llx.StringDataPtr(method),
		"authenticationUsername":  llx.StringDataPtr(username),
		"networkAccessType":       llx.StringDataPtr(accessType),
	}
}

func newMqlMongodbatlasStreamConnection(runtime *plugin.Runtime, pid, workspace string, c admin.StreamsConnection) (*mqlMongodbatlasStreamConnection, error) {
	args := streamConnectionFields(c)
	// A connection name is unique within its workspace only.
	args["__id"] = llx.StringData("mongodbatlas.streamConnection/" + pid + "/" + workspace + "/" + c.GetName())

	res, err := CreateResource(runtime, "mongodbatlas.streamConnection", args)
	if err != nil {
		return nil, err
	}
	conn := res.(*mqlMongodbatlasStreamConnection)
	conn.cacheProjectID = pid
	if sec, ok := c.GetSecurityOk(); ok {
		conn.cacheBrokerCertPEM = sec.GetBrokerPublicCertificate()
	}
	if auth, ok := c.GetAuthenticationOk(); ok {
		conn.cacheClientCertPEM = auth.GetSslCertificate()
	}
	conn.cacheClusterName = c.GetClusterName()
	conn.cacheClusterProjectID = c.GetClusterGroupId()
	return conn, nil
}

// splitBootstrapServers splits the comma-separated bootstrap server string
// Atlas stores into its host and port entries.
func splitBootstrapServers(s string) []string {
	out := []string{}
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

func (r *mqlMongodbatlasStreamConnection) brokerCertificates() ([]any, error) {
	return pemCertificates(r.MqlRuntime, r.cacheBrokerCertPEM)
}

func (r *mqlMongodbatlasStreamConnection) clientCertificates() ([]any, error) {
	return pemCertificates(r.MqlRuntime, r.cacheClientCertPEM)
}

// pemCertificates parses a PEM bundle into network.certificate resources. An
// empty bundle is an empty list: the connection carries no certificate.
func pemCertificates(runtime *plugin.Runtime, pem string) ([]any, error) {
	pem = strings.TrimSpace(pem)
	if pem == "" {
		return []any{}, nil
	}
	certs, err := runtime.CreateSharedResource("certificates", map[string]*llx.RawData{
		"pem": llx.StringData(pem + "\n"),
	})
	if err != nil {
		return nil, err
	}
	list, err := runtime.GetSharedData("certificates", certs.MqlID(), "list")
	if err != nil {
		return nil, err
	}
	items, ok := list.Value.([]any)
	if !ok {
		return nil, errors.New("unexpected certificate list type")
	}
	return items, nil
}

// cluster resolves the Atlas cluster a Cluster connection reads. A cluster in
// the workspace's own project comes from the project's cached cluster list; a
// cluster in another project (cross-project stream processing) is read from
// that project. Null for a connection that names no cluster, or a cluster that
// no longer exists.
func (r *mqlMongodbatlasStreamConnection) cluster() (*mqlMongodbatlasCluster, error) {
	if r.cacheClusterName == "" {
		r.Cluster.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	if r.cacheClusterProjectID == "" || r.cacheClusterProjectID == r.cacheProjectID {
		root, err := rootMongodbatlas(r.MqlRuntime)
		if err != nil {
			return nil, err
		}
		byName, err := root.projectClustersByName()
		if err != nil {
			return nil, err
		}
		if cl, ok := byName[r.cacheClusterName]; ok {
			return cl, nil
		}
		r.Cluster.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	c, httpResp, err := atlasClient(r.MqlRuntime).ClustersAPI.
		GetCluster(context.Background(), r.cacheClusterProjectID, r.cacheClusterName).Execute()
	if err != nil {
		if httpResp != nil && httpResp.StatusCode == http.StatusNotFound {
			r.Cluster.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, atlasError(httpResp, err)
	}
	return newMqlMongodbatlasCluster(r.MqlRuntime, r.cacheClusterProjectID, *c)
}
