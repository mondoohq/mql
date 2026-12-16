// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"

	"github.com/weaviate/weaviate-go-client/v6"
	"github.com/weaviate/weaviate-go-client/v6/cluster"
	"github.com/weaviate/weaviate-go-client/v6/collections"
	"github.com/weaviate/weaviate-go-client/v6/rbac"
)

// The reads in this file go through the Go client. Each one turns an HTTP
// status error into an APIError, the type the provider's own REST reads
// return, so callers need to know only one error type.

// Metadata reads the server's version, hostname and enabled modules.
func (c *WeaviateConnection) Metadata(ctx context.Context) (*weaviate.InstanceMetadata, error) {
	client, err := c.Client()
	if err != nil {
		return nil, err
	}
	meta, err := client.Metadata(ctx)
	return meta, clientError(err)
}

// Nodes reads every node of the cluster with its statistics.
func (c *WeaviateConnection) Nodes(ctx context.Context) ([]cluster.Node, error) {
	client, err := c.Client()
	if err != nil {
		return nil, err
	}
	nodes, err := client.Cluster.ListNodes(ctx, cluster.ListNodesOptions{Verbose: true})
	return nodes, clientError(err)
}

// Aliases reads every collection alias.
func (c *WeaviateConnection) Aliases(ctx context.Context) ([]collections.Alias, error) {
	client, err := c.Client()
	if err != nil {
		return nil, err
	}
	aliases, err := client.Alias.List(ctx)
	return aliases, clientError(err)
}

// RoleUserAssignments reads the users one role is assigned to, once per user
// type they hold it under.
func (c *WeaviateConnection) RoleUserAssignments(ctx context.Context, role string) ([]rbac.UserInfo, error) {
	client, err := c.Client()
	if err != nil {
		return nil, err
	}
	users, err := client.Roles.UserAssignments(ctx, role)
	return users, clientError(err)
}

// RoleGroupAssignments reads the groups one role is assigned to.
func (c *WeaviateConnection) RoleGroupAssignments(ctx context.Context, role string) ([]rbac.GroupInfo, error) {
	client, err := c.Client()
	if err != nil {
		return nil, err
	}
	groups, err := client.Roles.GroupAssignments(ctx, role)
	return groups, clientError(err)
}

// DBUsers reads every database user, with the time each last used its key.
// Without that option the server omits the time and every key looks as though
// it has never been used.
func (c *WeaviateConnection) DBUsers(ctx context.Context) ([]rbac.UserInfo, error) {
	client, err := c.Client()
	if err != nil {
		return nil, err
	}
	users, err := client.Users.DB.List(ctx, rbac.ListUsersOptions{IncludeLastUsedAt: true})
	return users, clientError(err)
}
