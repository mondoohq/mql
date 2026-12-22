// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	"github.com/go-openapi/strfmt"
)

// The reads in this file go to the server's REST API directly. The Go client's
// public API does not expose them, or exposes them reshaped: it has no call
// for the OpenID Connect discovery document or for the list of known OIDC
// groups, its collection type leaves out the class-level vectorizer and vector
// index and every module configuration other than generative and reranker
// ones, it reads tenants over gRPC, and it narrows a backup's size to float32.
// The structs below decode only the fields the provider reads, under the JSON
// names the server sends.

// Schema is the body of GET /v1/schema.
type Schema struct {
	Classes []*Class `json:"classes"`
}

// Class is one collection as the schema reports it. A configuration block the
// server leaves out decodes as nil, which the resources report as null rather
// than as a zero value.
type Class struct {
	Class              string                  `json:"class"`
	Description        string                  `json:"description"`
	Vectorizer         string                  `json:"vectorizer"`
	ModuleConfig       any                     `json:"moduleConfig"`
	VectorIndexType    string                  `json:"vectorIndexType"`
	VectorIndexConfig  any                     `json:"vectorIndexConfig"`
	VectorConfig       map[string]VectorConfig `json:"vectorConfig"`
	MultiTenancyConfig *MultiTenancyConfig     `json:"multiTenancyConfig"`
	ReplicationConfig  *ReplicationConfig      `json:"replicationConfig"`
	ObjectTTLConfig    *ObjectTTLConfig        `json:"objectTtlConfig"`
}

// VectorConfig is one named vector of a collection.
type VectorConfig struct {
	Vectorizer        any    `json:"vectorizer"`
	VectorIndexType   string `json:"vectorIndexType"`
	VectorIndexConfig any    `json:"vectorIndexConfig"`
}

type MultiTenancyConfig struct {
	Enabled              bool `json:"enabled"`
	AutoTenantCreation   bool `json:"autoTenantCreation"`
	AutoTenantActivation bool `json:"autoTenantActivation"`
}

type ReplicationConfig struct {
	Factor           int64  `json:"factor"`
	DeletionStrategy string `json:"deletionStrategy"`
	// AsyncEnabled is nil when the server did not send asyncEnabled. Servers
	// from 1.26 on always send it. Since 1.38 it is no longer a setting: the
	// server derives it from the replication factor and its
	// ASYNC_REPLICATION_DISABLED option. The asyncConfig block only tunes
	// asynchronous replication and says nothing about whether it runs.
	AsyncEnabled *bool `json:"asyncEnabled"`
}

type ObjectTTLConfig struct {
	Enabled    bool   `json:"enabled"`
	DefaultTTL int64  `json:"defaultTtl"`
	DeleteOn   string `json:"deleteOn"`
}

// Tenant is one entry of GET /v1/schema/{class}/tenants.
type Tenant struct {
	Name           string `json:"name"`
	ActivityStatus string `json:"activityStatus"`
}

// Backup is one entry of GET /v1/backups/{backend}. The timestamps decode the
// way the server's own models decode them, which accepts every ISO 8601
// variant the server has written. Size is the server's float64, in GiB.
type Backup struct {
	ID          string          `json:"id"`
	Status      string          `json:"status"`
	StartedAt   strfmt.DateTime `json:"startedAt"`
	CompletedAt strfmt.DateTime `json:"completedAt"`
	Size        float64         `json:"size"`
	Classes     []string        `json:"classes"`
}

// OpenIDConfiguration is the body of GET /v1/.well-known/openid-configuration.
type OpenIDConfiguration struct {
	Href     string `json:"href"`
	ClientID string `json:"clientId"`
}

// Schema reads every collection the server defines.
func (c *WeaviateConnection) Schema(ctx context.Context) (*Schema, error) {
	var schema Schema
	if err := c.getJSON(ctx, "/v1/schema", &schema); err != nil {
		return nil, err
	}
	return &schema, nil
}

// Tenants reads the tenants of one multi-tenant collection.
func (c *WeaviateConnection) Tenants(ctx context.Context, class string) ([]Tenant, error) {
	var tenants []Tenant
	if err := c.getJSON(ctx, "/v1/schema/"+url.PathEscape(class)+"/tenants", &tenants); err != nil {
		return nil, err
	}
	return tenants, nil
}

// Backups reads the backups one backend holds.
func (c *WeaviateConnection) Backups(ctx context.Context, backend string) ([]*Backup, error) {
	var backups []*Backup
	if err := c.getJSON(ctx, "/v1/backups/"+url.PathEscape(backend), &backups); err != nil {
		return nil, err
	}
	return backups, nil
}

// OpenIDConfiguration reads the server's OpenID Connect configuration. A
// server without one answers 404, which returns no configuration and no error.
func (c *WeaviateConnection) OpenIDConfiguration(ctx context.Context) (*OpenIDConfiguration, error) {
	var oidc OpenIDConfiguration
	if err := c.getJSON(ctx, "/v1/.well-known/openid-configuration", &oidc); err != nil {
		if ae, ok := errors.AsType[*APIError](err); ok && ae.StatusCode == http.StatusNotFound {
			return nil, nil
		}
		return nil, err
	}
	return &oidc, nil
}

// KnownGroups reads the ids of every group of one kind the server knows.
func (c *WeaviateConnection) KnownGroups(ctx context.Context, groupType string) ([]string, error) {
	var groups []string
	if err := c.getJSON(ctx, "/v1/authz/groups/"+url.PathEscape(groupType), &groups); err != nil {
		return nil, err
	}
	return groups, nil
}
