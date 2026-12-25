// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/wordpress/connection"
)

// recordedCallback serves recorded resources by name and id.
type recordedCallback struct {
	resources map[string]map[string]*llx.Result
}

func (c *recordedCallback) Collect(*plugin.DataRes) error { return nil }

func (c *recordedCallback) GetData(*plugin.DataReq) (*plugin.DataRes, error) { return nil, nil }

func (c *recordedCallback) GetRecording(req *plugin.DataReq) (*plugin.ResourceData, error) {
	fields, ok := c.resources[req.Resource]
	if !ok || req.ResourceId != req.Resource {
		return nil, nil
	}
	return &plugin.ResourceData{Name: req.Resource, Id: req.ResourceId, Fields: fields}, nil
}

func field(t *testing.T, s *Service, conn uint32, resource, name string) *llx.RawData {
	t.Helper()
	res, err := s.GetData(&plugin.DataReq{Connection: conn, Resource: resource, ResourceId: resource, Field: name})
	require.NoError(t, err)
	require.Empty(t, res.Error)
	return res.Data.RawData()
}

func TestMockConnectReadsRecording(t *testing.T) {
	cb := &recordedCallback{resources: map[string]map[string]*llx.Result{
		"wordpress": {
			"url":     llx.StringData("https://example.com").Result(),
			"version": llx.StringData("6.7.1").Result(),
		},
		"wordpress.config": {
			"debug":            llx.BoolData(true).Result(),
			"disallowFileEdit": llx.BoolData(false).Result(),
		},
		"wordpress.users": {
			"administrators": llx.IntData(3).Result(),
		},
	}}

	s := Init()
	res, err := s.MockConnect(&plugin.ConnectReq{Asset: &inventory.Asset{Name: "site"}}, cb)
	require.NoError(t, err)
	// The platform comes from the catalog entry, so it cannot drift from it.
	assert.Equal(t, &inventory.Platform{
		Name: "wordpress", Title: "WordPress", Family: []string{"wordpress"}, Kind: "api", Runtime: "wordpress",
	}, res.Asset.Platform)
	assert.True(t, connection.PlatformByName("wordpress").Consistent(res.Asset.Platform))

	root, err := s.GetData(&plugin.DataReq{Connection: res.Id, Resource: "wordpress"})
	require.NoError(t, err)
	assert.Equal(t, "wordpress", string(root.Data.Value))

	assert.Equal(t, "6.7.1", field(t, s, res.Id, "wordpress", "version").Value)

	conf := field(t, s, res.Id, "wordpress", "config")
	assert.Equal(t, "wordpress.config", conf.Value.(*llx.MockResource).ID)
	assert.Equal(t, true, field(t, s, res.Id, "wordpress.config", "debug").Value)
	assert.Equal(t, false, field(t, s, res.Id, "wordpress.config", "disallowFileEdit").Value)

	field(t, s, res.Id, "wordpress", "users")
	assert.Equal(t, int64(3), field(t, s, res.Id, "wordpress.users", "administrators").Value)
}

func TestLiveConnectSaysRecordedOnly(t *testing.T) {
	s := Init()
	res, err := s.Connect(&plugin.ConnectReq{Asset: &inventory.Asset{
		Connections: []*inventory.Config{{Type: "wordpress", Id: 7}},
	}}, &recordedCallback{})
	require.NoError(t, err)

	_, err = s.GetData(&plugin.DataReq{Connection: res.Id, Resource: "wordpress"})
	require.NoError(t, err)
	data, err := s.GetData(&plugin.DataReq{Connection: res.Id, Resource: "wordpress", ResourceId: "wordpress", Field: "version"})
	require.NoError(t, err)
	assert.Contains(t, data.Error, "reads only recorded data")
}
