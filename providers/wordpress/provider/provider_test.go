// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"maps"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/wordpress/connection"
	"go.mondoo.com/mql/types"
)

// recordedCallback serves recorded resources by name and id.
type recordedCallback struct {
	resources map[string]map[string]*llx.Result // by resource name and id, joined with a NUL
}

func (c *recordedCallback) Collect(*plugin.DataRes) error { return nil }

func (c *recordedCallback) GetData(*plugin.DataReq) (*plugin.DataRes, error) { return nil, nil }

func (c *recordedCallback) GetRecording(req *plugin.DataReq) (*plugin.ResourceData, error) {
	fields, ok := c.resources[req.Resource+"\x00"+req.ResourceId]
	if !ok {
		return nil, nil
	}
	// The runtime deletes resource fields from what it is given, so every
	// answer is a copy, as a recording serves it.
	return &plugin.ResourceData{Name: req.Resource, Id: req.ResourceId, Fields: maps.Clone(fields)}, nil
}

func field(t *testing.T, s *Service, conn uint32, resource, id, name string) *llx.RawData {
	t.Helper()
	res, err := s.GetData(&plugin.DataReq{Connection: conn, Resource: resource, ResourceId: id, Field: name})
	require.NoError(t, err)
	require.Empty(t, res.Error)
	return res.Data.RawData()
}

// Synthetic: a recording as a site writes it, with one wordpress resource
// and one resource per plugin and theme.
func TestMockConnectReadsRecording(t *testing.T) {
	plugin1 := &llx.MockResource{Name: "wordpress.plugin", ID: "akismet/akismet.php"}
	theme1 := &llx.MockResource{Name: "wordpress.theme", ID: "twentytwentyfive"}
	cb := &recordedCallback{resources: map[string]map[string]*llx.Result{
		"wordpress\x00wordpress": {
			"url":                llx.StringData("https://example.com").Result(),
			"version":            llx.StringData("6.7.1").Result(),
			"debugEnabled":       llx.BoolData(true).Result(),
			"fileEditorEnabled":  llx.BoolData(false).Result(),
			"administratorCount": llx.IntData(3).Result(),
			"plugins":            llx.ArrayData([]any{plugin1}, types.Resource("wordpress.plugin")).Result(),
			"themes":             llx.ArrayData([]any{theme1}, types.Resource("wordpress.theme")).Result(),
		},
		"wordpress.plugin\x00akismet/akismet.php": {
			"file":    llx.StringData("akismet/akismet.php").Result(),
			"version": llx.StringData("5.3").Result(),
			"active":  llx.BoolData(true).Result(),
		},
		"wordpress.theme\x00twentytwentyfive": {
			"stylesheet": llx.StringData("twentytwentyfive").Result(),
			"active":     llx.BoolData(true).Result(),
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

	assert.Equal(t, "6.7.1", field(t, s, res.Id, "wordpress", "wordpress", "version").Value)
	assert.Equal(t, true, field(t, s, res.Id, "wordpress", "wordpress", "debugEnabled").Value)
	assert.Equal(t, false, field(t, s, res.Id, "wordpress", "wordpress", "fileEditorEnabled").Value)
	assert.Equal(t, int64(3), field(t, s, res.Id, "wordpress", "wordpress", "administratorCount").Value)

	plugins := field(t, s, res.Id, "wordpress", "wordpress", "plugins").Value.([]any)
	require.Len(t, plugins, 1)
	assert.Equal(t, "akismet/akismet.php", plugins[0].(*llx.MockResource).ID)
	assert.Equal(t, "5.3", field(t, s, res.Id, "wordpress.plugin", "akismet/akismet.php", "version").Value)
	assert.Equal(t, true, field(t, s, res.Id, "wordpress.plugin", "akismet/akismet.php", "active").Value)

	themes := field(t, s, res.Id, "wordpress", "wordpress", "themes").Value.([]any)
	require.Len(t, themes, 1)
	assert.Equal(t, true, field(t, s, res.Id, "wordpress.theme", "twentytwentyfive", "active").Value)
}

// Synthetic: mql run wordpress --use-recording connects through Connect with
// the recorded asset, which names no address; every field then comes from
// the recording.
func TestConnectWithRecordingNeedsNoSite(t *testing.T) {
	s := Init()
	res, err := s.Connect(&plugin.ConnectReq{HasRecording: true, Asset: &inventory.Asset{
		Connections: []*inventory.Config{{Type: "wordpress", Id: 7}},
	}}, &recordedCallback{resources: map[string]map[string]*llx.Result{
		"wordpress\x00wordpress": {"version": llx.StringData("6.9.1").Result()},
	}})
	require.NoError(t, err)
	assert.Equal(t, "wordpress", res.Asset.Platform.Name)
	assert.Equal(t, "6.9.1", field(t, s, res.Id, "wordpress", "wordpress", "version").Value)
}

func TestParseCLIKeepsSecretOutOfOptions(t *testing.T) {
	s := Init()
	res, err := s.ParseCLI(&plugin.ParseCLIReq{
		Connector: "wordpress",
		Args:      []string{"www.example.com"},
		Flags: map[string]*llx.Primitive{
			"user":                 llx.StringPrimitive("alice"),
			"application-password": llx.StringPrimitive("abcd efgh"),
			"insecure":             llx.BoolPrimitive(true),
		},
	})
	require.NoError(t, err)
	conf := res.Asset.Connections[0]
	assert.Equal(t, map[string]string{"url": "https://www.example.com", "insecure": "true"}, conf.Options)
	assert.Equal(t, "www.example.com", conf.Host)
	require.Len(t, conf.Credentials, 1)
	assert.Equal(t, "alice", conf.Credentials[0].User)
	assert.Equal(t, "abcd efgh", string(conf.Credentials[0].Secret))
}

func TestSiteKeyKeepsThePath(t *testing.T) {
	// Synthetic: two installs on one host are two assets; the host is
	// case-insensitive.
	for raw, want := range map[string]string{
		"https://WWW.Example.com":        "www.example.com",
		"https://www.example.com/blog/":  "www.example.com/blog",
		"https://www.example.com:8443/x": "www.example.com:8443/x",
	} {
		u, err := connection.ParseSiteURL(raw)
		require.NoError(t, err)
		assert.Equal(t, want, siteKey(u), raw)
	}
}

// Synthetic: --path . is the directory mql runs in, stored as an absolute path.
func TestParseCLIMakesThePathAbsolute(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	res, err := Init().ParseCLI(&plugin.ParseCLIReq{
		Connector: "wordpress",
		Args:      []string{"www.example.com"},
		Flags:     map[string]*llx.Primitive{"path": llx.StringPrimitive(".")},
	})
	require.NoError(t, err)
	want, err := filepath.EvalSymlinks(dir)
	require.NoError(t, err)
	got, err := filepath.EvalSymlinks(filepath.FromSlash(res.Asset.Connections[0].Options["path"]))
	require.NoError(t, err)
	assert.Equal(t, want, got)
}
