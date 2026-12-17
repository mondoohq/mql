// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
)

// domainConn is the part of a discovered asset's connection a test compares.
type domainConn struct {
	name    string
	host    string
	runtime string
	port    int32
}

func domainConns(assets []*inventory.Asset) []domainConn {
	res := []domainConn{}
	for _, a := range assets {
		c := a.Connections[0]
		res = append(res, domainConn{name: a.Name, host: c.Host, runtime: c.Runtime, port: c.Port})
	}
	return res
}

// Synthetic: names of every kind one host can declare; no target showed all
// of them together. Fails if a wildcard, regular expression, IP address,
// single label or empty name becomes an asset, if a name on two listeners
// becomes two assets, or if the assets are not sorted by name.
func TestWebsiteDomainAssetsNames(t *testing.T) {
	sites := []websiteListener{
		{resourceID: "w1", name: "www.example.com", port: 443, tls: true},
		{resourceID: "w2", name: "www.example.com", port: 80},
		{resourceID: "w3", name: "api.example.com", port: 443, tls: true},
		{resourceID: "w4", name: "*.example.com", port: 443, tls: true},
		{resourceID: "w5", name: "~^(?<sub>.+)\\.example\\.com$", port: 443, tls: true},
		{resourceID: "w6", name: "192.0.2.10", port: 80},
		{resourceID: "w7", name: "localhost", port: 80},
		{resourceID: "w8", name: "", port: 80},
		{resourceID: "w9", name: ".example.org", port: 80},
	}
	assert.Equal(t, []domainConn{
		{name: "api.example.com", host: "api.example.com"},
		{name: "example.org", host: "example.org", runtime: "http", port: 80},
		{name: "www.example.com", host: "www.example.com"},
	}, domainConns(websiteDomainAssets(sites, nil)))
}

// Synthetic: one name served on several listeners. Fails if TLS does not win
// over plain HTTP, if a standard port does not win over another, or if the
// lowest port does not win among the rest.
func TestWebsiteDomainAssetsEndpoint(t *testing.T) {
	tests := []struct {
		name  string
		sites []websiteListener
		want  domainConn
	}{
		{
			name: "https on 443 is the network provider's default",
			sites: []websiteListener{
				{port: 80}, {port: 8443, tls: true}, {port: 443, tls: true},
			},
			want: domainConn{},
		},
		{
			name:  "tls on another port beats plain http on 80",
			sites: []websiteListener{{port: 80}, {port: 9443, tls: true}, {port: 8443, tls: true}},
			want:  domainConn{runtime: "https", port: 8443},
		},
		{
			name:  "plain http on 80 beats other plain ports",
			sites: []websiteListener{{port: 8080}, {port: 80}},
			want:  domainConn{runtime: "http", port: 80},
		},
		{
			name:  "lowest plain port",
			sites: []websiteListener{{port: 8081}, {port: 8080}},
			want:  domainConn{runtime: "http", port: 8080},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for i := range tt.sites {
				tt.sites[i].name = "www.example.com"
			}
			tt.want.name = "www.example.com"
			tt.want.host = "www.example.com"
			assert.Equal(t, []domainConn{tt.want}, domainConns(websiteDomainAssets(tt.sites, nil)))
		})
	}
}

// Synthetic: the asset the network provider receives. Fails if the
// connection is not the network provider's host type, if the os provider
// claims the asset's platform or identity, or if the relationship to the
// scanned host does not name the website that chose the listener.
func TestWebsiteDomainAssetsIdentity(t *testing.T) {
	host := &inventory.Asset{Mrn: "//assets/host", PlatformIds: []string{"//platformid/host"}}
	assets := websiteDomainAssets([]websiteListener{
		{resourceID: "website/*:80/www.example.com", name: "www.example.com", port: 80},
		{resourceID: "website/*:443/www.example.com", name: "www.example.com", port: 443, tls: true},
	}, hostRefOf(host))
	require.Len(t, assets, 1)
	a := assets[0]
	assert.Equal(t, "host", a.Connections[0].Type)
	assert.Nil(t, a.Platform)
	assert.Empty(t, a.PlatformIds)
	assert.Nil(t, a.Connections[0].Discover)
	assert.Equal(t, []*inventory.AssetRelationship{{
		Asset:        &inventory.Asset{Mrn: "//assets/host", PlatformIds: []string{"//platformid/host"}},
		ResourceType: "website",
		ResourceId:   "website/*:443/www.example.com",
	}}, a.Relationships)

	assert.Empty(t, websiteDomainAssets([]websiteListener{{name: "www.example.com", port: 443, tls: true}}, nil)[0].Relationships)
}

// Measured: debian:13 nginx 1.26.3, 2026-10-30 (websites_debian13_nginx.toml).
// The package's only site is named `_`, which is no domain. Fails if
// discovery turns a site without a domain into an asset.
func TestDiscoverWebsiteAssetsDebianNginx(t *testing.T) {
	runtime, _ := websitesRuntime(t, "websites_debian13_nginx.toml", debianPlatform)
	assets, err := DiscoverWebsiteAssets(runtime, &inventory.Asset{})
	require.NoError(t, err)
	assert.Empty(t, assets)
}
