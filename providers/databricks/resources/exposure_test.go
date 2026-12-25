// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"testing"

	"github.com/databricks/databricks-sdk-go/service/provisioning"
	"github.com/databricks/databricks-sdk-go/service/settings"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func allowList(ips ...string) settings.IpAccessListInfo {
	return settings.IpAccessListInfo{ListType: settings.ListTypeAllow, Enabled: true, IpAddresses: ips}
}

func blockList(ips ...string) settings.IpAccessListInfo {
	return settings.IpAccessListInfo{ListType: settings.ListTypeBlock, Enabled: true, IpAddresses: ips}
}

// v4Slash8s returns first.0.0.0/8 through last.0.0.0/8, stepping by step.
func v4Slash8s(first, last, step int) []string {
	out := []string{}
	for i := first; i <= last; i += step {
		out = append(out, fmt.Sprintf("%d.0.0.0/8", i))
	}
	return out
}

// Synthetic: a single enabled ALLOW list holding each range; no live workspace
// was available to measure.
func TestIpAccessListsAdmitInternetAllowRanges(t *testing.T) {
	tests := []struct {
		name string
		ips  []string
		want bool
	}{
		{"any ipv4", []string{"0.0.0.0/0"}, true},
		{"any ipv6", []string{"::/0"}, true},
		{"ipv4 split in halves", []string{"0.0.0.0/1", "128.0.0.0/1"}, true},
		{"ipv6 global unicast", []string{"2000::/3"}, true},
		{"private ipv4", []string{"10.0.0.0/8"}, false},
		{"single host cidr", []string{"203.0.113.7/32"}, false},
		{"single host address", []string{"203.0.113.7"}, false},
		{"256 /8s cover all of ipv4", v4Slash8s(0, 255, 1), true},
		{"odd /8s cover half the routable space", v4Slash8s(1, 223, 2), true},
		{"odd /8s one short of half", v4Slash8s(1, 221, 2), false},
		{"two /8s forming an aligned /7", []string{"2.0.0.0/8", "3.0.0.0/8"}, true},
		{"multicast and reserved", []string{"224.0.0.0/3"}, false},
		{"malformed", []string{"not-an-ip", "10.0.0.0/33", "300.1.1.1"}, false},
		{"malformed beside open", []string{"bogus", "0.0.0.0/0"}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, ipAccessListsAdmitInternet(true, []settings.IpAccessListInfo{allowList(tt.ips...)}))
		})
	}
}

// Synthetic: how enforcement, list state and BLOCK lists combine, per the
// documented IP access list rules.
func TestIpAccessListsAdmitInternetRules(t *testing.T) {
	disabledAllow := allowList("203.0.113.0/24")
	disabledAllow.Enabled = false
	tests := []struct {
		name     string
		enforced bool
		lists    []settings.IpAccessListInfo
		want     bool
	}{
		{"not enforced", false, []settings.IpAccessListInfo{allowList("203.0.113.0/24")}, true},
		{"enforced with no lists", true, nil, true},
		{"enforced with a scoped allow list", true, []settings.IpAccessListInfo{allowList("203.0.113.0/24")}, false},
		{"disabled allow list leaves everything allowed", true, []settings.IpAccessListInfo{disabledAllow}, true},
		{"block list only, scoped", true, []settings.IpAccessListInfo{blockList("198.51.100.0/24")}, true},
		{"block list only, all of ipv4", true, []settings.IpAccessListInfo{blockList("0.0.0.0/0")}, false},
		{"block lists covering the routable ipv4 space", true, []settings.IpAccessListInfo{blockList("0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/3")}, false},
		{"block lists leaving 192.0.0.0/3 open", true, []settings.IpAccessListInfo{blockList("0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2")}, true},
		{"open allow list cut down by a block list", true, []settings.IpAccessListInfo{allowList("0.0.0.0/0"), blockList("0.0.0.0/1", "128.0.0.0/2", "192.0.0.0/3")}, false},
		{"open allow list with a scoped block", true, []settings.IpAccessListInfo{allowList("0.0.0.0/0"), blockList("198.51.100.0/24")}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, ipAccessListsAdmitInternet(tt.enforced, tt.lists))
		})
	}
}

// Synthetic: private access settings combinations.
func TestWorkspacePublicAccess(t *testing.T) {
	pub := &provisioning.PrivateAccessSettings{PublicAccessEnabled: true}
	priv := &provisioning.PrivateAccessSettings{PublicAccessEnabled: false}
	tests := []struct {
		name       string
		cloud      string
		pasID      string
		pas        *provisioning.PrivateAccessSettings
		wantPublic bool
		wantKnown  bool
	}{
		{"aws without settings", "aws", "", nil, true, true},
		{"gcp without settings", "gcp", "", nil, true, true},
		{"azure without settings", "azure", "", nil, false, false},
		{"unreported cloud", "", "", nil, false, false},
		{"settings allow public access", "aws", "pas-1", pub, true, true},
		{"settings block public access", "aws", "pas-1", priv, false, true},
		{"settings referenced but not listed", "aws", "pas-1", nil, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			public, known := workspacePublicAccess(tt.cloud, tt.pasID, tt.pas)
			assert.Equal(t, tt.wantKnown, known)
			assert.Equal(t, tt.wantPublic, public)
		})
	}
}

// Synthetic: how a workspace's reported cloud and AWS region decide whether its
// public access can be told.
func TestWorkspacePublicNetworkAccessCloud(t *testing.T) {
	tests := []struct {
		name      string
		cloud     string
		awsRegion string
		wantKnown bool
	}{
		{"cloud reported", "aws", "us-east-1", true},
		{"blank cloud with an AWS region", "", "us-east-1", true},
		{"blank cloud and no AWS region", "", "", false},
		{"azure", "azure", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ws := &mqlDatabricksWorkspace{}
			ws.Cloud.Data = tt.cloud
			ws.AwsRegion.Data = tt.awsRegion
			public, err := ws.publicNetworkAccess()
			require.NoError(t, err)
			assert.Equal(t, tt.wantKnown, public)
			assert.Equal(t, !tt.wantKnown, ws.PublicNetworkAccess.IsNull())
		})
	}
}
