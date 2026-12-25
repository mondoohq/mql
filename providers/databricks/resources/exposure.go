// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net"
	"strings"

	"github.com/databricks/databricks-sdk-go/service/provisioning"
	"github.com/databricks/databricks-sdk-go/service/settings"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/utils/netx"
)

// workspacePublicAccess reports whether a workspace accepts connections over
// the public internet, and whether that can be told at all.
//
// Front-end private connectivity (AWS PrivateLink, GCP Private Service Connect)
// needs private access settings attached to the workspace, so a workspace
// without them is reached over its public URL, and one with them follows their
// publicAccessEnabled flag. An Azure workspace's public network access is set
// on the Azure resource, which the account API does not report, and settings
// that are referenced but not listed cannot be read; both are unknown.
func workspacePublicAccess(cloud, pasID string, pas *provisioning.PrivateAccessSettings) (public bool, known bool) {
	if pasID != "" {
		if pas == nil {
			return false, false
		}
		return pas.PublicAccessEnabled, true
	}
	switch strings.ToLower(cloud) {
	case "aws", "gcp":
		return true, true
	}
	return false, false
}

// workspaceCloud names the cloud a workspace runs on. The account API leaves the
// cloud blank for some workspaces on AWS and still reports their AWS region,
// which no other cloud has.
func workspaceCloud(cloud, awsRegion string) string {
	if cloud == "" && awsRegion != "" {
		return "aws"
	}
	return cloud
}

// ipAccessListsAdmitInternet reports whether a workspace's IP access lists let
// the internet reach it.
//
// IP access lists are enforced only while the enableIpAccessLists conf key is
// true; it is off until set. While enforced, an address may connect when an
// enabled ALLOW list contains it, or when there is no enabled ALLOW list at
// all, and an enabled BLOCK list excludes an address even when an ALLOW list
// contains it. The addresses left once the blocks are taken away must admit
// the internet as netx.AdmitsInternet decides it. Databricks accepts IPv4
// entries only, so the implicit allow-everything of a workspace with no ALLOW
// list covers IPv4 alone.
func ipAccessListsAdmitInternet(enforced bool, lists []settings.IpAccessListInfo) bool {
	if !enforced {
		return true
	}
	var allow, block []string
	hasAllow := false
	for i := range lists {
		l := lists[i]
		if !l.Enabled {
			continue
		}
		entries := accessListEntries(l.IpAddresses)
		switch l.ListType {
		case settings.ListTypeAllow:
			hasAllow = true
			allow = append(allow, entries...)
		case settings.ListTypeBlock:
			block = append(block, entries...)
		}
	}
	if !hasAllow {
		allow = []string{"0.0.0.0/0"}
	}
	allowSet, _ := netx.ParseAddressSet(allow, netx.ParseOptions{})
	blockSet, _ := netx.ParseAddressSet(block, netx.ParseOptions{})
	return allowSet.Subtract(blockSet).AdmitsInternet()
}

// accessListEntries keeps the IP access list entries that are a single address
// or a CIDR range, the two forms Databricks accepts, in a form netx reads the
// same way. Anything else admits nothing and is skipped, and so is an IPv4 CIDR
// written as IPv4-mapped IPv6, so that a BLOCK entry never removes more than
// the address it names. A single IPv6 address counts as its /64.
func accessListEntries(entries []string) []string {
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if strings.Contains(e, "/") {
			_, n, err := net.ParseCIDR(e)
			if err != nil {
				continue
			}
			if _, bits := n.Mask.Size(); bits == 128 && n.IP.To4() != nil {
				continue
			}
			out = append(out, n.String())
			continue
		}
		ip := net.ParseIP(e)
		switch {
		case ip == nil:
		case ip.To4() != nil:
			out = append(out, ip.To4().String())
		default:
			mask := net.CIDRMask(64, 128)
			out = append(out, (&net.IPNet{IP: ip.Mask(mask), Mask: mask}).String())
		}
	}
	return out
}

// workspacePrivateAccessSettings returns the private access settings the
// workspace references, or nil when it references none or they are not listed.
func (r *mqlDatabricksWorkspace) workspacePrivateAccessSettings() (*provisioning.PrivateAccessSettings, error) {
	if r.cachePrivateAccessSettingsId == "" {
		return nil, nil
	}
	byID, err := cachedPrivateAccessSettings(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	pas, ok := byID[r.cachePrivateAccessSettingsId]
	if !ok {
		return nil, nil
	}
	return &pas, nil
}

func (r *mqlDatabricksWorkspace) publicNetworkAccess() (bool, error) {
	pas, err := r.workspacePrivateAccessSettings()
	if err != nil {
		return false, err
	}
	public, known := workspacePublicAccess(workspaceCloud(r.Cloud.Data, r.AwsRegion.Data), r.cachePrivateAccessSettingsId, pas)
	if !known {
		r.PublicNetworkAccess.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return public, nil
}

// internetReachable reads the workspace's IP access lists through a workspace
// client built from the account connection's credentials, so it needs those
// credentials to be accepted by the workspace with admin rights.
func (r *mqlDatabricksWorkspace) internetReachable() (bool, error) {
	pas, err := r.workspacePrivateAccessSettings()
	if err != nil {
		return false, err
	}
	public, known := workspacePublicAccess(workspaceCloud(r.Cloud.Data, r.AwsRegion.Data), r.cachePrivateAccessSettingsId, pas)
	if !known {
		r.InternetReachable.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	if !public {
		return false, nil
	}

	acc, err := accountClient(r.MqlRuntime)
	if err != nil {
		return false, err
	}
	ws, err := acc.GetWorkspaceClient(r.cacheWorkspace)
	if err != nil {
		return false, err
	}
	ctx := context.Background()
	conf, err := ws.WorkspaceConf.GetStatus(ctx, settings.GetStatusRequest{Keys: "enableIpAccessLists"})
	if err != nil {
		return false, classifyDatabricksError(err)
	}
	enforced := false
	if conf != nil {
		if v := confBoolFrom(*conf, "enableIpAccessLists"); v != nil {
			enforced = *v
		}
	}
	if !enforced {
		return true, nil
	}
	lists, err := ws.IpAccessLists.ListAll(ctx)
	if err != nil {
		return false, classifyDatabricksError(err)
	}
	return ipAccessListsAdmitInternet(true, lists), nil
}
