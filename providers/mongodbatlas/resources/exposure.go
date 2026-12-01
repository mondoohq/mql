// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/utils/netx"
)

// publicEndpoint reports whether a deployment has a public endpoint, and
// whether that can be told. Atlas publishes the standard SRV connection string
// for the public endpoint, so its presence answers the question. While the
// deployment is still being created the string is absent for a different
// reason, so the answer is unknown.
func publicEndpoint(standardSrv, stateName string) (public bool, known bool) {
	if standardSrv != "" {
		return true, true
	}
	if strings.EqualFold(stateName, "CREATING") {
		return false, false
	}
	return false, true
}

// accessListAdmitsInternet reports whether a project IP access list lets the
// internet reach the project's deployments, as netx.AdmitsInternet decides it.
// Atlas admits a client only when an entry matches it, so an empty list admits
// no one. Entries are CIDR blocks or single addresses; a single IPv6 address
// counts as its /64. AWS security group entries match only traffic over a
// peered VPC and are not counted.
func accessListAdmitsInternet(entries []string) bool {
	normalized := make([]string, 0, len(entries))
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if ip := net.ParseIP(e); ip != nil && ip.To4() == nil {
			mask := net.CIDRMask(64, 128)
			e = (&net.IPNet{IP: ip.Mask(mask), Mask: mask}).String()
		}
		normalized = append(normalized, e)
	}
	return netx.CoversInternet(normalized...)
}

// projectAccessListSources reads the address of every project IP access list
// entry: its CIDR block, or its single address when it has no CIDR block.
func projectAccessListSources(runtime *plugin.Runtime) ([]string, error) {
	rootRes, err := NewResource(runtime, "mongodbatlas", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	list := rootRes.(*mqlMongodbatlas).GetIpAccessList()
	if list.Error != nil {
		return nil, list.Error
	}
	out := []string{}
	for _, it := range list.Data {
		e, ok := it.(*mqlMongodbatlasNetworkAccessEntry)
		if !ok {
			continue
		}
		if v := e.CidrBlock.Data; v != "" {
			out = append(out, v)
		} else if v := e.IpAddress.Data; v != "" {
			out = append(out, v)
		}
	}
	return out, nil
}

// deploymentInternetReachable answers internetReachable for a deployment with
// the given public endpoint state, reading the project IP access list only
// when the deployment has a public endpoint.
func deploymentInternetReachable(runtime *plugin.Runtime, standardSrv, stateName string, state *plugin.State) (bool, error) {
	public, known := publicEndpoint(standardSrv, stateName)
	if !known {
		*state = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	if !public {
		return false, nil
	}
	sources, err := projectAccessListSources(runtime)
	if err != nil {
		return false, err
	}
	return accessListAdmitsInternet(sources), nil
}

func (r *mqlMongodbatlasCluster) publicNetworkAccess() (bool, error) {
	public, known := publicEndpoint(r.StandardSrvConnectionString.Data, r.StateName.Data)
	if !known {
		r.PublicNetworkAccess.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return public, nil
}

func (r *mqlMongodbatlasCluster) internetReachable() (bool, error) {
	return deploymentInternetReachable(r.MqlRuntime, r.StandardSrvConnectionString.Data, r.StateName.Data, &r.InternetReachable.State)
}

func (r *mqlMongodbatlasFlexCluster) publicNetworkAccess() (bool, error) {
	public, known := publicEndpoint(r.StandardSrvConnectionString.Data, r.StateName.Data)
	if !known {
		r.PublicNetworkAccess.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return public, nil
}

func (r *mqlMongodbatlasFlexCluster) internetReachable() (bool, error) {
	return deploymentInternetReachable(r.MqlRuntime, r.StandardSrvConnectionString.Data, r.StateName.Data, &r.InternetReachable.State)
}
