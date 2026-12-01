// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net"
	"strings"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/utils/netx"
)

// allowListOpen reports whether a project's IP allow list admits the internet.
// Neon applies no restriction when the list is empty, so an empty list is open,
// and so is a list whose entries together cover the internet (see
// netx.AdmitsInternet).
func allowListOpen(entries []string) bool {
	return len(entries) == 0 || sourcesAdmitInternet(entries)
}

// sourcesAdmitInternet reports whether Neon allow-list entries, taken together,
// admit the internet in either address family, as netx.AdmitsInternet decides
// it. Neon accepts a single address, a CIDR range, or an inclusive range
// written as `first-last`. Entries that do not parse are skipped, since Neon
// admits nothing through them. A single IPv6 host counts as its /64, so it
// still has a place in the union.
func sourcesAdmitInternet(entries []string) bool {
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

// endpointInternetReachable reports whether a compute endpoint accepts
// connections from the internet: the project does not block public
// connections, the endpoint has a host and is not disabled, and the allow list
// admits the internet for the endpoint's branch. An allow list that applies to
// protected branches only leaves every other branch open.
func endpointInternetReachable(publicAccess, disabled bool, allowedIps []string, protectedOnly, branchProtected bool) bool {
	if !publicAccess || disabled {
		return false
	}
	if protectedOnly && !branchProtected {
		return true
	}
	return allowListOpen(allowedIps)
}

// publicNetworkAccess reports whether the project accepts connections from the
// public internet at all, which is the negation of blockPublicConnections.
func (p *mqlNeonProject) publicNetworkAccess() (bool, error) {
	block := p.GetBlockPublicConnections()
	if block.Error != nil {
		return false, block.Error
	}
	return !block.Data, nil
}

// internetReachable reports whether any branch of the project is reachable
// from the internet. When the allow list applies to protected branches only and
// does not itself admit the internet, the answer depends on whether the
// project has a branch that is not protected.
func (p *mqlNeonProject) internetReachable() (bool, error) {
	public, err := p.publicNetworkAccess()
	if err != nil || !public {
		return false, err
	}
	ips, err := projectAllowedIps(p)
	if err != nil {
		return false, err
	}
	if allowListOpen(ips) {
		return true, nil
	}
	protectedOnly := p.GetAllowedIpsProtectedBranchesOnly()
	if protectedOnly.Error != nil {
		return false, protectedOnly.Error
	}
	if !protectedOnly.Data {
		return false, nil
	}
	branches := p.GetBranches()
	if branches.Error != nil {
		return false, branches.Error
	}
	for _, it := range branches.Data {
		if b, ok := it.(*mqlNeonBranch); ok && !b.Protected.Data {
			return true, nil
		}
	}
	return false, nil
}

func projectAllowedIps(p *mqlNeonProject) ([]string, error) {
	list := p.GetAllowedIps()
	if list.Error != nil {
		return nil, list.Error
	}
	ips := make([]string, 0, len(list.Data))
	for _, v := range list.Data {
		if s, ok := v.(string); ok {
			ips = append(ips, s)
		}
	}
	return ips, nil
}

// publicNetworkAccess reports whether the endpoint has a public host and its
// project accepts connections from the public internet.
func (e *mqlNeonEndpoint) publicNetworkAccess() (bool, error) {
	project, err := projectByID(e.MqlRuntime, e.cacheProjectID)
	if err != nil {
		return false, err
	}
	if project == nil {
		e.PublicNetworkAccess.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	public, err := project.publicNetworkAccess()
	if err != nil {
		return false, err
	}
	return public && e.Host.Data != "", nil
}

// internetReachable reports whether the endpoint accepts connections from the
// internet. See endpointInternetReachable.
func (e *mqlNeonEndpoint) internetReachable() (bool, error) {
	project, err := projectByID(e.MqlRuntime, e.cacheProjectID)
	if err != nil {
		return false, err
	}
	if project == nil {
		e.InternetReachable.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	public, err := project.publicNetworkAccess()
	if err != nil {
		return false, err
	}
	public = public && e.Host.Data != ""
	ips, err := projectAllowedIps(project)
	if err != nil {
		return false, err
	}
	protectedOnly := project.GetAllowedIpsProtectedBranchesOnly()
	if protectedOnly.Error != nil {
		return false, protectedOnly.Error
	}

	branchProtected := false
	if public && !e.Disabled.Data && protectedOnly.Data && !allowListOpen(ips) {
		branch, err := branchByID(e.MqlRuntime, e.cacheProjectID, e.cacheBranchID)
		if err != nil {
			return false, err
		}
		if branch == nil {
			e.InternetReachable.State = plugin.StateIsSet | plugin.StateIsNull
			return false, nil
		}
		branchProtected = branch.Protected.Data
	}
	return endpointInternetReachable(public, e.Disabled.Data, ips, protectedOnly.Data, branchProtected), nil
}
