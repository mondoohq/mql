// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"github.com/hetznercloud/hcloud-go/v2/hcloud"
	"go.mondoo.com/mql/providers/hetzner/connection"
)

// The selected* listers narrow each discovery target's project list to what
// --filters asks for. Discovery and the top-level MQL lists both read through
// them, so a filtered scan and a plain query return the same resources.
//
// The unfiltered all* caches stay untouched: location rollups, DNS record
// resolution and network membership ask about everything the project holds,
// and a filter must not make a DNS record pointing at an unselected server
// look dangling.

// filterList narrows a project list to the resources the filters select. With
// include labels set, the list is fetched again with a label selector, so the
// API does the narrowing; otherwise the shared unfiltered list is reused. The
// locations and exclude labels are then applied to the returned objects.
func filterList[T any](
	f connection.DiscoveryFilters,
	all func() ([]T, error),
	list func(opts hcloud.ListOpts) ([]T, *hcloud.Response, error),
	location func(T) string,
	labels func(T) map[string]string,
) ([]T, error) {
	if !f.HasFilters() {
		return all()
	}

	var items []T
	var err error
	if selector := f.LabelSelector(); selector != "" {
		items, err = paginateSelected(selector, list)
	} else {
		items, err = all()
	}
	if err != nil {
		return nil, err
	}

	out := make([]T, 0, len(items))
	for _, item := range items {
		if !f.IsFilteredOut(location(item), labels(item)) {
			out = append(out, item)
		}
	}
	return out, nil
}

func locationName(l *hcloud.Location) string {
	if l == nil {
		return ""
	}
	return l.Name
}

func serverLocation(s *hcloud.Server) string {
	return locationName(s.Location)
}

func (h *mqlHetzner) selectedServers() ([]*hcloud.Server, error) {
	c := conn(h.MqlRuntime)
	return filterList(c.Filters, h.allServers,
		func(opts hcloud.ListOpts) ([]*hcloud.Server, *hcloud.Response, error) {
			return c.Client().Server.List(ctx(), hcloud.ServerListOpts{ListOpts: opts})
		},
		serverLocation,
		func(s *hcloud.Server) map[string]string { return s.Labels },
	)
}

func listFirewalls(c *connection.HetznerConnection) func(opts hcloud.ListOpts) ([]*hcloud.Firewall, *hcloud.Response, error) {
	return func(opts hcloud.ListOpts) ([]*hcloud.Firewall, *hcloud.Response, error) {
		return c.Client().Firewall.List(ctx(), hcloud.FirewallListOpts{ListOpts: opts})
	}
}

// allFirewalls lists every project firewall once and caches the result on the
// hetzner namespace resource, like allServers.
func (h *mqlHetzner) allFirewalls() ([]*hcloud.Firewall, error) {
	h.firewallsOnce.Do(func() {
		h.firewallsList, h.firewallsErr = paginate(listFirewalls(conn(h.MqlRuntime)))
	})
	return h.firewallsList, h.firewallsErr
}

// selectedFirewalls filters on labels only: firewalls are project-wide and
// carry no location, so location filters leave them alone.
func (h *mqlHetzner) selectedFirewalls() ([]*hcloud.Firewall, error) {
	c := conn(h.MqlRuntime)
	return filterList(c.Filters, h.allFirewalls,
		listFirewalls(c),
		func(*hcloud.Firewall) string { return "" },
		func(fw *hcloud.Firewall) map[string]string { return fw.Labels },
	)
}

func (h *mqlHetzner) selectedLoadBalancers() ([]*hcloud.LoadBalancer, error) {
	c := conn(h.MqlRuntime)
	return filterList(c.Filters, h.allLoadBalancers,
		func(opts hcloud.ListOpts) ([]*hcloud.LoadBalancer, *hcloud.Response, error) {
			return c.Client().LoadBalancer.List(ctx(), hcloud.LoadBalancerListOpts{ListOpts: opts})
		},
		func(lb *hcloud.LoadBalancer) string { return locationName(lb.Location) },
		func(lb *hcloud.LoadBalancer) map[string]string { return lb.Labels },
	)
}

func (h *mqlHetzner) selectedStorageBoxes() ([]*hcloud.StorageBox, error) {
	c := conn(h.MqlRuntime)
	return filterList(c.Filters, h.allStorageBoxes,
		func(opts hcloud.ListOpts) ([]*hcloud.StorageBox, *hcloud.Response, error) {
			return c.Client().StorageBox.List(ctx(), hcloud.StorageBoxListOpts{ListOpts: opts})
		},
		func(sb *hcloud.StorageBox) string { return locationName(sb.Location) },
		func(sb *hcloud.StorageBox) map[string]string { return sb.Labels },
	)
}
