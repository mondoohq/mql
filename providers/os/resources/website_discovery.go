// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"slices"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// websiteHostConnectionType is the network provider's connection type for a
// remote host or domain.
const websiteHostConnectionType = "host"

// websiteListener is what discovery needs of one website row.
type websiteListener struct {
	resourceID string
	name       string
	port       int64
	tls        bool
}

// DiscoverWebsiteAssets returns one domain asset per domain name the host's
// websites answer for. The network provider scans each: it identifies the
// domain, relates it to its namespace and discovers the hosts it resolves to.
func DiscoverWebsiteAssets(runtime *plugin.Runtime, host *inventory.Asset) ([]*inventory.Asset, error) {
	res, err := NewResource(runtime, "websites", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	list := res.(*mqlWebsites).GetList()
	if list.Error != nil {
		return nil, list.Error
	}

	sites := make([]websiteListener, 0, len(list.Data))
	for _, raw := range list.Data {
		site := raw.(*mqlWebsite)
		sites = append(sites, websiteListener{
			resourceID: site.MqlID(),
			name:       site.Name.Data,
			port:       site.Port.Data,
			tls:        site.Tls.Data,
		})
	}
	return websiteDomainAssets(sites, hostRefOf(host)), nil
}

// websiteDomainAssets builds the domain assets for sites, sorted by name. A
// name with no domain, or a wildcard, which names no host to connect to, gives
// none. Each domain is reached on the listener its sites prefer (see
// websiteEndpoint), and is related to hostRef through the website resource
// that declares that listener.
func websiteDomainAssets(sites []websiteListener, hostRef *inventory.Asset) []*inventory.Asset {
	byDomain := map[string][]websiteListener{}
	for _, s := range sites {
		d, ok := websiteDomainName(s.name)
		if !ok || strings.HasPrefix(d, "*.") {
			continue
		}
		byDomain[d] = append(byDomain[d], s)
	}

	names := make([]string, 0, len(byDomain))
	for d := range byDomain {
		names = append(names, d)
	}
	slices.Sort(names)

	assets := make([]*inventory.Asset, 0, len(names))
	for _, d := range names {
		site := websiteEndpoint(byDomain[d])
		conf := &inventory.Config{
			Type: websiteHostConnectionType,
			Host: d,
		}
		switch {
		case site.tls && site.port == 443:
			// The network provider's default: HTTPS on 443.
		case site.tls:
			conf.Runtime = "https"
			conf.Port = int32(site.port)
		default:
			conf.Runtime = "http"
			conf.Port = int32(site.port)
		}

		asset := &inventory.Asset{
			Name:        d,
			State:       inventory.State_STATE_ONLINE,
			Connections: []*inventory.Config{conf},
		}
		if hostRef != nil {
			asset.Relationships = []*inventory.AssetRelationship{{
				Asset:        hostRef,
				ResourceType: "website",
				ResourceId:   site.resourceID,
			}}
		}
		assets = append(assets, asset)
	}
	return assets
}

// websiteEndpoint picks the listener a domain is scanned on from the sites
// that answer for it: TLS before plain HTTP, the standard port (443 or 80)
// before others, then the lowest port.
func websiteEndpoint(sites []websiteListener) websiteListener {
	rank := func(s websiteListener) int {
		switch {
		case s.tls && s.port == 443:
			return 0
		case s.tls:
			return 1
		case s.port == 80:
			return 2
		default:
			return 3
		}
	}
	return slices.MinFunc(sites, func(a, b websiteListener) int {
		if ra, rb := rank(a), rank(b); ra != rb {
			return ra - rb
		}
		if a.port != b.port {
			return int(a.port - b.port)
		}
		return strings.Compare(a.resourceID, b.resourceID)
	})
}
