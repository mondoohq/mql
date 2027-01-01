// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/id/networki"
)

// detectLinks reads how the interfaces relate to each other, once for all of
// them.
func (c *mqlNetwork) detectLinks() (map[string]networki.Link, error) {
	c.linksOnce.Do(func() {
		conn := c.MqlRuntime.Connection.(shared.Connection)
		c.links, c.linksErr = networki.Links(conn, conn.Asset().Platform)
	})
	return c.links, c.linksErr
}

// links returns the network resource and the relations of its interfaces.
func (i *mqlNetworkInterface) links() (*mqlNetwork, map[string]networki.Link, error) {
	res, err := CreateResource(i.MqlRuntime, "network", map[string]*llx.RawData{})
	if err != nil {
		return nil, nil, err
	}
	network := res.(*mqlNetwork)
	links, err := network.detectLinks()
	return network, links, err
}

// link returns the relations of this interface.
func (i *mqlNetworkInterface) link() (*mqlNetwork, networki.Link, error) {
	network, links, err := i.links()
	return network, links[i.Name.Data], err
}

func (i *mqlNetworkInterface) compute_type() (string, error) {
	_, link, err := i.link()
	if err != nil {
		return "", err
	}
	if link.Type == "" {
		i.Type.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return link.Type, nil
}

func (i *mqlNetworkInterface) vlanId() (int64, error) {
	_, link, err := i.link()
	if err != nil {
		return 0, err
	}
	if link.VLANHidden {
		return 0, llx.Forbidden(fmt.Errorf("the VLAN id of %s is in /proc/net/vlan/config, which only root can read", i.Name.Data))
	}
	if link.VLANID == 0 {
		i.VlanId.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return int64(link.VLANID), nil
}

func (i *mqlNetworkInterface) parent() (*mqlNetworkInterface, error) {
	network, link, err := i.link()
	if err != nil {
		return nil, err
	}
	return network.interfaceByName(link.Parent, &i.Parent)
}

func (i *mqlNetworkInterface) controller() (*mqlNetworkInterface, error) {
	network, link, err := i.link()
	if err != nil {
		return nil, err
	}
	return network.interfaceByName(link.Controller, &i.Controller)
}

func (i *mqlNetworkInterface) ports() ([]any, error) {
	network, links, err := i.links()
	if err != nil {
		return nil, err
	}
	if links == nil {
		i.Ports.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	interfaces := network.GetInterfaces()
	if interfaces.Error != nil {
		return nil, interfaces.Error
	}
	ports := []any{}
	for _, iface := range interfaces.Data {
		if links[iface.(*mqlNetworkInterface).Name.Data].Controller == i.Name.Data {
			ports = append(ports, iface)
		}
	}
	return ports, nil
}

// interfaceByName returns the interface with a name, and sets field to null
// when there is none.
func (c *mqlNetwork) interfaceByName(name string, field *plugin.TValue[*mqlNetworkInterface]) (*mqlNetworkInterface, error) {
	if name != "" {
		interfaces := c.GetInterfaces()
		if interfaces.Error != nil {
			return nil, interfaces.Error
		}
		for _, iface := range interfaces.Data {
			if iface := iface.(*mqlNetworkInterface); iface.Name.Data == name {
				return iface, nil
			}
		}
	}
	field.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}
