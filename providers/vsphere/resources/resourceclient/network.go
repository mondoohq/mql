// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resourceclient

import (
	"context"

	"github.com/vmware/govmomi/find"
	"github.com/vmware/govmomi/object"
	"github.com/vmware/govmomi/vim25/mo"
	"github.com/vmware/govmomi/vim25/types"
)

// networks returns every network object of the datacenter at path, including
// those inside network folders.
func (c *Client) networks(ctx context.Context, path string) ([]object.NetworkReference, error) {
	dc, err := c.Datacenter(path)
	if err != nil {
		return nil, err
	}
	finder := find.NewFinder(c.Client.Client, true)
	finder.SetDatacenter(dc)
	refs, err := finder.NetworkList(ctx, "*")
	if err != nil && !IsNotFound(err) {
		return nil, err
	}
	return refs, nil
}

func (c *Client) GetDistributedVirtualSwitches(ctx context.Context, path string) ([]*object.DistributedVirtualSwitch, error) {
	refs, err := c.networks(ctx, path)
	if err != nil {
		return nil, err
	}
	var switches []*object.DistributedVirtualSwitch
	for _, ref := range refs {
		if s, ok := ref.(*object.DistributedVirtualSwitch); ok {
			switches = append(switches, s)
		}
	}
	return switches, nil
}

func (c *Client) GetDistributedVirtualSwitchConfig(ctx context.Context, obj *object.DistributedVirtualSwitch) (*mo.DistributedVirtualSwitch, error) {
	var moDvSwitch mo.DistributedVirtualSwitch
	err := obj.Properties(ctx, obj.Reference(), nil, &moDvSwitch)
	if err != nil {
		return nil, err
	}

	return &moDvSwitch, nil
}

func DistributedVirtualSwitchConfig(dvSwitch *mo.DistributedVirtualSwitch) (map[string]any, error) {
	return PropertiesToDict(dvSwitch)
}

// VspanSessions returns the port-mirroring (SPAN) sessions configured on a
// distributed virtual switch. Only VMware DVS switches carry VSPAN config;
// for any other switch type (or a switch with no sessions) the result is nil.
func VspanSessions(dvSwitch *mo.DistributedVirtualSwitch) []types.VMwareVspanSession {
	cfg, ok := dvSwitch.Config.(*types.VMwareDVSConfigInfo)
	if !ok || cfg == nil {
		return nil
	}
	return cfg.VspanSession
}

func (c *Client) GetDistributedVirtualPortgroups(ctx context.Context, path string) ([]*object.DistributedVirtualPortgroup, error) {
	refs, err := c.networks(ctx, path)
	if err != nil {
		return nil, err
	}
	var pgs []*object.DistributedVirtualPortgroup
	for _, ref := range refs {
		if pg, ok := ref.(*object.DistributedVirtualPortgroup); ok {
			pgs = append(pgs, pg)
		}
	}
	return pgs, nil
}

func (c *Client) GetDistributedVirtualPortgroupConfig(ctx context.Context, obj *object.DistributedVirtualPortgroup) (*mo.DistributedVirtualPortgroup, error) {
	var moDvpg mo.DistributedVirtualPortgroup
	err := obj.Properties(ctx, obj.Reference(), nil, &moDvpg)
	if err != nil {
		return nil, err
	}

	return &moDvpg, nil
}

func DistributedVirtualPortgroupConfig(dvpg *mo.DistributedVirtualPortgroup) (map[string]any, error) {
	return PropertiesToDict(dvpg)
}
