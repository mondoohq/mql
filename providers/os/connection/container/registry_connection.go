// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package container

import (
	"context"
	"errors"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/discovery/container_registry"
)

var _ shared.Connection = &RegistryConnection{}

type RegistryConnection struct {
	plugin.Connection
	asset *inventory.Asset
}

func (r *RegistryConnection) Capabilities() shared.Capabilities {
	return shared.Capabilities(0)
}

func (r *RegistryConnection) FileInfo(path string) (shared.FileInfoDetails, error) {
	return shared.FileInfoDetails{}, plugin.ErrFileInfoNotImplemented
}

func (r *RegistryConnection) FileSystem() afero.Fs {
	panic("unimplemented")
}

func (r *RegistryConnection) RunCommand(command string) (*shared.Command, error) {
	return nil, errors.New("unimplemented")
}

func (r *RegistryConnection) Type() shared.ConnectionType {
	return shared.Type_ContainerRegistry
}

func (r *RegistryConnection) UpdateAsset(asset *inventory.Asset) {
	r.asset = asset
}

func NewRegistryConnection(id uint32, asset *inventory.Asset) (*RegistryConnection, error) {
	conn := &RegistryConnection{
		Connection: plugin.NewConnection(id, asset),
		asset:      asset,
	}

	return conn, nil
}

func (r *RegistryConnection) Name() string {
	return "container-registry"
}

func (r *RegistryConnection) ID() uint32 {
	return r.Connection.ID()
}

func (r *RegistryConnection) ParentID() uint32 {
	return r.Connection.ParentID()
}

func (r *RegistryConnection) Close() error {
	return nil
}

func (r *RegistryConnection) Asset() *inventory.Asset {
	return r.asset
}

func (r *RegistryConnection) DiscoverImages() (*inventory.Inventory, error) {
	conf := r.asset.Connections[0]

	// --platform all on one image: list that image's platforms
	if conf.Options[shared.ImageTargetOption] == "true" {
		resolver := container_registry.Resolver{NoStrictValidation: true}
		assets, err := resolver.Resolve(context.Background(), r.asset, conf, nil)
		if err != nil {
			return nil, err
		}
		return inventory.New(inventory.WithAssets(assets...)), nil
	}

	opts, err := container_registry.RemoteOptionsFromConfigOptions(conf)
	if err != nil {
		return nil, err
	}

	resolver := container_registry.NewImageLister(opts...)
	resolver.Platform = conf.Options[shared.ImagePlatformOption]
	host := conf.Host
	assets, err := resolver.ListImages(host)
	if err != nil {
		return nil, err
	}
	return inventory.New(inventory.WithAssets(assets...)), nil
}
