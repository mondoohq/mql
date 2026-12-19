// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"

	"github.com/cosi-project/runtime/pkg/resource"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/talos/connection"
)

const (
	apiServiceConfigType      = "APIServiceConfigs.runtime.talos.dev"
	apiServiceConfigNamespace = "runtime"
	apiServiceConfigID        = "apid"
	sideroLinkStatusType      = "SiderolinkStatuses.siderolink.talos.dev"
	sideroLinkStatusNamespace = "config"
	sideroLinkStatusID        = "siderolink-status"
)

// apiServiceConfigSpec is the part of an APIServiceConfig spec
// talos.apiService reads.
type apiServiceConfigSpec struct {
	ListenAddress       string `yaml:"listenAddress"`
	ReadonlyRoleMode    bool   `yaml:"readonlyRoleMode"`
	SideroLinkInterface string `yaml:"sideroLinkInterface"`
}

// sideroLinkStatusSpec is a SiderolinkStatus spec. The node address is a
// netip.Prefix, which the API serves as its text form.
type sideroLinkStatusSpec struct {
	Host        string `yaml:"host"`
	Connected   bool   `yaml:"connected"`
	LinkName    string `yaml:"linkName"`
	NodeAddress string `yaml:"nodeAddress"`
	GRPCTunnel  bool   `yaml:"grpcTunnel"`
}

func decodeAPIServiceConfig(r resource.Resource) (apiServiceConfigSpec, error) {
	var s apiServiceConfigSpec
	if err := decodeSpec(r, &s); err != nil {
		return s, fmt.Errorf("talos: decode API service config: %w", err)
	}
	return s, nil
}

func decodeSideroLinkStatus(r resource.Resource) (sideroLinkStatusSpec, error) {
	var s sideroLinkStatusSpec
	if err := decodeSpec(r, &s); err != nil {
		return s, fmt.Errorf("talos: decode SideroLink status: %w", err)
	}
	return s, nil
}

func (r *mqlTalos) apiService() (*mqlTalosApiService, error) {
	item, err := talosConnection(r.MqlRuntime).Get(apiServiceConfigNamespace, apiServiceConfigType, apiServiceConfigID)
	if err != nil {
		if connection.IsNotFound(err) {
			r.ApiService.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, refused(err)
	}
	s, err := decodeAPIServiceConfig(item)
	if err != nil {
		return nil, err
	}
	res, err := CreateResource(r.MqlRuntime, "talos.apiService", map[string]*llx.RawData{
		"__id":                    llx.StringData("talos.apiService"),
		"listenAddress":           llx.StringData(s.ListenAddress),
		"readonlyRoleModeEnabled": llx.BoolData(s.ReadonlyRoleMode),
		"sideroLinkInterface":     llx.StringData(s.SideroLinkInterface),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlTalosApiService), nil
}

func (r *mqlTalos) sideroLink() (*mqlTalosSideroLink, error) {
	item, err := talosConnection(r.MqlRuntime).Get(sideroLinkStatusNamespace, sideroLinkStatusType, sideroLinkStatusID)
	if err != nil {
		if connection.IsNotFound(err) {
			r.SideroLink.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, refused(err)
	}
	s, err := decodeSideroLinkStatus(item)
	if err != nil {
		return nil, err
	}
	res, err := CreateResource(r.MqlRuntime, "talos.sideroLink", sideroLinkArgs(s))
	if err != nil {
		return nil, err
	}
	return res.(*mqlTalosSideroLink), nil
}

func sideroLinkArgs(s sideroLinkStatusSpec) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":              llx.StringData("talos.sideroLink"),
		"host":              llx.StringData(s.Host),
		"connected":         llx.BoolData(s.Connected),
		"linkName":          llx.StringData(s.LinkName),
		"nodeAddress":       llx.StringData(s.NodeAddress),
		"grpcTunnelEnabled": llx.BoolData(s.GRPCTunnel),
	}
}
