// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"errors"
	"io"
	"net/netip"
	"os"
	"strconv"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/netdb"
	"go.mondoo.com/mql/types"
)

// The hosts, services, protocols and resolv.conf files are read from the
// asset's filesystem, so they answer on running systems, container images
// and mounted disks alike. Windows keeps its own copies under
// System32\drivers\etc, which these fields do not read yet.

// readNetdbFile reads one of the files. A file that does not exist is
// reported as absent, not as an error: minimal images ship without
// /etc/services and /etc/protocols. A file that cannot be read is an error.
func readNetdbFile(runtime *plugin.Runtime, path string) (data []byte, exists bool, err error) {
	f, err := runtime.Connection.(shared.Connection).FileSystem().Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, classifyFsError(err)
	}
	defer f.Close()
	data, err = io.ReadAll(f)
	if err != nil {
		return nil, false, classifyFsError(err)
	}
	return data, true, nil
}

func netdbFile(runtime *plugin.Runtime, path string) (*mqlFile, error) {
	f, err := NewResource(runtime, "file", map[string]*llx.RawData{"path": llx.StringData(path)})
	if err != nil {
		return nil, err
	}
	return f.(*mqlFile), nil
}

func (c *mqlNetwork) hosts() (*mqlNetworkHosts, error) {
	if isWindowsAsset(c.MqlRuntime.Connection.(shared.Connection)) {
		c.Hosts.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	r, err := CreateResource(c.MqlRuntime, "networkHosts", map[string]*llx.RawData{
		"__id": llx.StringData(netdb.HostsPath),
	})
	if err != nil {
		return nil, err
	}
	return r.(*mqlNetworkHosts), nil
}

func (c *mqlNetwork) services() (*mqlNetworkServices, error) {
	if isWindowsAsset(c.MqlRuntime.Connection.(shared.Connection)) {
		c.Services.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	r, err := CreateResource(c.MqlRuntime, "networkServices", map[string]*llx.RawData{
		"__id": llx.StringData(netdb.ServicesPath),
	})
	if err != nil {
		return nil, err
	}
	return r.(*mqlNetworkServices), nil
}

func (c *mqlNetwork) protocols() (*mqlNetworkProtocols, error) {
	if isWindowsAsset(c.MqlRuntime.Connection.(shared.Connection)) {
		c.Protocols.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	r, err := CreateResource(c.MqlRuntime, "networkProtocols", map[string]*llx.RawData{
		"__id": llx.StringData(netdb.ProtocolsPath),
	})
	if err != nil {
		return nil, err
	}
	return r.(*mqlNetworkProtocols), nil
}

func (c *mqlNetwork) resolver() (*mqlNetworkResolver, error) {
	if isWindowsAsset(c.MqlRuntime.Connection.(shared.Connection)) {
		c.Resolver.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	data, exists, err := readNetdbFile(c.MqlRuntime, netdb.ResolvConfPath)
	if err != nil {
		return nil, err
	}
	if !exists {
		c.Resolver.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	rc, err := netdb.ParseResolvConf(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	options := make(map[string]any, len(rc.Options))
	for k, v := range rc.Options {
		options[k] = v
	}
	r, err := CreateResource(c.MqlRuntime, "networkResolver", map[string]*llx.RawData{
		"__id":          llx.StringData(netdb.ResolvConfPath),
		"nameservers":   llx.ArrayData(llx.TArr2Raw(rc.Nameservers), types.String),
		"searchDomains": llx.ArrayData(llx.TArr2Raw(rc.SearchDomains), types.String),
		"options":       llx.MapData(options, types.String),
		"sortlist":      llx.ArrayData(llx.TArr2Raw(rc.Sortlist), types.String),
	})
	if err != nil {
		return nil, err
	}
	return r.(*mqlNetworkResolver), nil
}

func (r *mqlNetworkResolver) file() (*mqlFile, error) {
	return netdbFile(r.MqlRuntime, netdb.ResolvConfPath)
}

func (h *mqlNetworkHosts) file() (*mqlFile, error) {
	return netdbFile(h.MqlRuntime, netdb.HostsPath)
}

func (h *mqlNetworkHosts) list() ([]any, error) {
	data, exists, err := readNetdbFile(h.MqlRuntime, netdb.HostsPath)
	if err != nil {
		return nil, err
	}
	if !exists {
		return []any{}, nil
	}
	hosts, err := netdb.ParseHosts(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(hosts))
	for _, host := range hosts {
		// the ip type has no zone; the address without it is still the
		// address the names resolve to
		addr, err := netip.ParseAddr(host.IP)
		if err != nil {
			return nil, err
		}
		o, err := CreateResource(h.MqlRuntime, "networkHost", map[string]*llx.RawData{
			"__id":    llx.StringData(netdb.HostsPath + ":" + strconv.Itoa(host.Line)),
			"ip":      llx.IPData(llx.ParseIP(addr.WithZone("").String())),
			"name":    llx.StringData(host.Name),
			"aliases": llx.ArrayData(llx.TArr2Raw(host.Aliases), types.String),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, o)
	}
	return res, nil
}

func (s *mqlNetworkServices) file() (*mqlFile, error) {
	return netdbFile(s.MqlRuntime, netdb.ServicesPath)
}

func (s *mqlNetworkServices) list() ([]any, error) {
	data, exists, err := readNetdbFile(s.MqlRuntime, netdb.ServicesPath)
	if err != nil {
		return nil, err
	}
	if !exists {
		return []any{}, nil
	}
	services, err := netdb.ParseServices(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(services))
	for _, svc := range services {
		o, err := CreateResource(s.MqlRuntime, "networkService", map[string]*llx.RawData{
			"__id":     llx.StringData(netdb.ServicesPath + ":" + strconv.Itoa(svc.Line)),
			"name":     llx.StringData(svc.Name),
			"port":     llx.IntData(svc.Port),
			"protocol": llx.StringData(svc.Protocol),
			"aliases":  llx.ArrayData(llx.TArr2Raw(svc.Aliases), types.String),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, o)
	}
	return res, nil
}

func (p *mqlNetworkProtocols) file() (*mqlFile, error) {
	return netdbFile(p.MqlRuntime, netdb.ProtocolsPath)
}

func (p *mqlNetworkProtocols) list() ([]any, error) {
	data, exists, err := readNetdbFile(p.MqlRuntime, netdb.ProtocolsPath)
	if err != nil {
		return nil, err
	}
	if !exists {
		return []any{}, nil
	}
	protocols, err := netdb.ParseProtocols(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(protocols))
	for _, proto := range protocols {
		o, err := CreateResource(p.MqlRuntime, "networkProtocol", map[string]*llx.RawData{
			"__id":    llx.StringData(netdb.ProtocolsPath + ":" + strconv.Itoa(proto.Line)),
			"name":    llx.StringData(proto.Name),
			"number":  llx.IntData(proto.Number),
			"aliases": llx.ArrayData(llx.TArr2Raw(proto.Aliases), types.String),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, o)
	}
	return res, nil
}
