// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	consulapi "github.com/hashicorp/consul/api"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/types"
)

// transparentProxyDict renders transparent proxy settings. An entry that sets
// none renders as an empty object.
func transparentProxyDict(tp *consulapi.TransparentProxyConfig) map[string]any {
	if tp == nil {
		return map[string]any{}
	}
	return map[string]any{
		"outboundListenerPort": int64(tp.OutboundListenerPort),
		"dialedDirectly":       tp.DialedDirectly,
	}
}

// exposeDict renders the paths a proxy exposes without mutual TLS.
func exposeDict(expose consulapi.ExposeConfig) map[string]any {
	paths := make([]any, 0, len(expose.Paths))
	for _, p := range expose.Paths {
		paths = append(paths, map[string]any{
			"path":          p.Path,
			"localPathPort": int64(p.LocalPathPort),
			"listenerPort":  int64(p.ListenerPort),
			"protocol":      p.Protocol,
		})
	}
	return map[string]any{
		"checks": expose.Checks,
		"paths":  paths,
	}
}

// destinationDict renders the terminating gateway destination of a service.
func destinationDict(dest *consulapi.DestinationConfig) map[string]any {
	if dest == nil {
		return map[string]any{}
	}
	return map[string]any{
		"addresses": convert.SliceAnyToInterface(dest.Addresses),
		"port":      int64(dest.Port),
	}
}

// proxyProtocol reads the default protocol out of the opaque proxy
// configuration. Only this key is read: the rest of the map is passed to Envoy
// verbatim and may carry anything an operator put there.
func proxyProtocol(config map[string]any) string {
	value, _ := config["protocol"].(string)
	return value
}

// configEntryID builds the cache key of a configuration entry from the
// dimensions it can repeat along.
func configEntryID(kind, partition, namespace, name string) string {
	return strings.Join([]string{
		kind,
		url.PathEscape(partition),
		url.PathEscape(namespace),
		url.PathEscape(name),
	}, "/")
}

// meshDirectional splits optional directional TLS settings into their parts.
func meshDirectional(cfg *consulapi.MeshDirectionalTLSConfig) (string, []any) {
	if cfg == nil {
		return "", []any{}
	}
	return cfg.TLSMinVersion, convert.SliceAnyToInterface(cfg.CipherSuites)
}

// listConfigEntries reads the configuration entries of one kind in every admin
// partition. Proxy-defaults and mesh entries are partition-wide singletons,
// living in the default namespace of their partition, so the call is scoped by
// partition alone.
func listConfigEntries(runtime *plugin.Runtime, kind string, wildcardNamespace bool, permission string) ([]consulapi.ConfigEntry, error) {
	client, err := consulClient(runtime)
	if err != nil {
		return nil, err
	}
	scopes, err := partitionScopes(runtime)
	if err != nil {
		return nil, err
	}

	var entries []consulapi.ConfigEntry
	for _, scope := range scopes {
		scoped, meta, err := client.ConfigEntries().List(kind, scope.queryOptions(wildcardNamespace))
		if err != nil {
			return nil, classifyError(err, permission)
		}
		if err := errResultsFiltered(meta, kind+" entries", permission); err != nil {
			return nil, err
		}
		entries = append(entries, scoped...)
	}
	return entries, nil
}

func (r *mqlConsulMesh) proxyDefaults() ([]any, error) {
	entries, err := listConfigEntries(r.MqlRuntime, consulapi.ProxyDefaults, false, "mesh:read")
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(entries))
	for _, entry := range entries {
		pd, ok := entry.(*consulapi.ProxyConfigEntry)
		if !ok || pd == nil {
			return nil, llx.MalformedData(fmt.Errorf("the Consul agent returned a %T for a proxy-defaults entry", entry))
		}

		meshGatewayMode := string(pd.MeshGateway.Mode)
		accessLogs := pd.AccessLogs != nil && pd.AccessLogs.Enabled

		mqlEntry, err := CreateResource(r.MqlRuntime, "consul.configEntry.proxyDefaults", map[string]*llx.RawData{
			"__id":              llx.StringData(configEntryID(consulapi.ProxyDefaults, pd.Partition, pd.Namespace, pd.Name)),
			"namespace":         llx.StringData(pd.Namespace),
			"partition":         llx.StringData(pd.Partition),
			"mode":              llx.StringData(string(pd.Mode)),
			"mutualTlsMode":     llx.StringData(string(pd.MutualTLSMode)),
			"protocol":          llx.StringData(proxyProtocol(pd.Config)),
			"meshGatewayMode":   llx.StringData(meshGatewayMode),
			"accessLogsEnabled": llx.BoolData(accessLogs),
			"transparentProxy":  llx.DictData(transparentProxyDict(pd.TransparentProxy)),
			"expose":            llx.DictData(exposeDict(pd.Expose)),
			"meta":              llx.MapData(convert.MapToInterfaceMap(pd.Meta), types.String),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlEntry)
	}
	return res, nil
}

func (r *mqlConsulMesh) meshConfigs() ([]any, error) {
	entries, err := listConfigEntries(r.MqlRuntime, consulapi.MeshConfig, false, "mesh:read")
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(entries))
	for _, entry := range entries {
		mesh, ok := entry.(*consulapi.MeshConfigEntry)
		if !ok || mesh == nil {
			return nil, llx.MalformedData(fmt.Errorf("the Consul agent returned a %T for a mesh entry", entry))
		}

		var incoming, outgoing *consulapi.MeshDirectionalTLSConfig
		if mesh.TLS != nil {
			incoming = mesh.TLS.Incoming
			outgoing = mesh.TLS.Outgoing
		}
		inMin, inCiphers := meshDirectional(incoming)
		outMin, outCiphers := meshDirectional(outgoing)

		sanitizeXFCC := false
		disablePathNormalization := false
		if mesh.HTTP != nil {
			sanitizeXFCC = mesh.HTTP.SanitizeXForwardedClientCert
			if mesh.HTTP.Incoming != nil && mesh.HTTP.Incoming.RequestNormalization != nil {
				disablePathNormalization = mesh.HTTP.Incoming.RequestNormalization.InsecureDisablePathNormalization
			}
		}
		peerThroughGateways := mesh.Peering != nil && mesh.Peering.PeerThroughMeshGateways

		mqlEntry, err := CreateResource(r.MqlRuntime, "consul.configEntry.mesh", map[string]*llx.RawData{
			"__id":                             llx.StringData(configEntryID(consulapi.MeshConfig, mesh.Partition, mesh.Namespace, consulapi.MeshConfigMesh)),
			"partition":                        llx.StringData(mesh.Partition),
			"meshDestinationsOnly":             llx.BoolData(mesh.TransparentProxy.MeshDestinationsOnly),
			"allowEnablingPermissiveMutualTls": llx.BoolData(mesh.AllowEnablingPermissiveMutualTLS),
			"validateClusters":                 llx.BoolData(mesh.ValidateClusters),
			"tlsIncomingMinVersion":            llx.StringData(inMin),
			"tlsIncomingCipherSuites":          llx.ArrayData(inCiphers, types.String),
			"tlsOutgoingMinVersion":            llx.StringData(outMin),
			"tlsOutgoingCipherSuites":          llx.ArrayData(outCiphers, types.String),
			"sanitizeXForwardedClientCert":     llx.BoolData(sanitizeXFCC),
			"pathNormalizationDisabled":        llx.BoolData(disablePathNormalization),
			"peerThroughMeshGateways":          llx.BoolData(peerThroughGateways),
			"meta":                             llx.MapData(convert.MapToInterfaceMap(mesh.Meta), types.String),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlEntry)
	}
	return res, nil
}

func (r *mqlConsulMesh) serviceDefaults() ([]any, error) {
	entries, err := listConfigEntries(r.MqlRuntime, consulapi.ServiceDefaults, true, "service:read")
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(entries))
	for _, entry := range entries {
		sd, ok := entry.(*consulapi.ServiceConfigEntry)
		if !ok || sd == nil {
			continue
		}
		mqlEntry, err := CreateResource(r.MqlRuntime, "consul.configEntry.serviceDefaults", map[string]*llx.RawData{
			"__id":                      llx.StringData(configEntryID(consulapi.ServiceDefaults, sd.Partition, sd.Namespace, sd.Name)),
			"name":                      llx.StringData(sd.Name),
			"namespace":                 llx.StringData(sd.Namespace),
			"partition":                 llx.StringData(sd.Partition),
			"protocol":                  llx.StringData(sd.Protocol),
			"mode":                      llx.StringData(string(sd.Mode)),
			"mutualTlsMode":             llx.StringData(string(sd.MutualTLSMode)),
			"meshGatewayMode":           llx.StringData(string(sd.MeshGateway.Mode)),
			"externalSni":               llx.StringData(sd.ExternalSNI),
			"maxInboundConnections":     llx.IntData(int64(sd.MaxInboundConnections)),
			"localConnectTimeoutMs":     llx.IntData(int64(sd.LocalConnectTimeoutMs)),
			"localRequestTimeoutMs":     llx.IntData(int64(sd.LocalRequestTimeoutMs)),
			"balanceInboundConnections": llx.StringData(sd.BalanceInboundConnections),
			"transparentProxy":          llx.DictData(transparentProxyDict(sd.TransparentProxy)),
			"destination":               llx.DictData(destinationDict(sd.Destination)),
			"meta":                      llx.MapData(convert.MapToInterfaceMap(sd.Meta), types.String),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlEntry)
	}
	return res, nil
}

func initConsulConfigEntryServiceDefaults(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	name, ok := stringArg(args, "name")
	if !ok {
		return nil, nil, errors.New("consul.configEntry.serviceDefaults requires a name")
	}
	res, err := CreateResource(runtime, "consul.mesh", map[string]*llx.RawData{})
	if err != nil {
		return nil, nil, err
	}
	entries := res.(*mqlConsulMesh).GetServiceDefaults()
	if entries.Error != nil {
		return nil, nil, entries.Error
	}
	var match []*mqlConsulConfigEntryServiceDefaults
	for _, item := range entries.Data {
		entry := item.(*mqlConsulConfigEntryServiceDefaults)
		if entry.Name.Data == name {
			match = append(match, entry)
		}
	}
	switch len(match) {
	case 0:
		return nil, nil, fmt.Errorf("consul.configEntry.serviceDefaults with name %q not found", name)
	case 1:
		return nil, match[0], nil
	default:
		return nil, nil, fmt.Errorf("consul.configEntry.serviceDefaults with name %q exists in several namespaces", name)
	}
}
