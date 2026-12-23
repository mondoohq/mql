// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"sort"
	"strconv"

	"github.com/hashicorp/nomad/api"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/nomad/connection"
	"go.mondoo.com/mql/types"
)

type mqlNomadAgentInternal struct {
	gossipEncrypted *bool
	memberName      string
}

func (r *mqlNomadAgent) id() (string, error) {
	return "nomad.agent", nil
}

func initNomadAgent(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	info, err := nomadConnection(runtime).AgentInfo()
	if err != nil {
		return nil, nil, err
	}
	args["name"] = llx.StringData(info.Name)
	args["region"] = llx.StringData(info.Region)
	args["datacenter"] = llx.StringData(info.Datacenter)
	args["version"] = llx.StringData(info.Version)
	args["serverEnabled"] = llx.BoolData(info.ServerEnabled)
	args["clientEnabled"] = llx.BoolData(info.ClientEnabled)
	args["devMode"] = llx.BoolData(info.DevMode)
	args["debugEnabled"] = llx.BoolData(info.EnableDebug)
	args["aclEnabled"] = llx.BoolData(info.ACLEnabled)
	args["aclTokenTtlSeconds"] = llx.IntData(seconds(info.ACLTokenTTL))
	args["aclTokenMinExpirationTtlSeconds"] = llx.IntData(seconds(info.ACLTokenMinExpirationTTL))
	args["aclTokenMaxExpirationTtlSeconds"] = llx.IntData(seconds(info.ACLTokenMaxExpirationTTL))
	args["httpAddresses"] = llx.NilData
	if info.HTTPAddresses != nil {
		args["httpAddresses"] = llx.ArrayData(convert.SliceAnyToInterface(info.HTTPAddresses), types.String)
	}
	args["tlsHttpEnabled"] = llx.BoolData(info.TLSHTTP)
	args["tlsRpcEnabled"] = llx.BoolData(info.TLSRPC)
	args["tlsVerifyServerHostname"] = llx.BoolData(info.TLSVerifyServerHostname)
	args["tlsVerifyHttpsClient"] = llx.BoolData(info.TLSVerifyHTTPSClient)
	args["tlsMinVersion"] = llx.StringData(info.TLSMinVersion)
	args["tlsRpcUpgradeMode"] = llx.BoolData(info.TLSRPCUpgradeMode)
	args["auditEnabled"] = llx.BoolData(info.AuditEnabled)
	args["bootstrapExpect"] = llx.IntData(info.BootstrapExpect)
	args["authoritativeRegion"] = llx.StringData(info.AuthoritativeRegion)

	res, err := CreateResource(runtime, "nomad.agent", args)
	if err != nil {
		return nil, nil, err
	}
	agent := res.(*mqlNomadAgent)
	agent.gossipEncrypted = info.GossipEncrypted
	if info.ServerEnabled {
		agent.memberName = info.MemberName
	}
	return nil, agent, nil
}

func (r *mqlNomadAgent) gossipEncryptionEnabled() (bool, error) {
	if r.gossipEncrypted == nil {
		r.GossipEncryptionEnabled.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *r.gossipEncrypted, nil
}

func (r *mqlNomadAgent) server() (*mqlNomadServer, error) {
	if r.memberName != "" {
		root, err := rootNomad(r.MqlRuntime)
		if err != nil {
			return nil, err
		}
		servers := root.GetServers()
		if servers.Error != nil {
			return nil, servers.Error
		}
		for _, s := range servers.Data {
			if srv := s.(*mqlNomadServer); srv.Name.Data == r.memberName {
				return srv, nil
			}
		}
	}
	r.Server.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (r *mqlNomadServer) id() (string, error) {
	return r.Name.Data, nil
}

func (r *mqlNomad) servers() ([]any, error) {
	members, err := nomadClient(r.MqlRuntime).Agent().Members()
	if err != nil {
		return nil, connection.Classify(err)
	}
	if members == nil {
		return []any{}, nil
	}
	list := members.Members
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	res := make([]any, 0, len(list))
	for _, m := range list {
		if m == nil {
			continue
		}
		srv, err := CreateResource(r.MqlRuntime, "nomad.server", serverArgs(m))
		if err != nil {
			return nil, err
		}
		res = append(res, srv)
	}
	return res, nil
}

// serverArgs reads a serf member. Nomad gossips its settings as tags, from
// nomad/serf.go: region, dc, build, raft_vsn, bootstrap and expect.
func serverArgs(m *api.AgentMember) map[string]*llx.RawData {
	tag := func(k string) string { return m.Tags[k] }
	expect, _ := strconv.ParseInt(tag("expect"), 10, 64)
	return map[string]*llx.RawData{
		"name":            llx.StringData(m.Name),
		"address":         llx.StringData(m.Addr),
		"port":            llx.IntData(int64(m.Port)),
		"status":          llx.StringData(m.Status),
		"region":          llx.StringData(tag("region")),
		"datacenter":      llx.StringData(tag("dc")),
		"version":         llx.StringData(tag("build")),
		"raftVersion":     llx.StringData(tag("raft_vsn")),
		"bootstrap":       llx.BoolData(tag("bootstrap") == "1"),
		"bootstrapExpect": llx.IntData(expect),
		"tags":            llx.MapData(stringMap(m.Tags), types.String),
	}
}
