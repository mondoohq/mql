// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strconv"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/resources/bind9"
	"go.mondoo.com/mql/types"
)

type mqlBind9DnssecPolicyInternal struct {
	server *mqlBind9
}

// newBind9DnssecPolicy creates the resource for a declared policy, or for a
// built-in one when block is nil and builtin is true.
func (b *mqlBind9) newBind9DnssecPolicy(name string, builtin bool, block []bind9.Statement) (*mqlBind9DnssecPolicy, error) {
	policyID := b.confPath + "/dnssec-policy/" + name

	var parsed []bind9.PolicyKey
	params := map[string]any{}
	if builtin {
		parsed = bind9.BuiltinPolicyKeys(name)
	} else {
		parsed = bind9.PolicyKeys(block)
		for k, v := range bind9.Params(block) {
			params[k] = v
		}
	}

	keys := make([]any, 0, len(parsed))
	for i, k := range parsed {
		res, err := CreateResource(b.MqlRuntime, "bind9.dnssecPolicyKey", map[string]*llx.RawData{
			"__id":          llx.StringData(policyID + "/key/" + strconv.Itoa(i)),
			"role":          llx.StringData(k.Role),
			"algorithm":     llx.IntData(int64(k.Algorithm)),
			"algorithmName": llx.StringData(k.AlgorithmName),
			"length":        llx.IntData(int64(k.Length)),
			"lifetime":      llx.StringData(k.Lifetime),
			"keyStore":      llx.StringData(k.KeyStore),
		})
		if err != nil {
			return nil, err
		}
		keys = append(keys, res)
	}

	res, err := CreateResource(b.MqlRuntime, "bind9.dnssecPolicy", map[string]*llx.RawData{
		"__id":    llx.StringData(policyID),
		"name":    llx.StringData(name),
		"builtin": llx.BoolData(builtin),
		"keys":    llx.ArrayData(keys, types.Resource("bind9.dnssecPolicyKey")),
		"params":  llx.MapData(params, types.String),
	})
	if err != nil {
		return nil, err
	}
	policy := res.(*mqlBind9DnssecPolicy)
	policy.server = b
	return policy, nil
}

func (b *mqlBind9) dnssecPolicies() ([]any, error) {
	if err := b.parse(); err != nil {
		return nil, err
	}
	out := []any{}
	for _, p := range bind9.Find(b.cfg.Statements, "dnssec-policy") {
		if !p.IsBlock() {
			continue
		}
		policy, err := b.newBind9DnssecPolicy(p.Arg(0), false, p.Block)
		if err != nil {
			return nil, err
		}
		out = append(out, policy)
	}
	return out, nil
}

// policyByName returns the policy a zone's dnssec-policy names: a declared
// one, or a built-in one. nil means no policy applies.
func (b *mqlBind9) policyByName(name string) (*mqlBind9DnssecPolicy, error) {
	if name == "" || strings.EqualFold(name, bind9.PolicyNone) {
		return nil, nil
	}
	if bind9.IsBuiltinPolicy(name) {
		return b.newBind9DnssecPolicy(strings.ToLower(name), true, nil)
	}
	declared := b.GetDnssecPolicies()
	if declared.Error != nil {
		return nil, declared.Error
	}
	for _, p := range declared.Data {
		policy := p.(*mqlBind9DnssecPolicy)
		if policy.Name.Data == name {
			return policy, nil
		}
	}
	// named refuses to load a zone naming an undeclared policy.
	return nil, nil
}

func (z *mqlBind9Zone) dnssecPolicy() (*mqlBind9DnssecPolicy, error) {
	var policy *mqlBind9DnssecPolicy
	if z.server != nil {
		var err error
		policy, err = z.server.policyByName(z.policyName)
		if err != nil {
			return nil, err
		}
	}
	if policy == nil {
		z.DnssecPolicy.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return policy, nil
}

func (p *mqlBind9DnssecPolicy) zones() ([]any, error) {
	out := []any{}
	if p.server == nil {
		return out, nil
	}
	zones := p.server.GetZones()
	if zones.Error != nil {
		return nil, zones.Error
	}
	for _, z := range zones.Data {
		zone := z.(*mqlBind9Zone)
		if zone.policyName == p.Name.Data || (p.Builtin.Data && strings.EqualFold(zone.policyName, p.Name.Data)) {
			out = append(out, zone)
		}
	}
	return out, nil
}
