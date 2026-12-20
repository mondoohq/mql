// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"

	"go.mondoo.com/mql/llx"
)

func (r *mqlLinode) nodeBalancers() ([]any, error) {
	nbs, err := conn(r.MqlRuntime).Client().ListNodeBalancers(ctx(), allPages())
	if err != nil {
		return nil, classifyError(err, scopeNodeBalancers)
	}
	out := make([]any, 0, len(nbs))
	for i := range nbs {
		nb := nbs[i]
		res, err := CreateResource(r.MqlRuntime, "linode.nodeBalancer", map[string]*llx.RawData{
			"__id":               llx.StringData(fmt.Sprintf("linode.nodeBalancer/%d", nb.ID)),
			"id":                 llx.IntData(nb.ID),
			"label":              llx.StringDataPtr(nb.Label),
			"region":             llx.StringData(nb.Region),
			"hostname":           llx.StringDataPtr(nb.Hostname),
			"ipv4":               llx.StringDataPtr(nb.IPv4),
			"ipv6":               llx.StringDataPtr(nb.IPv6),
			"clientConnThrottle": llx.IntData(nb.ClientConnThrottle),
			"type":               optString(string(nb.Type)),
			"tags":               strArrayData(nb.Tags),
			"createdAt":          llx.TimeDataPtr(nb.Created),
			"updatedAt":          llx.TimeDataPtr(nb.Updated),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlLinodeNodeBalancer) id() (string, error) {
	return fmt.Sprintf("linode.nodeBalancer/%d", r.Id.Data), nil
}

func (r *mqlLinodeNodeBalancer) configs() ([]any, error) {
	cfgs, err := conn(r.MqlRuntime).Client().ListNodeBalancerConfigs(ctx(), int(r.Id.Data), allPages())
	if err != nil {
		return nil, classifyError(err, scopeNodeBalancers)
	}
	out := make([]any, 0, len(cfgs))
	for i := range cfgs {
		c := cfgs[i]
		up, down := llx.NilData, llx.NilData
		if c.NodesStatus != nil {
			up = llx.IntData(c.NodesStatus.Up)
			down = llx.IntData(c.NodesStatus.Down)
		}
		// SSLCert and SSLKey are never read. The API redacts them on reads
		// anyway; the common name and fingerprint identify the certificate.
		res, err := CreateResource(r.MqlRuntime, "linode.nodeBalancer.config", map[string]*llx.RawData{
			"__id":                 llx.StringData(nodeBalancerConfigID(r.Id.Data, int64(c.ID))),
			"id":                   llx.IntData(c.ID),
			"port":                 llx.IntData(c.Port),
			"protocol":             llx.StringData(string(c.Protocol)),
			"proxyProtocol":        optString(string(c.ProxyProtocol)),
			"algorithm":            optString(string(c.Algorithm)),
			"stickiness":           optString(string(c.Stickiness)),
			"check":                optString(string(c.Check)),
			"checkIntervalSeconds": llx.IntData(c.CheckInterval),
			"checkTimeoutSeconds":  llx.IntData(c.CheckTimeout),
			"checkAttempts":        llx.IntData(c.CheckAttempts),
			"checkPath":            llx.StringData(c.CheckPath),
			"checkPassive":         llx.BoolData(c.CheckPassive),
			"cipherSuite":          optString(string(c.CipherSuite)),
			"sslCommonName":        llx.StringData(c.SSLCommonName),
			"sslFingerprint":       llx.StringData(c.SSLFingerprint),
			"nodesUp":              up,
			"nodesDown":            down,
		})
		if err != nil {
			return nil, err
		}
		res.(*mqlLinodeNodeBalancerConfig).cacheNodeBalancerID = r.Id.Data
		out = append(out, res)
	}
	return out, nil
}

type mqlLinodeNodeBalancerConfigInternal struct {
	cacheNodeBalancerID int64
}

// nodeBalancerConfigID is the cache id of a NodeBalancer config, scoped by its
// NodeBalancer.
func nodeBalancerConfigID(nodeBalancerID, configID int64) string {
	return fmt.Sprintf("linode.nodeBalancer/%d/config/%d", nodeBalancerID, configID)
}

func (r *mqlLinodeNodeBalancerConfig) id() (string, error) {
	return nodeBalancerConfigID(r.cacheNodeBalancerID, r.Id.Data), nil
}

// firewalls reads the NodeBalancer's firewalls from the reverse index over
// the account's firewall list, so it costs no call beyond that list.
func (r *mqlLinodeNodeBalancer) firewalls() ([]any, error) {
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return rt.firewallsOfNodeBalancer(r.Id.Data)
}
