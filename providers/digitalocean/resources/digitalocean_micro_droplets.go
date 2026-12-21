// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/digitalocean/godo"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/digitalocean/connection"
	"go.mondoo.com/mql/types"
)

func (r *mqlDigitalocean) microDroplets() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	client := conn.Client()
	filter, err := newObjectFilter(conn)
	if err != nil {
		return nil, err
	}

	instances, err := paginate(context.Background(), client.MicroVMs.List)
	if err != nil {
		return nil, err
	}

	all := make([]any, 0, len(instances))
	for i := range instances {
		if filter.skipMicroDroplet(&instances[i]) {
			continue
		}
		res, err := newMicroDroplet(r.MqlRuntime, &instances[i])
		if err != nil {
			return nil, err
		}
		all = append(all, res)
	}
	return all, nil
}

type mqlDigitaloceanMicroDropletInternal struct {
	cacheForkedFrom   string
	cacheEgressPolicy *godo.MicroVMEgressPolicy
	cacheImageMounts  []godo.MicroVMImageMount
}

// newMicroDroplet creates the resource and keeps the id of the instance it
// was forked from, which forkedFrom resolves on demand.
func newMicroDroplet(runtime *plugin.Runtime, md *godo.MicroVM) (*mqlDigitaloceanMicroDroplet, error) {
	args, err := microDropletArgs(md)
	if err != nil {
		return nil, err
	}
	res, err := CreateResource(runtime, "digitalocean.microDroplet", args)
	if err != nil {
		return nil, err
	}
	mqlMd := res.(*mqlDigitaloceanMicroDroplet)
	mqlMd.cacheForkedFrom = md.ForkedFrom
	mqlMd.cacheEgressPolicy = md.EgressPolicy
	mqlMd.cacheImageMounts = md.ImageMounts
	return mqlMd, nil
}

func (r *mqlDigitaloceanMicroDroplet) forkedFrom() (*mqlDigitaloceanMicroDroplet, error) {
	if r.cacheForkedFrom == "" {
		r.ForkedFrom.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(r.MqlRuntime, "digitalocean.microDroplet", map[string]*llx.RawData{
		"id": llx.StringData(r.cacheForkedFrom),
	})
	if err != nil {
		// The source can be destroyed after the fork; forkId still records
		// that this instance was forked.
		if isDoNotFound(err) {
			r.ForkedFrom.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, err
	}
	return res.(*mqlDigitaloceanMicroDroplet), nil
}

// microDropletArgs maps a MicroVM to its MQL fields. DigitalOcean renamed the
// product from MicroDroplets to MicroVMs; the resource keeps its shipped name.
//
// The optional blocks are decoded to the reading that holds when they are
// absent rather than to a null: a MicroDroplet with no auto-pause block does
// not pause itself, and saying so as false keeps an assertion over these
// fields from passing on an instance nothing was read from.
func microDropletArgs(md *godo.MicroVM) (map[string]*llx.RawData, error) {
	id, err := resourceID("digitalocean.microDroplet", md.ID)
	if err != nil {
		return nil, err
	}

	autoPauseEnabled := false
	autoPauseIdleTimeout := ""
	if md.AutoPause != nil {
		autoPauseEnabled = md.AutoPause.Enabled != nil && *md.AutoPause.Enabled
		autoPauseIdleTimeout = md.AutoPause.IdleTimeout
	}

	image := ""
	if md.Source != nil {
		image = md.Source.OCIRef
	}

	vcpus, memoryMib, diskGb := microVMSizeArgs(md.Size)

	return map[string]*llx.RawData{
		"__id":                 llx.StringData(id),
		"id":                   llx.StringData(md.ID),
		"name":                 llx.StringData(md.Name),
		"region":               llx.StringData(md.Region),
		"state":                llx.StringData(string(md.State)),
		"size":                 llx.NilData,
		"vcpus":                vcpus,
		"memoryMib":            memoryMib,
		"diskGb":               diskGb,
		"ports":                llx.ArrayData(microVMPorts(md.Ports), types.Int),
		"urls":                 llx.ArrayData(microVMURLs(md.URLs), types.Dict),
		"httpProtocol":         llx.StringData(string(md.HTTPProtocol)),
		"tags":                 llx.ArrayData(toStringSlice(md.Tags), types.String),
		"failureReason":        llx.StringData(md.FailureReason),
		"networking":           llx.StringData(string(md.Networking)),
		"image":                llx.StringData(image),
		"endpoint":             llx.StringData(microVMEndpoint(md.URLs)),
		"autoPauseEnabled":     llx.BoolData(autoPauseEnabled),
		"autoPauseIdleTimeout": llx.StringData(autoPauseIdleTimeout),
		"autoResumeEnabled":    llx.BoolData(md.AutoResume != nil && *md.AutoResume),
		"egressDefaultAction":  llx.StringData(microVMEgressDefaultAction(md.EgressPolicy)),
		"egressRules":          llx.ArrayData(microVMEgressRules(md.EgressPolicy), types.Dict),
		"createdAt":            llx.TimeDataPtr(parseDoTime(md.Created)),
		"forkId":               microVMForkID(md.ForkID),
		"privileged":           llx.BoolData(md.Privileged),
	}, nil
}

// microVMForkID is null for an instance no fork created, where the API omits
// the field.
func microVMForkID(id string) *llx.RawData {
	if id == "" {
		return llx.NilData
	}
	return llx.StringData(id)
}

// microVMEgressDefaultAction returns what happens to outbound traffic no
// egress rule matches. An instance without a policy has unrestricted
// egress, which is reported as allow so it fails a check that requires
// deny. A policy that names no default action gets the API's default,
// deny.
func microVMEgressDefaultAction(p *godo.MicroVMEgressPolicy) string {
	if p == nil {
		return string(godo.MicroVMEgressActionAllow)
	}
	if p.DefaultAction == "" {
		return string(godo.MicroVMEgressActionDeny)
	}
	return strings.ToLower(string(p.DefaultAction))
}

// microVMEgressRules converts the allowed outbound destinations to dicts.
func microVMEgressRules(p *godo.MicroVMEgressPolicy) []any {
	if p == nil {
		return []any{}
	}
	out := make([]any, 0, len(p.Rules))
	for _, r := range p.Rules {
		out = append(out, map[string]any{
			"domain": r.Domain,
			"ip":     r.IP,
		})
	}
	return out
}

func initDigitaloceanMicroDroplet(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 1 {
		return args, nil, nil
	}
	conn := runtime.Connection.(*connection.DigitaloceanConnection)
	id := stringArg(args, "id")
	if id == "" {
		id = conn.Conf.Options[connection.OptionMicroDroplet]
	}
	if id == "" {
		return nil, nil, errors.New("digitalocean.microDroplet requires an id or a connected digitalocean-micro-droplet asset")
	}
	md, _, err := conn.Client().MicroVMs.Get(context.Background(), id)
	if err != nil {
		return nil, nil, err
	}
	// Returning no resource and no error here would have the runtime build a
	// blank MicroDroplet from the id alone, leaving every other field unset.
	if md == nil {
		return nil, nil, fmt.Errorf("digitalocean.microDroplet with id %q not found", id)
	}
	res, err := newMicroDroplet(runtime, md)
	if err != nil {
		return nil, nil, err
	}
	return nil, res, nil
}

// microDropletIsPublic reports whether an instance answers on an address
// reachable from the internet.
//
// Only a VPC placement makes an instance private. Every other value,
// including a mode the API does not name, counts as reachable, so an
// instance whose placement cannot be established is reported as exposed
// rather than quietly passing an exposure check.
func microDropletIsPublic(networking godo.MicroVMNetworking) bool {
	return !strings.EqualFold(string(networking), string(godo.MicroVMNetworkingVPC))
}

// microVMEndpoint returns the hostname the instance serves traffic on: the
// URL marked default, or the first one when none is.
func microVMEndpoint(urls []godo.MicroVMURL) string {
	for _, u := range urls {
		if u.Default {
			return u.Hostname
		}
	}
	if len(urls) > 0 {
		return urls[0].Hostname
	}
	return ""
}

func (r *mqlDigitaloceanMicroDroplet) isPublic() (bool, error) {
	return microDropletIsPublic(godo.MicroVMNetworking(r.Networking.Data)), nil
}

// microVMPorts converts the container ports an instance exposes.
func microVMPorts(ports []uint32) []any {
	out := make([]any, 0, len(ports))
	for _, p := range ports {
		out = append(out, int64(p))
	}
	return out
}

// microVMURLs converts the ingress URLs of an instance to dicts.
func microVMURLs(urls []godo.MicroVMURL) []any {
	out := make([]any, 0, len(urls))
	for _, u := range urls {
		out = append(out, map[string]any{
			"hostname": u.Hostname,
			"port":     int64(u.Port),
			"default":  u.Default,
			"status":   string(u.Status),
		})
	}
	return out
}

// accessTokens lists the instance's access tokens. The list endpoint is not
// paginated and returns metadata only; the token value exists solely in the
// create response.
func (r *mqlDigitaloceanMicroDroplet) accessTokens() ([]any, error) {
	if r.Id.Data == "" {
		return nil, errors.New("cannot list MicroDroplet access tokens without an id")
	}
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	tokens, _, err := conn.Client().MicroVMs.ListAccessTokens(context.Background(), r.Id.Data)
	if err != nil {
		// An instance deleted between the listing and this call answers 404,
		// which is genuinely no tokens. Denied and transient reads propagate.
		if isDoNotFound(err) {
			return []any{}, nil
		}
		return nil, classifyDoError(err)
	}
	out := make([]any, 0, len(tokens))
	for i := range tokens {
		args, err := microDropletAccessTokenArgs(r.Id.Data, &tokens[i])
		if err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "digitalocean.microDroplet.accessToken", args)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// microDropletAccessTokenArgs maps an access token's metadata to its MQL
// fields. Token ids are scoped to their instance in the API, so the cache
// key carries both. An empty expiry means the token never expires and stays
// null.
func microDropletAccessTokenArgs(microVMID string, t *godo.MicroVMAccessToken) (map[string]*llx.RawData, error) {
	id, err := resourceID("digitalocean.microDroplet.accessToken", microVMID, t.ID)
	if err != nil {
		return nil, err
	}
	return map[string]*llx.RawData{
		"__id":      llx.StringData(id),
		"id":        llx.StringData(t.ID),
		"name":      llx.StringData(t.Name),
		"createdAt": llx.TimeDataPtr(parseDoTime(t.Created)),
		"expiresAt": llx.TimeDataPtr(parseDoTime(t.ExpiresAt)),
	}, nil
}

// microVMEgressRuleArgs maps one allowed outbound destination. A rule sets
// either a domain or an address, which together identify it within the
// instance's policy.
func microVMEgressRuleArgs(instanceID string, r godo.MicroVMEgressRule) (map[string]*llx.RawData, error) {
	id, err := resourceID("digitalocean.microDroplet.egressRule", instanceID, "domain="+r.Domain, "ip="+r.IP)
	if err != nil {
		return nil, err
	}
	return map[string]*llx.RawData{
		"__id":   llx.StringData(id),
		"domain": stringOrNull(r.Domain),
		"ip":     stringOrNull(r.IP),
	}, nil
}

func (r *mqlDigitaloceanMicroDroplet) egressAllowRules() ([]any, error) {
	out := []any{}
	if r.cacheEgressPolicy == nil {
		return out, nil
	}
	for _, rule := range r.cacheEgressPolicy.Rules {
		if rule.Domain == "" && rule.IP == "" {
			continue
		}
		args, err := microVMEgressRuleArgs(r.Id.Data, rule)
		if err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "digitalocean.microDroplet.egressRule", args)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlDigitaloceanMicroDroplet) imageMounts() ([]any, error) {
	out := []any{}
	for _, m := range r.cacheImageMounts {
		if m.OCIRef == "" && m.Target == "" {
			continue
		}
		args, err := microVMImageMountArgs(r.Id.Data, m)
		if err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "digitalocean.microDroplet.imageMount", args)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// microVMImageMountArgs maps one read-only image mount. Two mounts cannot
// share a target path, but the image is part of the key as well so a
// malformed answer could not alias two mounts.
func microVMImageMountArgs(instanceID string, m godo.MicroVMImageMount) (map[string]*llx.RawData, error) {
	id, err := resourceID("digitalocean.microDroplet.imageMount", instanceID, "target="+m.Target, "image="+m.OCIRef)
	if err != nil {
		return nil, err
	}
	return map[string]*llx.RawData{
		"__id":   llx.StringData(id),
		"image":  stringOrNull(m.OCIRef),
		"target": stringOrNull(m.Target),
	}, nil
}
