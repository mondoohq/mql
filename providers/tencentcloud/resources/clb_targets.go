// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"strconv"
	"strings"

	clb "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/clb/v20180317"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/tencentcloud/connection"
	"go.mondoo.com/mql/types"
)

// The backends bound to the listeners and forwarding rules of a load
// balancer.

// clbTargetsListenerBatch is the number of listener IDs one DescribeTargets
// request takes.
const clbTargetsListenerBatch = 20

// fetchTargets reads the backends bound to the given listeners of a load
// balancer. DescribeTargets does not page; it takes up to 20 listener IDs per
// request, so the listeners are asked for in batches. Only the listeners a
// request named are kept, each once, so a service that ignores the listener
// IDs cannot multiply its answer by the number of batches.
func fetchTargets(c *clb.Client, lbID string, listenerIDs []string) ([]*clb.ListenerBackend, error) {
	res := []*clb.ListenerBackend{}
	seen := map[string]bool{}
	for start := 0; start < len(listenerIDs); start += clbTargetsListenerBatch {
		batch := listenerIDs[start:min(start+clbTargetsListenerBatch, len(listenerIDs))]
		asked := make(map[string]bool, len(batch))
		for _, id := range batch {
			asked[id] = true
		}
		req := clb.NewDescribeTargetsRequest()
		req.LoadBalancerId = common.StringPtr(lbID)
		req.ListenerIds = common.StringPtrs(batch)
		resp, err := c.DescribeTargets(req)
		if err != nil {
			return nil, err
		}
		if resp.Response == nil {
			continue
		}
		for _, l := range resp.Response.Listeners {
			if l == nil {
				continue
			}
			id := strVal(l.ListenerId)
			if !asked[id] || seen[id] {
				continue
			}
			seen[id] = true
			res = append(res, l)
		}
	}
	return res, nil
}

// clbBinding is one backend bound to a listener (locationID is empty) or to a
// forwarding rule of a listener.
type clbBinding struct {
	listenerID string
	locationID string
	backend    *clb.Backend
}

// clbBindings flattens the DescribeTargets answer: the backends bound to each
// listener itself, then the ones bound to each of its forwarding rules.
func clbBindings(listeners []*clb.ListenerBackend) []clbBinding {
	res := []clbBinding{}
	for _, l := range listeners {
		if l == nil {
			continue
		}
		listenerID := strVal(l.ListenerId)
		for _, b := range l.Targets {
			if b != nil {
				res = append(res, clbBinding{listenerID: listenerID, backend: b})
			}
		}
		for _, rule := range l.Rules {
			if rule == nil {
				continue
			}
			for _, b := range rule.Targets {
				if b != nil {
					res = append(res, clbBinding{listenerID: listenerID, locationID: strVal(rule.LocationId), backend: b})
				}
			}
		}
	}
	return res
}

// clbHasPublicIP reports whether the address list holds an address. It is nil
// when the API reports no list, since that says nothing about the backend.
func clbHasPublicIP(addrs []*string) *bool {
	if addrs == nil {
		return nil
	}
	has := len(strSlice(addrs)) > 0
	return &has
}

// clbTargetID builds the ID of a binding from every dimension along which a
// backend can repeat: the load balancer (scope is region/loadBalancerId), the
// listener, the forwarding rule (empty for a listener binding), the backend
// type, its instance and network interface, its private addresses, and its
// port.
func clbTargetID(scope string, b clbBinding) string {
	ips := make([]string, 0, len(b.backend.PrivateIpAddresses))
	for _, ip := range strSlice(b.backend.PrivateIpAddresses) {
		ips = append(ips, ip.(string))
	}
	port := ""
	if b.backend.Port != nil {
		port = strconv.FormatInt(*b.backend.Port, 10)
	}
	return strings.Join([]string{
		"tencentcloud.clb.target", scope, b.listenerID, b.locationID,
		strVal(b.backend.Type), strVal(b.backend.InstanceId), strVal(b.backend.EniId), strings.Join(ips, ","), port,
	}, "/")
}

func clbTargetArgs(scope string, b clbBinding) map[string]*llx.RawData {
	t := b.backend
	return map[string]*llx.RawData{
		"__id":               llx.StringData(clbTargetID(scope, b)),
		"type":               llx.StringDataPtr(nonEmpty(t.Type)),
		"instanceId":         llx.StringDataPtr(nonEmpty(t.InstanceId)),
		"instanceName":       llx.StringDataPtr(nonEmpty(t.InstanceName)),
		"port":               llx.IntDataPtr(t.Port),
		"weight":             llx.IntDataPtr(t.Weight),
		"privateIpAddresses": llx.ArrayData(strSlice(t.PrivateIpAddresses), types.String),
		"publicIpAddresses":  llx.ArrayData(strSlice(t.PublicIpAddresses), types.String),
		"hasPublicIpAddress": llx.BoolDataPtr(clbHasPublicIP(t.PublicIpAddresses)),
		"eniId":              llx.StringDataPtr(nonEmpty(t.EniId)),
		"tag":                llx.StringDataPtr(nonEmpty(t.Tag)),
		"zone":               llx.StringDataPtr(nonEmpty(t.Zone)),
		"registeredAt":       llx.TimeDataPtr(parseTencentTime(t.RegisteredTime)),
	}
}

type mqlTencentcloudClbTargetInternal struct {
	// cacheListenerID and cacheLocationID name the listener and the forwarding
	// rule the backend is bound to; cacheLocationID is empty for a backend
	// bound to the listener itself.
	cacheListenerID string
	cacheLocationID string
	// lb is the load balancer that listed the binding.
	lb *mqlTencentcloudClbLoadBalancer
}

// targets asks for the backends of the listeners the load balancer has, so a
// load balancer without listeners costs no DescribeTargets call.
func (r *mqlTencentcloudClbLoadBalancer) targets() ([]any, error) {
	listeners := r.GetListeners()
	if listeners.Error != nil {
		return nil, listeners.Error
	}
	listenerIDs := make([]string, 0, len(listeners.Data))
	for _, l := range listeners.Data {
		if ml, ok := l.(*mqlTencentcloudClbListener); ok && ml.ListenerId.Data != "" {
			listenerIDs = append(listenerIDs, ml.ListenerId.Data)
		}
	}
	res := []any{}
	if len(listenerIDs) == 0 {
		return res, nil
	}
	client, err := r.MqlRuntime.Connection.(*connection.TencentcloudConnection).CLB(r.Region.Data)
	if err != nil {
		return nil, err
	}
	backends, err := fetchTargets(client, r.LoadBalancerId.Data, listenerIDs)
	if err != nil {
		return nil, classifyError(err, "clb:DescribeTargets")
	}
	scope := r.Region.Data + "/" + r.LoadBalancerId.Data
	for _, b := range clbBindings(backends) {
		created, err := CreateResource(r.MqlRuntime, "tencentcloud.clb.target", clbTargetArgs(scope, b))
		if err != nil {
			return nil, err
		}
		mt := created.(*mqlTencentcloudClbTarget)
		mt.cacheListenerID, mt.cacheLocationID, mt.lb = b.listenerID, b.locationID, r
		res = append(res, mt)
	}
	return res, nil
}

func (r *mqlTencentcloudClbLoadBalancer) targetCount() (int64, error) {
	targets := r.GetTargets()
	if targets.Error != nil {
		return 0, targets.Error
	}
	return int64(len(targets.Data)), nil
}

// errClbNoLoadBalancer is returned for a listener or rule that was not listed
// by a load balancer, whose backends cannot be read.
var errClbNoLoadBalancer = errors.New("the load balancer of the listener is not known")

// clbTargetsOf filters the bindings of a load balancer, which are read once,
// down to those of one listener. With allRules it keeps the listener's own
// backends and those of every forwarding rule; without, only the backends of
// the rule named by locationID.
func clbTargetsOf(lb *mqlTencentcloudClbLoadBalancer, listenerID, locationID string, allRules bool) ([]any, error) {
	if lb == nil {
		return nil, errClbNoLoadBalancer
	}
	targets := lb.GetTargets()
	if targets.Error != nil {
		return nil, targets.Error
	}
	return clbFilterTargets(targets.Data, listenerID, locationID, allRules), nil
}

func clbFilterTargets(all []any, listenerID, locationID string, allRules bool) []any {
	res := []any{}
	for _, t := range all {
		mt, ok := t.(*mqlTencentcloudClbTarget)
		if !ok || mt.cacheListenerID != listenerID {
			continue
		}
		if allRules || mt.cacheLocationID == locationID {
			res = append(res, mt)
		}
	}
	return res
}

func (r *mqlTencentcloudClbListener) targets() ([]any, error) {
	return clbTargetsOf(r.lb, r.ListenerId.Data, "", true)
}

func (r *mqlTencentcloudClbListenerRule) targets() ([]any, error) {
	if r.LocationId.Data == "" {
		// A rule without an ID cannot be told apart from a listener binding.
		return []any{}, nil
	}
	return clbTargetsOf(r.lb, r.cacheListenerID, r.LocationId.Data, false)
}

// clbBackendTypeCVM is the Backend.Type of a CVM instance, the one backend
// type whose instanceId names an entry of the CVM instance list.
const clbBackendTypeCVM = "CVM"

func (r *mqlTencentcloudClbTarget) instance() (*mqlTencentcloudCvmInstance, error) {
	if r.Type.Data == clbBackendTypeCVM && r.InstanceId.Data != "" {
		inst, err := instanceByID(r.MqlRuntime, r.InstanceId.Data)
		if err != nil {
			return nil, err
		}
		if inst != nil {
			return inst, nil
		}
	}
	r.Instance.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// clbListenerOf looks the listener of a binding up among the listeners the
// load balancer already listed. It is nil when the listener is not among
// them.
func (r *mqlTencentcloudClbTarget) clbListenerOf() (*mqlTencentcloudClbListener, error) {
	if r.lb == nil || r.cacheListenerID == "" {
		return nil, nil
	}
	listeners := r.lb.GetListeners()
	if listeners.Error != nil {
		return nil, listeners.Error
	}
	for _, l := range listeners.Data {
		if ml, ok := l.(*mqlTencentcloudClbListener); ok && ml.ListenerId.Data == r.cacheListenerID {
			return ml, nil
		}
	}
	return nil, nil
}

func (r *mqlTencentcloudClbTarget) listener() (*mqlTencentcloudClbListener, error) {
	l, err := r.clbListenerOf()
	if err != nil {
		return nil, err
	}
	if l == nil {
		r.Listener.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return l, nil
}

// rule resolves the forwarding rule among the rules the listener listing
// already returned, so it costs no API call.
func (r *mqlTencentcloudClbTarget) rule() (*mqlTencentcloudClbListenerRule, error) {
	if r.cacheLocationID != "" {
		l, err := r.clbListenerOf()
		if err != nil {
			return nil, err
		}
		if l != nil {
			rules := l.GetRules()
			if rules.Error != nil {
				return nil, rules.Error
			}
			for _, candidate := range rules.Data {
				if mr, ok := candidate.(*mqlTencentcloudClbListenerRule); ok && mr.LocationId.Data == r.cacheLocationID {
					return mr, nil
				}
			}
		}
	}
	r.Rule.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}
