// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	clb "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/clb/v20180317"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
)

func clbTestClient(t *testing.T, api *fakeAPI) *clb.Client {
	t.Helper()
	c, err := clb.NewClient(common.NewCredential("AKIDtest", "test"), "ap-guangzhou", api.profile())
	require.NoError(t, err)
	return c
}

// clbTargetsFixture decodes a DescribeTargets response through the SDK, so
// the JSON names of every field read are exercised.
func clbTargetsFixture(t *testing.T, listenerIDs []string, body string) []*clb.ListenerBackend {
	t.Helper()
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		require.Equal(t, "DescribeTargets", action)
		return body
	})
	backends, err := fetchTargets(clbTestClient(t, api), "lb-example1", listenerIDs)
	require.NoError(t, err)
	return backends
}

func TestFetchTargetsBatches(t *testing.T) {
	// Synthetic: a load balancer with 45 listeners, one more than two
	// requests of 20 listener IDs can name; no target showed this.
	ids := make([]string, 45)
	for i := range ids {
		ids[i] = fmt.Sprintf("lbl-%02d", i)
	}
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		require.Equal(t, "DescribeTargets", action)
		assert.Equal(t, "lb-example1", params["LoadBalancerId"])
		asked, _ := params["ListenerIds"].([]any)
		listeners := make([]string, 0, len(asked))
		for _, id := range asked {
			listeners = append(listeners, fmt.Sprintf(`{"ListenerId":%q,"Protocol":"TCP","Targets":[{"Type":"CVM","InstanceId":"ins-example1","Port":80}]}`, id))
		}
		return `{"Listeners":[` + strings.Join(listeners, ",") + `],"RequestId":"r"}`
	})
	backends, err := fetchTargets(clbTestClient(t, api), "lb-example1", ids)
	require.NoError(t, err)

	require.Len(t, api.calls, 3)
	sizes := []int{}
	for _, call := range api.calls {
		asked, _ := call.params["ListenerIds"].([]any)
		sizes = append(sizes, len(asked))
	}
	assert.Equal(t, []int{20, 20, 5}, sizes)
	require.Len(t, backends, 45)
	assert.Equal(t, "lbl-00", *backends[0].ListenerId)
	assert.Equal(t, "lbl-44", *backends[44].ListenerId)
}

func TestFetchTargetsIgnoredListenerIDs(t *testing.T) {
	// Synthetic: a service that ignores the listener IDs and answers every
	// request with the same two listeners, one of them never asked for, plus
	// a null entry; no target showed this.
	ids := make([]string, 25)
	for i := range ids {
		ids[i] = fmt.Sprintf("lbl-%02d", i)
	}
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		return `{"Listeners":[null,{"ListenerId":"lbl-00","Targets":[{"InstanceId":"ins-example1"}]},
			{"ListenerId":"lbl-other","Targets":[{"InstanceId":"ins-example2"}]}],"RequestId":"r"}`
	})
	backends, err := fetchTargets(clbTestClient(t, api), "lb-example1", ids)
	require.NoError(t, err)
	require.Len(t, api.calls, 2)
	// The listener the first request named is kept once; the second request
	// did not name it, and no request named the other one.
	require.Len(t, backends, 1)
	assert.Equal(t, "lbl-00", *backends[0].ListenerId)
}

func TestFetchTargetsNoListeners(t *testing.T) {
	// Synthetic: a load balancer without listeners has no backends and needs
	// no request; no target showed this.
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		t.Fatalf("unexpected action %s", action)
		return ""
	})
	backends, err := fetchTargets(clbTestClient(t, api), "lb-example1", nil)
	require.NoError(t, err)
	assert.Empty(t, backends)
	assert.Empty(t, api.calls)
}

func TestFetchTargetsError(t *testing.T) {
	// Synthetic: a refused request is an error, not an empty backend list.
	// The error shape is the SDK's error response; no target showed this.
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		return `{"Error":{"Code":"UnauthorizedOperation","Message":"not authorized"},"RequestId":"r"}`
	})
	_, err := fetchTargets(clbTestClient(t, api), "lb-example1", []string{"lbl-tcp"})
	require.Error(t, err)
	code, ok := sdkErrorCode(err)
	require.True(t, ok)
	assert.Equal(t, "UnauthorizedOperation", code)
}

// clbTargetsBody is a DescribeTargets answer with a TCP listener that binds
// two backends itself, a second TCP listener that binds the same instance on
// the same port, and an HTTPS listener whose two rules bind backends.
const clbTargetsBody = `{"Listeners":[
	{"ListenerId":"lbl-tcp","Protocol":"TCP","Port":22,"Rules":null,"Targets":[
		{"Type":"CVM","InstanceId":"ins-example1","InstanceName":"web-1","Port":22,"Weight":10,
		 "PublicIpAddresses":["203.0.113.10"],"PrivateIpAddresses":["10.0.0.10"],
		 "RegisteredTime":"2024-01-01 08:00:00","EniId":"eni-example1","Tag":"blue","Zone":"ap-guangzhou-1"},
		{"Type":"ENI","InstanceId":"eni-example2","Port":22,"Weight":0,"PublicIpAddresses":[],"PrivateIpAddresses":["10.0.0.11"]},
		null]},
	{"ListenerId":"lbl-tcp2","Protocol":"TCP","Port":2222,"Targets":[
		{"Type":"CVM","InstanceId":"ins-example1","Port":22,"Weight":10,"PrivateIpAddresses":["10.0.0.10"]}]},
	{"ListenerId":"lbl-https","Protocol":"HTTPS","Port":443,"Targets":null,"Rules":[
		{"LocationId":"loc-app","Domain":"www.example.com","Url":"/","Targets":[
			{"Type":"CVM","InstanceId":"ins-example1","Port":8080,"Weight":10,"PrivateIpAddresses":["10.0.0.10"]},
			{"Type":"CVM","InstanceId":"ins-example1","Port":8081,"Weight":10,"PrivateIpAddresses":["10.0.0.10"]}]},
		null,
		{"LocationId":"loc-api","Domain":"www.example.com","Url":"/api","Targets":[
			{"Type":"CVM","InstanceId":"ins-example1","Port":8080,"Weight":10,"PrivateIpAddresses":["10.0.0.10"]},
			{"InstanceId":null,"Port":null}]},
		{"LocationId":"loc-empty","Targets":[]}]}],"RequestId":"r"}`

func TestClbBindings(t *testing.T) {
	// Synthetic: ListenerBackend, RuleTargets and Backend shapes from the SDK
	// models clb/v20180317 (tencentcloud-sdk-go v1.3.234); no target showed
	// this.
	backends := clbTargetsFixture(t, []string{"lbl-tcp", "lbl-tcp2", "lbl-https"}, clbTargetsBody)
	require.Len(t, backends, 3)
	bindings := clbBindings(append(backends, nil))
	require.Len(t, bindings, 7)

	where := []string{}
	for _, b := range bindings {
		where = append(where, b.listenerID+"|"+b.locationID+"|"+strVal(b.backend.InstanceId))
	}
	assert.Equal(t, []string{
		// Bound to the listener itself: no rule.
		"lbl-tcp||ins-example1",
		"lbl-tcp||eni-example2",
		// The same instance on a second listener is a second binding.
		"lbl-tcp2||ins-example1",
		// Bound through a forwarding rule.
		"lbl-https|loc-app|ins-example1",
		"lbl-https|loc-app|ins-example1",
		"lbl-https|loc-api|ins-example1",
		"lbl-https|loc-api|",
	}, where)

	// Every dimension a backend repeats along is in the ID: the listener,
	// the rule, and the port all tell bindings of one instance apart.
	ids := map[string]bool{}
	for _, b := range bindings {
		ids[clbTargetID("ap-guangzhou/lb-example1", b)] = true
	}
	assert.Len(t, ids, 7)
}

func TestClbTargetID(t *testing.T) {
	// Synthetic: bindings that differ in one dimension only; no target
	// showed this.
	port := int64(80)
	backend := func() *clb.Backend {
		return &clb.Backend{
			Type: strPtr("CVM"), InstanceId: strPtr("ins-example1"), EniId: strPtr("eni-example1"),
			PrivateIpAddresses: []*string{strPtr("10.0.0.10"), nil, strPtr("10.0.0.20")}, Port: &port,
		}
	}
	base := clbBinding{listenerID: "lbl-a", locationID: "loc-a", backend: backend()}
	baseID := clbTargetID("ap-guangzhou/lb-example1", base)
	assert.Equal(t, "tencentcloud.clb.target/ap-guangzhou/lb-example1/lbl-a/loc-a/CVM/ins-example1/eni-example1/10.0.0.10,10.0.0.20/80", baseID)

	otherPort := int64(81)
	variants := map[string]func() (string, clbBinding){
		"region":        func() (string, clbBinding) { return "ap-shanghai/lb-example1", base },
		"load balancer": func() (string, clbBinding) { return "ap-guangzhou/lb-example2", base },
		"listener": func() (string, clbBinding) {
			return "ap-guangzhou/lb-example1", clbBinding{listenerID: "lbl-b", locationID: "loc-a", backend: backend()}
		},
		"rule": func() (string, clbBinding) {
			return "ap-guangzhou/lb-example1", clbBinding{listenerID: "lbl-a", backend: backend()}
		},
		"type": func() (string, clbBinding) { b := backend(); b.Type = strPtr("ENI"); return variant(base, b) },
		"instance": func() (string, clbBinding) {
			b := backend()
			b.InstanceId = strPtr("ins-example2")
			return variant(base, b)
		},
		"eni": func() (string, clbBinding) { b := backend(); b.EniId = strPtr("eni-example2"); return variant(base, b) },
		"private ip": func() (string, clbBinding) {
			b := backend()
			b.PrivateIpAddresses = []*string{strPtr("10.0.0.10")}
			return variant(base, b)
		},
		"port": func() (string, clbBinding) { b := backend(); b.Port = &otherPort; return variant(base, b) },
	}
	for name, build := range variants {
		scope, b := build()
		assert.NotEqual(t, baseID, clbTargetID(scope, b), name)
	}

	// A backend that reports nothing still has an ID that names its place.
	assert.Equal(t, "tencentcloud.clb.target/ap-guangzhou/lb-example1/lbl-a//////",
		clbTargetID("ap-guangzhou/lb-example1", clbBinding{listenerID: "lbl-a", backend: &clb.Backend{}}))
}

func variant(base clbBinding, b *clb.Backend) (string, clbBinding) {
	return "ap-guangzhou/lb-example1", clbBinding{listenerID: base.listenerID, locationID: base.locationID, backend: b}
}

func TestClbTargetArgs(t *testing.T) {
	// Synthetic: Backend shapes from the SDK model clb/v20180317.Backend: a
	// CVM backend with every field, an ENI backend with an empty public
	// address list, and a backend that reports nothing; no target showed
	// this.
	bindings := clbBindings(clbTargetsFixture(t, []string{"lbl-tcp", "lbl-tcp2", "lbl-https"}, clbTargetsBody))
	require.Len(t, bindings, 7)

	full := clbTargetArgs("ap-guangzhou/lb-example1", bindings[0])
	assert.Equal(t, "CVM", full["type"].Value)
	assert.Equal(t, "ins-example1", full["instanceId"].Value)
	assert.Equal(t, "web-1", full["instanceName"].Value)
	assert.Equal(t, int64(22), full["port"].Value)
	assert.Equal(t, int64(10), full["weight"].Value)
	assert.Equal(t, []any{"10.0.0.10"}, full["privateIpAddresses"].Value)
	assert.Equal(t, []any{"203.0.113.10"}, full["publicIpAddresses"].Value)
	assert.Equal(t, true, full["hasPublicIpAddress"].Value)
	assert.Equal(t, "eni-example1", full["eniId"].Value)
	assert.Equal(t, "blue", full["tag"].Value)
	assert.Equal(t, "ap-guangzhou-1", full["zone"].Value)
	// 08:00 China Standard Time is midnight UTC.
	assert.Equal(t, "2024-01-01T00:00:00Z", full["registeredAt"].Value.(*time.Time).Format(time.RFC3339))

	eni := clbTargetArgs("ap-guangzhou/lb-example1", bindings[1])
	assert.Equal(t, "ENI", eni["type"].Value)
	// A weight of 0 is a value, not an absent weight.
	assert.Equal(t, int64(0), eni["weight"].Value)
	assert.Equal(t, false, eni["hasPublicIpAddress"].Value)
	assert.Equal(t, []any{}, eni["publicIpAddresses"].Value)
	assert.Nil(t, eni["registeredAt"].Value)
	assert.Nil(t, eni["instanceName"].Value)
	assert.Nil(t, eni["eniId"].Value)
	assert.Nil(t, eni["tag"].Value)
	assert.Nil(t, eni["zone"].Value)

	// A backend that reports nothing: every value is null, never zero or
	// false.
	bare := clbTargetArgs("ap-guangzhou/lb-example1", bindings[6])
	for _, field := range []string{"type", "instanceId", "port", "weight", "hasPublicIpAddress", "registeredAt"} {
		assert.Nil(t, bare[field].Value, field)
	}
	assert.Equal(t, []any{}, bare["privateIpAddresses"].Value)
}

func TestClbHasPublicIP(t *testing.T) {
	// Synthetic: an address, an empty list, a list of empty entries, and no
	// list; no target showed this.
	assert.Equal(t, true, *clbHasPublicIP([]*string{nil, strPtr("203.0.113.10")}))
	assert.Equal(t, false, *clbHasPublicIP([]*string{}))
	assert.Equal(t, false, *clbHasPublicIP([]*string{nil, strPtr("")}))
	assert.Nil(t, clbHasPublicIP(nil))
}

func TestClbFilterTargets(t *testing.T) {
	// Synthetic: the bindings of one load balancer, two bound to a TCP
	// listener itself, two through rules of an HTTPS listener; no target
	// showed this.
	target := func(listenerID, locationID string) *mqlTencentcloudClbTarget {
		return &mqlTencentcloudClbTarget{mqlTencentcloudClbTargetInternal: mqlTencentcloudClbTargetInternal{
			cacheListenerID: listenerID, cacheLocationID: locationID,
		}}
	}
	tcp1, tcp2 := target("lbl-tcp", ""), target("lbl-tcp", "")
	app, api := target("lbl-https", "loc-app"), target("lbl-https", "loc-api")
	all := []any{tcp1, app, tcp2, api, "not a target"}

	// A listener lists its own backends and those of all its rules.
	assert.Equal(t, []any{tcp1, tcp2}, clbFilterTargets(all, "lbl-tcp", "", true))
	assert.Equal(t, []any{app, api}, clbFilterTargets(all, "lbl-https", "", true))
	// A rule lists only the backends bound through it.
	assert.Equal(t, []any{api}, clbFilterTargets(all, "lbl-https", "loc-api", false))
	// A rule ID on another listener matches nothing.
	assert.Empty(t, clbFilterTargets(all, "lbl-tcp", "loc-api", false))
	assert.Empty(t, clbFilterTargets(all, "lbl-none", "", true))

	// A listener that no load balancer listed is an error, not an empty
	// backend list.
	_, err := clbTargetsOf(nil, "lbl-tcp", "", true)
	assert.ErrorIs(t, err, errClbNoLoadBalancer)
}
