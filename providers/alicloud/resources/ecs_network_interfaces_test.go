// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	ecsclient "github.com/alibabacloud-go/ecs-20140526/v7/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// decodeEcsNetworkInterface reads one NetworkInterfaceSet entry the way the
// SDK decodes a DescribeNetworkInterfaces response body.
func decodeEcsNetworkInterface(t *testing.T, raw string) *ecsNetworkInterface {
	t.Helper()
	var body ecsclient.DescribeNetworkInterfacesResponseBody
	require.NoError(t, json.Unmarshal([]byte(`{"NetworkInterfaceSets":{"NetworkInterfaceSet":[`+raw+`]}}`), &body))
	require.Len(t, body.NetworkInterfaceSets.NetworkInterfaceSet, 1)
	return body.NetworkInterfaceSets.NetworkInterfaceSet[0]
}

// A secondary interface with every block the mapping reads. The IDs and the
// addresses are placeholders, the addresses from the documentation ranges.
const ecsNetworkInterfaceFull = `{
	"NetworkInterfaceId": "eni-secondary",
	"NetworkInterfaceName": "ingress",
	"Description": "second interface",
	"ZoneId": "cn-hangzhou-g",
	"Type": "Secondary",
	"Status": "InUse",
	"MacAddress": "00:16:3e:00:00:01",
	"PrivateIpAddress": "192.0.2.10",
	"InstanceId": "i-attached",
	"VpcId": "vpc-example",
	"VSwitchId": "vsw-example",
	"ResourceGroupId": "rg-example",
	"OwnerId": "1234567890",
	"CreationTime": "2024-05-06T07:08:09Z",
	"DeleteOnRelease": false,
	"ServiceManaged": false,
	"ServiceID": 42,
	"AssociatedPublicIp": {"PublicIpAddress": "203.0.113.10", "AllocationId": "eip-primary"},
	"PrivateIpSets": {"PrivateIpSet": [
		{"PrivateIpAddress": "192.0.2.10", "Primary": true,
			"AssociatedPublicIp": {"PublicIpAddress": "203.0.113.10", "AllocationId": "eip-primary"}},
		null,
		{"PrivateIpAddress": "192.0.2.11", "Primary": false,
			"AssociatedPublicIp": {"PublicIpAddress": "203.0.113.11", "AllocationId": "eip-secondary"}},
		{"PrivateIpAddress": "192.0.2.12", "Primary": false},
		{}
	]},
	"Ipv6Sets": {"Ipv6Set": [{"Ipv6Address": "2001:db8::1"}, null, {}, {"Ipv6Address": "2001:db8::2"}, {"Ipv6Address": "2001:db8::1"}]},
	"SecurityGroupIds": {"SecurityGroupId": ["sg-b", "sg-a", "sg-b"]},
	"Tags": {"Tag": [{"TagKey": "env", "TagValue": "prod"}, null, {"TagKey": "owner"}, {"TagValue": "no-key"}]}
}`

func TestEcsNetworkInterfaceArgs(t *testing.T) {
	// Synthetic: shape from the SDK response model; no live account was
	// available. A mistyped struct tag or a swapped field fails here.
	t.Run("every mapped field", func(t *testing.T) {
		args := ecsNetworkInterfaceArgs("cn-hangzhou", decodeEcsNetworkInterface(t, ecsNetworkInterfaceFull))

		assert.Equal(t, "cn-hangzhou/eni-secondary", args["__id"].Value)
		assert.Equal(t, "eni-secondary", args["networkInterfaceId"].Value)
		assert.Equal(t, "ingress", args["name"].Value)
		assert.Equal(t, "second interface", args["description"].Value)
		assert.Equal(t, "cn-hangzhou", args["regionId"].Value)
		assert.Equal(t, "cn-hangzhou-g", args["zoneId"].Value)
		assert.Equal(t, "Secondary", args["type"].Value)
		assert.Equal(t, "InUse", args["status"].Value)
		assert.Equal(t, "00:16:3e:00:00:01", args["macAddress"].Value)
		assert.Equal(t, "192.0.2.10", args["privateIpAddress"].Value)
		assert.Equal(t, []any{"192.0.2.10", "192.0.2.11", "192.0.2.12"}, args["privateIpAddresses"].Value)
		assert.Equal(t, []any{"2001:db8::1", "2001:db8::2"}, args["ipv6Addresses"].Value)
		assert.Equal(t, "203.0.113.10", args["publicIpAddress"].Value)
		assert.Equal(t, []any{"203.0.113.10", "203.0.113.11"}, args["publicIpAddresses"].Value)
		assert.Equal(t, int64(42), args["serviceId"].Value)
		assert.Equal(t, "1234567890", args["ownerId"].Value)
		assert.Equal(t, map[string]any{"env": "prod", "owner": ""}, args["tags"].Value)

		created, ok := args["createdAt"].Value.(*time.Time)
		require.True(t, ok)
		assert.Equal(t, time.Date(2024, 5, 6, 7, 8, 9, 0, time.UTC), created.UTC())
	})

	// Synthetic: an explicit false is a reported fact and must not read null.
	t.Run("reported false stays false", func(t *testing.T) {
		args := ecsNetworkInterfaceArgs("cn-hangzhou", decodeEcsNetworkInterface(t, ecsNetworkInterfaceFull))
		assert.Equal(t, false, args["deleteOnRelease"].Value)
		assert.Equal(t, false, args["serviceManaged"].Value)
	})

	// Synthetic: true must not be read from the neighbouring flag.
	t.Run("the two flags are read apart", func(t *testing.T) {
		args := ecsNetworkInterfaceArgs("cn-hangzhou",
			decodeEcsNetworkInterface(t, `{"NetworkInterfaceId": "eni-1", "DeleteOnRelease": true, "ServiceManaged": false}`))
		assert.Equal(t, true, args["deleteOnRelease"].Value)
		assert.Equal(t, false, args["serviceManaged"].Value)

		args = ecsNetworkInterfaceArgs("cn-hangzhou",
			decodeEcsNetworkInterface(t, `{"NetworkInterfaceId": "eni-1", "DeleteOnRelease": false, "ServiceManaged": true}`))
		assert.Equal(t, false, args["deleteOnRelease"].Value)
		assert.Equal(t, true, args["serviceManaged"].Value)
	})

	// Synthetic: a record with nothing but its ID. What the API left out reads
	// null, never false, zero or year 1; no target showed this.
	t.Run("absent values stay null", func(t *testing.T) {
		args := ecsNetworkInterfaceArgs("cn-hangzhou", decodeEcsNetworkInterface(t, `{"NetworkInterfaceId": "eni-bare"}`))
		for _, field := range []string{
			"name", "description", "zoneId", "type", "status", "macAddress", "privateIpAddress",
			"publicIpAddress", "deleteOnRelease", "serviceManaged", "serviceId", "ownerId", "createdAt",
		} {
			assert.Nil(t, args[field].Value, field)
		}
		assert.Equal(t, []any{}, args["privateIpAddresses"].Value)
		assert.Equal(t, []any{}, args["ipv6Addresses"].Value)
		assert.Equal(t, []any{}, args["publicIpAddresses"].Value)
		assert.Equal(t, map[string]any{}, args["tags"].Value)
	})

	// Synthetic: an empty AssociatedPublicIp block, or one with an empty
	// address, is no public IP address; no target showed this.
	t.Run("empty public IP block is null", func(t *testing.T) {
		for _, raw := range []string{
			`{"NetworkInterfaceId": "eni-1", "AssociatedPublicIp": {}}`,
			`{"NetworkInterfaceId": "eni-1", "AssociatedPublicIp": {"PublicIpAddress": ""}}`,
		} {
			args := ecsNetworkInterfaceArgs("cn-hangzhou", decodeEcsNetworkInterface(t, raw))
			assert.Nil(t, args["publicIpAddress"].Value)
			assert.Equal(t, []any{}, args["publicIpAddresses"].Value)
		}
	})
}

func TestEcsNetworkInterfacePublicIps(t *testing.T) {
	// Synthetic: the address of the interface is repeated on its primary
	// private IP address and must be listed once, ahead of the others.
	t.Run("interface and private IP addresses", func(t *testing.T) {
		addresses, allocations := ecsNetworkInterfacePublicIps(decodeEcsNetworkInterface(t, ecsNetworkInterfaceFull))
		assert.Equal(t, []string{"203.0.113.10", "203.0.113.11"}, addresses)
		assert.Equal(t, []string{"eip-primary", "eip-secondary"}, allocations)
	})

	// Synthetic: only a secondary private IP address has a public IP address,
	// so the interface itself reports none; no target showed this.
	t.Run("public IP on a secondary private IP only", func(t *testing.T) {
		nic := decodeEcsNetworkInterface(t, `{"NetworkInterfaceId": "eni-1", "PrivateIpSets": {"PrivateIpSet": [
			{"PrivateIpAddress": "192.0.2.10"},
			{"PrivateIpAddress": "192.0.2.11", "AssociatedPublicIp": {"PublicIpAddress": "203.0.113.11", "AllocationId": "eip-secondary"}}]}}`)
		addresses, allocations := ecsNetworkInterfacePublicIps(nic)
		assert.Equal(t, []string{"203.0.113.11"}, addresses)
		assert.Equal(t, []string{"eip-secondary"}, allocations)
		assert.Nil(t, ecsNetworkInterfaceArgs("cn-hangzhou", nic)["publicIpAddress"].Value)
	})

	// Synthetic: an interface without a public IP address.
	t.Run("none", func(t *testing.T) {
		addresses, allocations := ecsNetworkInterfacePublicIps(decodeEcsNetworkInterface(t, `{"NetworkInterfaceId": "eni-1"}`))
		assert.Empty(t, addresses)
		assert.Empty(t, allocations)
	})
}

// testEcsNetworkInterface builds an interface the way the lister leaves it.
func testEcsNetworkInterface(region, id, instanceID string) *mqlAlicloudEcsNetworkInterface {
	nic := &mqlAlicloudEcsNetworkInterface{}
	nic.NetworkInterfaceId = plugin.TValue[string]{Data: id, State: plugin.StateIsSet}
	nic.cacheRegion = region
	nic.cacheInstanceID = instanceID
	return nic
}

func TestEcsNetworkInterfacesAttachedTo(t *testing.T) {
	// Synthetic: no live account was available. The same instance ID in a
	// second region, another instance and an unattached interface must stay
	// out of the result.
	primary := testEcsNetworkInterface("cn-hangzhou", "eni-primary", "i-1")
	secondary := testEcsNetworkInterface("cn-hangzhou", "eni-secondary", "i-1")
	nics := []any{
		primary,
		testEcsNetworkInterface("cn-hangzhou", "eni-other", "i-2"),
		testEcsNetworkInterface("cn-beijing", "eni-region", "i-1"),
		testEcsNetworkInterface("cn-hangzhou", "eni-free", ""),
		secondary,
	}

	assert.Equal(t, []any{primary, secondary}, ecsNetworkInterfacesAttachedTo(nics, "cn-hangzhou", "i-1"))
	assert.Empty(t, ecsNetworkInterfacesAttachedTo(nics, "cn-hangzhou", "i-none"))
	// Synthetic: an instance without an ID must not collect the unattached
	// interfaces.
	assert.Empty(t, ecsNetworkInterfacesAttachedTo(nics, "cn-hangzhou", ""))
}

func TestEcsSecurityGroupsWithIDs(t *testing.T) {
	group := func(region, id string) *mqlAlicloudEcsSecuritygroup {
		sg := &mqlAlicloudEcsSecuritygroup{}
		sg.RegionId = plugin.TValue[string]{Data: region, State: plugin.StateIsSet}
		sg.SecurityGroupId = plugin.TValue[string]{Data: id, State: plugin.StateIsSet}
		return sg
	}
	// Synthetic: no live account was available. A group with the same ID in
	// another region and a group the interface does not name must stay out,
	// and an ID the listing does not hold is left out.
	a, b := group("cn-hangzhou", "sg-a"), group("cn-hangzhou", "sg-b")
	groups := []any{a, group("cn-beijing", "sg-b"), group("cn-hangzhou", "sg-c"), b}

	assert.Equal(t, []any{b, a}, ecsSecurityGroupsWithIDs(groups, "cn-hangzhou", []string{"sg-b", "sg-gone", "sg-a"}))
	assert.Empty(t, ecsSecurityGroupsWithIDs(groups, "cn-shanghai", []string{"sg-a"}))
	assert.Empty(t, ecsSecurityGroupsWithIDs(groups, "cn-hangzhou", nil))
}

func TestVpcEipAddressesWithIDs(t *testing.T) {
	eip := func(region, id string) *mqlAlicloudVpcEipAddress {
		e := &mqlAlicloudVpcEipAddress{}
		e.AllocationId = plugin.TValue[string]{Data: id, State: plugin.StateIsSet}
		e.cacheRegion = region
		return e
	}
	// Synthetic: no live account was available.
	primary, secondary := eip("cn-hangzhou", "eip-primary"), eip("cn-hangzhou", "eip-secondary")
	eips := []any{secondary, eip("cn-beijing", "eip-primary"), eip("cn-hangzhou", "eip-other"), primary}

	assert.Equal(t, []any{primary, secondary},
		vpcEipAddressesWithIDs(eips, "cn-hangzhou", []string{"eip-primary", "eip-gone", "eip-secondary"}))
	assert.Empty(t, vpcEipAddressesWithIDs(eips, "cn-hangzhou", nil))
}

// TestEcsNetworkInterfaceWithoutReferences covers the accessors of an interface
// that names nothing. The interface has no runtime, so an accessor that went
// on to look something up would panic instead of answering.
func TestEcsNetworkInterfaceWithoutReferences(t *testing.T) {
	// Synthetic: an unattached interface; no target showed this.
	nic := testEcsNetworkInterface("cn-hangzhou", "eni-free", "")

	// a null resource has to say that it resolved, or the runtime asks again
	const null = plugin.StateIsSet | plugin.StateIsNull

	instance, err := nic.instance()
	require.NoError(t, err)
	assert.Nil(t, instance)
	assert.Equal(t, null, nic.Instance.State)

	vpc, err := nic.vpc()
	require.NoError(t, err)
	assert.Nil(t, vpc)
	assert.Equal(t, null, nic.Vpc.State)

	vswitch, err := nic.vswitch()
	require.NoError(t, err)
	assert.Nil(t, vswitch)
	assert.Equal(t, null, nic.Vswitch.State)

	groups, err := nic.securityGroups()
	require.NoError(t, err)
	assert.Equal(t, []any{}, groups)

	eips, err := nic.eips()
	require.NoError(t, err)
	assert.Equal(t, []any{}, eips)
}

// ecsRegion is an ECS client answered by handler, which gets the NextToken and
// the MaxResults the request carried.
func ecsRegion(t *testing.T, handler func(token, maxResults string) (int, string)) *ecsclient.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		status, body := handler(r.FormValue("NextToken"), r.FormValue("MaxResults"))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	client, err := ecsclient.NewClient(testOpenAPIConfig(srv))
	require.NoError(t, err)
	return client
}

func testEcs(clients map[string]*ecsclient.Client) *mqlAlicloudEcs {
	regions, byKey := []string{}, map[string]any{}
	for _, region := range []string{"cn-beijing", "cn-shanghai"} {
		if c, ok := clients[region]; ok {
			regions = append(regions, region)
			byKey["ecs/"+region] = c
		}
	}
	return &mqlAlicloudEcs{MqlRuntime: testRuntime(regions, byKey)}
}

// All responses below are synthetic, in the shape of the SDK response model;
// no live account was available.
func TestEcsNetworkInterfacesAcrossRegions(t *testing.T) {
	page := func(next string, nics ...string) string {
		body := `{"NextToken":"` + next + `","NetworkInterfaceSets":{"NetworkInterfaceSet":[`
		for i, nic := range nics {
			if i > 0 {
				body += ","
			}
			body += nic
		}
		return body + `]}}`
	}
	refused := func(string, string) (int, string) { return rdsFailure(403, "NoPermission") }

	t.Run("walks every page of every region", func(t *testing.T) {
		var sizes []string
		beijing := ecsRegion(t, func(token, maxResults string) (int, string) {
			sizes = append(sizes, maxResults)
			switch token {
			case "":
				return 200, page("second", `{"NetworkInterfaceId":"eni-1","InstanceId":"i-1","VpcId":"vpc-1","VSwitchId":"vsw-1",
					"ResourceGroupId":"rg-1","SecurityGroupIds":{"SecurityGroupId":["sg-1","sg-2"]},
					"Attachment":{"InstanceId":"i-other"},
					"AssociatedPublicIp":{"PublicIpAddress":"203.0.113.10","AllocationId":"eip-1"}}`, `null`)
			case "second":
				return 200, page("", `{"NetworkInterfaceId":"eni-2"}`)
			}
			return rdsFailure(400, "InvalidParameter")
		})
		shanghai := ecsRegion(t, func(string, string) (int, string) {
			return 200, page("", `{"NetworkInterfaceId":"eni-1"}`)
		})

		v := testEcs(map[string]*ecsclient.Client{"cn-beijing": beijing, "cn-shanghai": shanghai}).GetNetworkInterfaces()
		require.NoError(t, v.Error)
		require.Len(t, v.Data, 3)
		assert.Equal(t, []string{"100", "100"}, sizes)

		// the same interface ID in two regions is two interfaces
		ids := []string{}
		for _, entry := range v.Data {
			nic := entry.(*mqlAlicloudEcsNetworkInterface)
			ids = append(ids, nic.RegionId.Data+"/"+nic.NetworkInterfaceId.Data)
		}
		assert.Equal(t, []string{"cn-beijing/eni-1", "cn-beijing/eni-2", "cn-shanghai/eni-1"}, ids)

		first := v.Data[0].(*mqlAlicloudEcsNetworkInterface)
		assert.Equal(t, "cn-beijing", first.cacheRegion)
		assert.Equal(t, "i-1", first.cacheInstanceID)
		assert.Equal(t, "vpc-1", first.cacheVpcID)
		assert.Equal(t, "vsw-1", first.cacheVswitchID)
		assert.Equal(t, "rg-1", first.cacheResourceGroupID)
		assert.Equal(t, []string{"sg-1", "sg-2"}, first.cacheSecurityGroupIDs)
		assert.Equal(t, []string{"eip-1"}, first.cacheEipAllocationIDs)

		bare := v.Data[1].(*mqlAlicloudEcsNetworkInterface)
		assert.Empty(t, bare.cacheInstanceID)
		assert.Empty(t, bare.cacheSecurityGroupIDs)
		assert.Empty(t, bare.cacheEipAllocationIDs)
	})

	t.Run("a refused region is skipped", func(t *testing.T) {
		answered := ecsRegion(t, func(string, string) (int, string) { return 200, page("", `{"NetworkInterfaceId":"eni-1"}`) })
		v := testEcs(map[string]*ecsclient.Client{"cn-beijing": ecsRegion(t, refused), "cn-shanghai": answered}).GetNetworkInterfaces()
		require.NoError(t, v.Error)
		assert.Len(t, v.Data, 1)
	})

	t.Run("a failed second page fails the list", func(t *testing.T) {
		beijing := ecsRegion(t, func(token, _ string) (int, string) {
			if token == "" {
				return 200, page("second", `{"NetworkInterfaceId":"eni-1"}`)
			}
			return rdsFailure(403, "NoPermission")
		})
		answered := ecsRegion(t, func(string, string) (int, string) { return 200, page("", `{"NetworkInterfaceId":"eni-2"}`) })
		v := testEcs(map[string]*ecsclient.Client{"cn-beijing": beijing, "cn-shanghai": answered}).GetNetworkInterfaces()
		require.Error(t, v.Error)
	})

	t.Run("an interface list feeds the instance", func(t *testing.T) {
		beijing := ecsRegion(t, func(string, string) (int, string) {
			return 200, page("",
				`{"NetworkInterfaceId":"eni-1","InstanceId":"i-1"}`,
				`{"NetworkInterfaceId":"eni-2","InstanceId":"i-2"}`,
				`{"NetworkInterfaceId":"eni-3","InstanceId":"i-1"}`,
				`{"NetworkInterfaceId":"eni-4"}`)
		})
		ecs := testEcs(map[string]*ecsclient.Client{"cn-beijing": beijing})
		inst := &mqlAlicloudEcsInstance{MqlRuntime: ecs.MqlRuntime}
		inst.RegionId = plugin.TValue[string]{Data: "cn-beijing", State: plugin.StateIsSet}
		inst.InstanceId = plugin.TValue[string]{Data: "i-1", State: plugin.StateIsSet}

		v := inst.GetNetworkInterfaces()
		require.NoError(t, v.Error)
		require.Len(t, v.Data, 2)
		assert.Equal(t, "eni-1", v.Data[0].(*mqlAlicloudEcsNetworkInterface).NetworkInterfaceId.Data)
		assert.Equal(t, "eni-3", v.Data[1].(*mqlAlicloudEcsNetworkInterface).NetworkInterfaceId.Data)
	})
}
