// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	albclient "github.com/alibabacloud-go/alb-20200616/v2/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// All records in this file are synthetic, in the shape of the SDK response
// models; no live account was available. The IDs are placeholders and the
// addresses come from the documentation ranges.

// decodeAlbAcl reads one Acls entry the way the SDK decodes a ListAcls
// response body.
func decodeAlbAcl(t *testing.T, raw string) *albAcl {
	t.Helper()
	var body albclient.ListAclsResponseBody
	require.NoError(t, json.Unmarshal([]byte(`{"Acls":[`+raw+`]}`), &body))
	require.Len(t, body.Acls, 1)
	return body.Acls[0]
}

// decodeAlbListenerAttribute reads a GetListenerAttribute response body.
func decodeAlbListenerAttribute(t *testing.T, raw string) *albclient.GetListenerAttributeResponseBody {
	t.Helper()
	var body albclient.GetListenerAttributeResponseBody
	require.NoError(t, json.Unmarshal([]byte(raw), &body))
	return &body
}

func TestAlbAclArgs(t *testing.T) {
	// Synthetic: a mistyped struct tag or a swapped field fails here.
	t.Run("every mapped field", func(t *testing.T) {
		args := albAclArgs("cn-hangzhou", decodeAlbAcl(t, `{
			"AclId": "acl-office",
			"AclName": "office",
			"AclStatus": "Available",
			"AddressIPVersion": "IPv4",
			"CreateTime": "2024-05-06T07:08:09Z",
			"ResourceGroupId": "rg-example",
			"Tags": [{"Key": "env", "Value": "prod"}, null, {"Key": "owner"}, {"Value": "no-key"}]
		}`))

		assert.Equal(t, "cn-hangzhou/acl-office", args["__id"].Value)
		assert.Equal(t, "cn-hangzhou", args["regionId"].Value)
		assert.Equal(t, "acl-office", args["aclId"].Value)
		assert.Equal(t, "office", args["name"].Value)
		assert.Equal(t, "Available", args["status"].Value)
		assert.Equal(t, "IPv4", args["addressIpVersion"].Value)
		assert.Equal(t, map[string]any{"env": "prod", "owner": ""}, args["tags"].Value)

		created, ok := args["createdAt"].Value.(*time.Time)
		require.True(t, ok)
		assert.Equal(t, time.Date(2024, 5, 6, 7, 8, 9, 0, time.UTC), created.UTC())
	})

	// Synthetic: a record with nothing but its ID. What the API left out reads
	// null, never an empty string or year 1; no target showed this.
	t.Run("absent values stay null", func(t *testing.T) {
		args := albAclArgs("cn-hangzhou", decodeAlbAcl(t, `{"AclId": "acl-bare"}`))
		for _, field := range []string{"name", "status", "addressIpVersion", "createdAt"} {
			assert.Nil(t, args[field].Value, field)
		}
		assert.Equal(t, map[string]any{}, args["tags"].Value)
	})
}

// albAclEntriesPage decodes one ListAclEntries response body.
func albAclEntriesPage(t *testing.T, raw string) *albclient.ListAclEntriesResponseBody {
	t.Helper()
	var body albclient.ListAclEntriesResponseBody
	require.NoError(t, json.Unmarshal([]byte(raw), &body))
	return &body
}

func TestCollectAlbAclEntries(t *testing.T) {
	// Synthetic: two pages, with a null item, an item without a CIDR block and
	// an item with nothing but its CIDR block.
	t.Run("walks every page and skips entries without a CIDR block", func(t *testing.T) {
		var tokens []string
		entries, err := collectAlbAclEntries(func(token *string) (*albclient.ListAclEntriesResponseBody, error) {
			tokens = append(tokens, strDeref(token))
			if token == nil {
				return albAclEntriesPage(t, `{"NextToken": "second", "AclEntries": [
					{"Entry": "192.0.2.0/24", "Description": "office", "Status": "Available"},
					null,
					{"Description": "no block"},
					{"Entry": ""}]}`), nil
			}
			return albAclEntriesPage(t, `{"AclEntries": [{"Entry": "198.51.100.7/32"}]}`), nil
		})
		require.NoError(t, err)
		assert.Equal(t, []string{"", "second"}, tokens)
		assert.Equal(t, []any{"192.0.2.0/24", "198.51.100.7/32"}, albAclEntryCidrs(entries))
		assert.Equal(t, []any{
			map[string]any{"entry": "192.0.2.0/24", "description": "office", "status": "Available"},
			// a description or status the API left out is null, not ""
			map[string]any{"entry": "198.51.100.7/32", "description": nil, "status": nil},
		}, albAclEntryDetails(entries))
	})

	// Synthetic: a list without entries; no target showed this.
	t.Run("an empty list has no entries", func(t *testing.T) {
		entries, err := collectAlbAclEntries(func(*string) (*albclient.ListAclEntriesResponseBody, error) {
			return albAclEntriesPage(t, `{"AclEntries": []}`), nil
		})
		require.NoError(t, err)
		assert.Empty(t, entries)
		assert.Equal(t, []any{}, albAclEntryCidrs(entries))
		assert.Equal(t, []any{}, albAclEntryDetails(entries))
	})

	// Synthetic: an answer without a body.
	t.Run("a missing body ends the walk", func(t *testing.T) {
		entries, err := collectAlbAclEntries(func(*string) (*albclient.ListAclEntriesResponseBody, error) { return nil, nil })
		require.NoError(t, err)
		assert.Empty(t, entries)
	})

	// Synthetic: a service that keeps returning the same token must not loop.
	t.Run("a repeated token ends the walk", func(t *testing.T) {
		calls := 0
		entries, err := collectAlbAclEntries(func(*string) (*albclient.ListAclEntriesResponseBody, error) {
			calls++
			require.Less(t, calls, 5, "the walk does not end")
			return albAclEntriesPage(t, `{"NextToken": "same", "AclEntries": [{"Entry": "192.0.2.0/24"}]}`), nil
		})
		require.NoError(t, err)
		assert.Equal(t, 2, calls)
		assert.Len(t, entries, 2)
	})

	// Synthetic: half a list must not be reported as the list.
	t.Run("a failed second page fails the walk", func(t *testing.T) {
		failure := errors.New("second page failed")
		entries, err := collectAlbAclEntries(func(token *string) (*albclient.ListAclEntriesResponseBody, error) {
			if token == nil {
				return albAclEntriesPage(t, `{"NextToken": "second", "AclEntries": [{"Entry": "192.0.2.0/24"}]}`), nil
			}
			return nil, failure
		})
		require.ErrorIs(t, err, failure)
		assert.Nil(t, entries)
	})
}

func TestAlbAclRelatedListeners(t *testing.T) {
	decode := func(raw string) *albclient.ListAclRelationsResponseBody {
		var body albclient.ListAclRelationsResponseBody
		require.NoError(t, json.Unmarshal([]byte(raw), &body))
		return &body
	}

	// Synthetic: the relations of another list, a repeated listener and
	// listeners that miss one of their two IDs must stay out.
	t.Run("only the listeners of the wanted list", func(t *testing.T) {
		keys := albAclRelatedListeners(decode(`{"AclRelations": [
			{"AclId": "acl-other", "RelatedListeners": [{"ListenerId": "lsn-other", "LoadBalancerId": "alb-1"}]},
			null,
			{"AclId": "acl-office", "RelatedListeners": [
				{"ListenerId": "lsn-https", "LoadBalancerId": "alb-1", "Status": "Associated"},
				null,
				{"ListenerId": "lsn-http", "LoadBalancerId": "alb-2", "Status": "Dissociating"},
				{"ListenerId": "lsn-https", "LoadBalancerId": "alb-1"},
				{"ListenerId": "lsn-no-balancer"},
				{"LoadBalancerId": "alb-3"}]}]}`), "acl-office")
		assert.Equal(t, []albListenerKey{{"alb-1", "lsn-https"}, {"alb-2", "lsn-http"}}, keys)
	})

	// Synthetic: a list that no listener uses, and an answer without a body.
	t.Run("none", func(t *testing.T) {
		assert.Empty(t, albAclRelatedListeners(decode(`{"AclRelations": [{"AclId": "acl-office"}]}`), "acl-office"))
		assert.Empty(t, albAclRelatedListeners(decode(`{}`), "acl-office"))
		assert.Empty(t, albAclRelatedListeners(nil, "acl-office"))
	})
}

func TestAlbListenerAclConfig(t *testing.T) {
	// Synthetic: an allowlist of two lists, one named twice.
	t.Run("mode and lists", func(t *testing.T) {
		attr := decodeAlbListenerAttribute(t, `{"ListenerId": "lsn-https", "AclConfig": {"AclType": "White", "AclRelations": [
			{"AclId": "acl-b", "Status": "Associated"}, null, {"Status": "Associating"},
			{"AclId": "acl-a", "Status": "Associating"}, {"AclId": "acl-b"}]}}`)
		assert.Equal(t, "White", albListenerAclType(attr))
		assert.Equal(t, []string{"acl-b", "acl-a"}, albListenerAclIDs(attr))
	})

	// Synthetic: the mode is read from AclType and from nowhere else.
	t.Run("denylist", func(t *testing.T) {
		attr := decodeAlbListenerAttribute(t, `{"AclConfig": {"AclType": "Black", "AclRelations": [{"AclId": "acl-a"}]}}`)
		assert.Equal(t, "Black", albListenerAclType(attr))
	})

	// Synthetic: a listener without access control, in each shape the answer
	// can leave it out; no target showed this.
	t.Run("absent", func(t *testing.T) {
		for _, attr := range []*albclient.GetListenerAttributeResponseBody{
			nil,
			decodeAlbListenerAttribute(t, `{"ListenerId": "lsn-open"}`),
			decodeAlbListenerAttribute(t, `{"AclConfig": {}}`),
			decodeAlbListenerAttribute(t, `{"AclConfig": {"AclRelations": []}}`),
		} {
			assert.Empty(t, albListenerAclType(attr))
			assert.Empty(t, albListenerAclIDs(attr))
		}
	})
}

// testAlbAcl builds an access control list the way the lister leaves it.
func testAlbAcl(region, id string) *mqlAlicloudAlbAcl {
	acl := &mqlAlicloudAlbAcl{}
	acl.RegionId = plugin.TValue[string]{Data: region, State: plugin.StateIsSet}
	acl.AclId = plugin.TValue[string]{Data: id, State: plugin.StateIsSet}
	acl.cacheRegion = region
	return acl
}

func TestAlbAclsWithIDs(t *testing.T) {
	// Synthetic: a list with the same ID in another region and a list the
	// listener does not name must stay out, and an ID the listing does not
	// hold is left out.
	a, b := testAlbAcl("cn-hangzhou", "acl-a"), testAlbAcl("cn-hangzhou", "acl-b")
	acls := []any{a, testAlbAcl("cn-beijing", "acl-b"), testAlbAcl("cn-hangzhou", "acl-c"), b}

	assert.Equal(t, []any{b, a}, albAclsWithIDs(acls, "cn-hangzhou", []string{"acl-b", "acl-gone", "acl-a"}))
	assert.Empty(t, albAclsWithIDs(acls, "cn-shanghai", []string{"acl-a"}))
	assert.Empty(t, albAclsWithIDs(acls, "cn-hangzhou", nil))
}

func TestAlbLoadBalancerWithID(t *testing.T) {
	lb := func(region, id string) *mqlAlicloudAlbLoadBalancer {
		res := &mqlAlicloudAlbLoadBalancer{}
		res.region = region
		res.loadBalancerId = id
		return res
	}
	// Synthetic: the same load balancer ID in another region is another load
	// balancer.
	wanted := lb("cn-hangzhou", "alb-1")
	lbs := []any{lb("cn-beijing", "alb-1"), lb("cn-hangzhou", "alb-2"), wanted}

	assert.Same(t, wanted, albLoadBalancerWithID(lbs, "cn-hangzhou", "alb-1"))
	assert.Nil(t, albLoadBalancerWithID(lbs, "cn-hangzhou", "alb-gone"))
	assert.Nil(t, albLoadBalancerWithID(lbs, "cn-shanghai", "alb-1"))
}

// albRegion is an ALB client answered by handler, which gets the API action
// (the SDK sends it in the x-acs-action header) and the parameters the request
// carried.
func albRegion(t *testing.T, handler func(action string, params url.Values) (int, string)) *albclient.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, r.ParseForm())
		status, body := handler(r.Header.Get("x-acs-action"), r.Form)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	client, err := albclient.NewClient(testOpenAPIConfig(srv))
	require.NoError(t, err)
	return client
}

func testAlb(clients map[string]*albclient.Client) *mqlAlicloudAlb {
	regions, byKey := []string{}, map[string]any{}
	for _, region := range []string{"cn-beijing", "cn-shanghai"} {
		if c, ok := clients[region]; ok {
			regions = append(regions, region)
			byKey["alb/"+region] = c
		}
	}
	return &mqlAlicloudAlb{MqlRuntime: testRuntime(regions, byKey)}
}

func albRefused(string, url.Values) (int, string) { return rdsFailure(403, "NoPermission") }

func TestAlbAclsAcrossRegions(t *testing.T) {
	t.Run("walks every page of every region", func(t *testing.T) {
		var sizes []string
		beijing := albRegion(t, func(action string, params url.Values) (int, string) {
			require.Equal(t, "ListAcls", action)
			sizes = append(sizes, params.Get("MaxResults"))
			switch params.Get("NextToken") {
			case "":
				return 200, `{"NextToken":"second","Acls":[{"AclId":"acl-1","AclName":"office","ResourceGroupId":"rg-1"},null,{"AclName":"no-id"}]}`
			case "second":
				return 200, `{"Acls":[{"AclId":"acl-2"}]}`
			}
			return rdsFailure(400, "InvalidParameter")
		})
		shanghai := albRegion(t, func(string, url.Values) (int, string) { return 200, `{"Acls":[{"AclId":"acl-1"}]}` })

		v := testAlb(map[string]*albclient.Client{"cn-beijing": beijing, "cn-shanghai": shanghai}).GetAcls()
		require.NoError(t, v.Error)
		assert.Equal(t, []string{"100", "100"}, sizes)

		// the same list ID in two regions is two lists
		ids := []string{}
		for _, entry := range v.Data {
			acl := entry.(*mqlAlicloudAlbAcl)
			ids = append(ids, acl.cacheRegion+"/"+acl.AclId.Data)
		}
		assert.Equal(t, []string{"cn-beijing/acl-1", "cn-beijing/acl-2", "cn-shanghai/acl-1"}, ids)

		first := v.Data[0].(*mqlAlicloudAlbAcl)
		assert.Equal(t, "office", first.Name.Data)
		assert.Equal(t, "rg-1", first.cacheResourceGroupID)
		assert.Empty(t, v.Data[1].(*mqlAlicloudAlbAcl).cacheResourceGroupID)
	})

	t.Run("a refused region is skipped", func(t *testing.T) {
		answered := albRegion(t, func(string, url.Values) (int, string) { return 200, `{"Acls":[{"AclId":"acl-1"}]}` })
		v := testAlb(map[string]*albclient.Client{"cn-beijing": albRegion(t, albRefused), "cn-shanghai": answered}).GetAcls()
		require.NoError(t, v.Error)
		assert.Len(t, v.Data, 1)
	})

	t.Run("a failed second page fails the list", func(t *testing.T) {
		beijing := albRegion(t, func(_ string, params url.Values) (int, string) {
			if params.Get("NextToken") == "" {
				return 200, `{"NextToken":"second","Acls":[{"AclId":"acl-1"}]}`
			}
			return rdsFailure(403, "NoPermission")
		})
		answered := albRegion(t, func(string, url.Values) (int, string) { return 200, `{"Acls":[{"AclId":"acl-2"}]}` })
		v := testAlb(map[string]*albclient.Client{"cn-beijing": beijing, "cn-shanghai": answered}).GetAcls()
		require.Error(t, v.Error)
	})
}

// albAclIn returns the one access control list the region's listing holds.
func albAclIn(t *testing.T, client *albclient.Client) *mqlAlicloudAlbAcl {
	t.Helper()
	v := testAlb(map[string]*albclient.Client{"cn-beijing": client}).GetAcls()
	require.NoError(t, v.Error)
	require.Len(t, v.Data, 1)
	return v.Data[0].(*mqlAlicloudAlbAcl)
}

const albOneAcl = `{"Acls":[{"AclId":"acl-1"}]}`

func TestAlbAclEntryFields(t *testing.T) {
	// entries answers ListAclEntries with the given blocks.
	entries := func(calls *int, blocks ...string) func(string, url.Values) (int, string) {
		return func(action string, params url.Values) (int, string) {
			if action == "ListAcls" {
				return 200, albOneAcl
			}
			require.Equal(t, "ListAclEntries", action)
			require.Equal(t, "acl-1", params.Get("AclId"))
			*calls++
			body := `{"AclEntries":[`
			for i, block := range blocks {
				if i > 0 {
					body += ","
				}
				body += `{"Entry":"` + block + `","Status":"Available"}`
			}
			return 200, body + `]}`
		}
	}

	// Synthetic: the three fields share one walk of the entries.
	t.Run("a restricted list", func(t *testing.T) {
		calls := 0
		acl := albAclIn(t, albRegion(t, entries(&calls, "192.0.2.0/24", "198.51.100.7/32")))

		list := acl.GetEntries()
		require.NoError(t, list.Error)
		assert.Equal(t, []any{"192.0.2.0/24", "198.51.100.7/32"}, list.Data)
		assert.Equal(t, int64(2), acl.GetEntryCount().Data)
		assert.False(t, acl.GetAllowsAllAddresses().Data)
		details := acl.GetEntryDetails()
		require.NoError(t, details.Error)
		assert.Equal(t, map[string]any{"entry": "192.0.2.0/24", "description": nil, "status": "Available"}, details.Data[0])
		assert.Equal(t, 1, calls)
	})

	// Synthetic: one block for everything, and two halves that add up to it.
	t.Run("a list that covers every address", func(t *testing.T) {
		for _, blocks := range [][]string{{"192.0.2.0/24", "0.0.0.0/0"}, {"::/0"}, {"0.0.0.0/1", "128.0.0.0/1"}} {
			calls := 0
			acl := albAclIn(t, albRegion(t, entries(&calls, blocks...)))
			v := acl.GetAllowsAllAddresses()
			require.NoError(t, v.Error)
			assert.True(t, v.Data, blocks)
		}
	})

	// Synthetic: a list without entries covers nothing and counts zero.
	t.Run("an empty list", func(t *testing.T) {
		calls := 0
		acl := albAclIn(t, albRegion(t, entries(&calls)))
		assert.Equal(t, []any{}, acl.GetEntries().Data)
		count := acl.GetEntryCount()
		require.NoError(t, count.Error)
		assert.Equal(t, int64(0), count.Data)
		covers := acl.GetAllowsAllAddresses()
		require.NoError(t, covers.Error)
		assert.False(t, covers.Data)
	})

	// Synthetic: entries that may not be read are an error on every field that
	// reads them, never an empty list, a zero count or false.
	t.Run("a refusal is an error", func(t *testing.T) {
		acl := albAclIn(t, albRegion(t, func(action string, _ url.Values) (int, string) {
			if action == "ListAcls" {
				return 200, albOneAcl
			}
			return rdsFailure(403, "NoPermission")
		}))
		require.ErrorIs(t, acl.GetEntries().Error, llx.ErrForbidden)
		require.ErrorIs(t, acl.GetEntryDetails().Error, llx.ErrForbidden)
		require.ErrorIs(t, acl.GetEntryCount().Error, llx.ErrForbidden)
		require.ErrorIs(t, acl.GetAllowsAllAddresses().Error, llx.ErrForbidden)
	})

	// Synthetic: a failed walk is not kept, so the next field reads again.
	t.Run("a failed walk is not cached", func(t *testing.T) {
		calls := 0
		acl := albAclIn(t, albRegion(t, func(action string, _ url.Values) (int, string) {
			if action == "ListAcls" {
				return 200, albOneAcl
			}
			calls++
			if calls == 1 {
				return rdsFailure(403, "NoPermission")
			}
			return 200, `{"AclEntries":[{"Entry":"192.0.2.0/24"}]}`
		}))
		require.Error(t, acl.GetEntries().Error)
		count := acl.GetEntryCount()
		require.NoError(t, count.Error)
		assert.Equal(t, int64(1), count.Data)
	})
}

// testAlbListener builds a listener the way the lister leaves it.
func testAlbListener(runtime *plugin.Runtime, region, id string) *mqlAlicloudAlbListener {
	l := &mqlAlicloudAlbListener{MqlRuntime: runtime}
	l.region = region
	l.listenerId = id
	return l
}

func TestAlbListenerAccessControl(t *testing.T) {
	// answers serves the listing of the lists and the detail of one listener.
	answers := func(detail string) func(string, url.Values) (int, string) {
		return func(action string, params url.Values) (int, string) {
			switch action {
			case "ListAcls":
				return 200, `{"Acls":[{"AclId":"acl-a"},{"AclId":"acl-b"},{"AclId":"acl-c"}]}`
			case "GetListenerAttribute":
				require.Equal(t, "lsn-1", params.Get("ListenerId"))
				return 200, detail
			}
			return rdsFailure(400, "InvalidParameter")
		}
	}

	// Synthetic: the listener names two of the three lists of its region.
	t.Run("an allowlist", func(t *testing.T) {
		alb := testAlb(map[string]*albclient.Client{"cn-beijing": albRegion(t, answers(
			`{"ListenerId":"lsn-1","AclConfig":{"AclType":"White","AclRelations":[{"AclId":"acl-c"},{"AclId":"acl-a"},{"AclId":"acl-gone"}]}}`))})
		listener := testAlbListener(alb.MqlRuntime, "cn-beijing", "lsn-1")

		mode := listener.GetAclType()
		require.NoError(t, mode.Error)
		assert.False(t, mode.IsNull())
		assert.Equal(t, "White", mode.Data)

		acls := listener.GetAcls()
		require.NoError(t, acls.Error)
		ids := []string{}
		for _, entry := range acls.Data {
			ids = append(ids, entry.(*mqlAlicloudAlbAcl).AclId.Data)
		}
		assert.Equal(t, []string{"acl-c", "acl-a"}, ids)
	})

	// Synthetic: a listener without access control reports no mode. That is
	// null, not an empty string; no target showed this.
	t.Run("no access control", func(t *testing.T) {
		alb := testAlb(map[string]*albclient.Client{"cn-beijing": albRegion(t, answers(`{"ListenerId":"lsn-1"}`))})
		listener := testAlbListener(alb.MqlRuntime, "cn-beijing", "lsn-1")

		mode := listener.GetAclType()
		require.NoError(t, mode.Error)
		assert.True(t, mode.IsNull())

		acls := listener.GetAcls()
		require.NoError(t, acls.Error)
		assert.Equal(t, []any{}, acls.Data)
	})

	// Synthetic: a detail that may not be read is an error, never a listener
	// without access control.
	t.Run("a refused detail is an error", func(t *testing.T) {
		alb := testAlb(map[string]*albclient.Client{"cn-beijing": albRegion(t, albRefused)})
		listener := testAlbListener(alb.MqlRuntime, "cn-beijing", "lsn-1")
		require.ErrorIs(t, listener.GetAclType().Error, llx.ErrForbidden)
		require.ErrorIs(t, listener.GetAcls().Error, llx.ErrForbidden)
	})

	// Synthetic: lists that may not be listed are an error, never a listener
	// that names lists and has none.
	t.Run("refused lists are an error", func(t *testing.T) {
		alb := testAlb(map[string]*albclient.Client{"cn-beijing": albRegion(t, func(action string, _ url.Values) (int, string) {
			if action == "GetListenerAttribute" {
				return 200, `{"AclConfig":{"AclType":"Black","AclRelations":[{"AclId":"acl-a"}]}}`
			}
			return rdsFailure(503, "ServiceUnavailable")
		})})
		listener := testAlbListener(alb.MqlRuntime, "cn-beijing", "lsn-1")
		assert.Equal(t, "Black", listener.GetAclType().Data)
		require.Error(t, listener.GetAcls().Error)
	})
}

func TestAlbAclListeners(t *testing.T) {
	// answers serves one list, two load balancers with their listeners and the
	// given relations of the list.
	answers := func(relations string) func(string, url.Values) (int, string) {
		return func(action string, params url.Values) (int, string) {
			switch action {
			case "ListAcls":
				return 200, albOneAcl
			case "ListAclRelations":
				require.Equal(t, "acl-1", params.Get("AclIds.1"))
				return 200, relations
			case "ListLoadBalancers":
				return 200, `{"LoadBalancers":[{"LoadBalancerId":"alb-1"},{"LoadBalancerId":"alb-2"}]}`
			case "ListListeners":
				if params.Get("LoadBalancerIds.1") == "alb-1" {
					return 200, `{"Listeners":[{"ListenerId":"lsn-http","LoadBalancerId":"alb-1"},{"ListenerId":"lsn-https","LoadBalancerId":"alb-1"}]}`
				}
				return 200, `{"Listeners":[{"ListenerId":"lsn-quic","LoadBalancerId":"alb-2"}]}`
			}
			return rdsFailure(400, "InvalidParameter")
		}
	}

	// Synthetic: two listeners on two load balancers, one listener whose load
	// balancer the listing does not hold and one the load balancer no longer
	// has.
	t.Run("associated listeners", func(t *testing.T) {
		acl := albAclIn(t, albRegion(t, answers(`{"AclRelations":[{"AclId":"acl-1","RelatedListeners":[
			{"ListenerId":"lsn-https","LoadBalancerId":"alb-1","Status":"Associated"},
			{"ListenerId":"lsn-far","LoadBalancerId":"alb-gone"},
			{"ListenerId":"lsn-removed","LoadBalancerId":"alb-2"},
			{"ListenerId":"lsn-quic","LoadBalancerId":"alb-2","Status":"Associating"}]}]}`)))

		v := acl.GetListeners()
		require.NoError(t, v.Error)
		ids := []string{}
		for _, entry := range v.Data {
			l := entry.(*mqlAlicloudAlbListener)
			require.NotNil(t, l.parentLoadBalancer)
			ids = append(ids, l.parentLoadBalancer.loadBalancerId+"/"+l.listenerId)
		}
		assert.Equal(t, []string{"alb-1/lsn-https", "alb-2/lsn-quic"}, ids)
	})

	// Synthetic: a list that no listener uses.
	t.Run("unused", func(t *testing.T) {
		acl := albAclIn(t, albRegion(t, answers(`{"AclRelations":[{"AclId":"acl-1","RelatedListeners":[]}]}`)))
		v := acl.GetListeners()
		require.NoError(t, v.Error)
		assert.Equal(t, []any{}, v.Data)
	})

	// Synthetic: relations that may not be read are an error, never a list
	// that no listener uses.
	t.Run("a refusal is an error", func(t *testing.T) {
		acl := albAclIn(t, albRegion(t, func(action string, _ url.Values) (int, string) {
			if action == "ListAcls" {
				return 200, albOneAcl
			}
			return rdsFailure(403, "NoPermission")
		}))
		require.ErrorIs(t, acl.GetListeners().Error, llx.ErrForbidden)
	})
}
