// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/linode/linodego"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/linode/connection"
)

// apiRoutes maps an API path (without the /v4 prefix) to the JSON body the
// test server answers with. A path that is not listed fails the test, so a
// test also proves which calls a field makes.
type apiRoutes map[string]string

// apiCalls counts the requests per path.
type apiCalls struct {
	sync.Mutex
	n map[string]int
}

func (c *apiCalls) get(path string) int {
	c.Lock()
	defer c.Unlock()
	return c.n[path]
}

// page wraps items in the envelope every Linode list endpoint answers with.
func page(items ...string) string {
	return fmt.Sprintf(`{"data":[%s],"page":1,"pages":1,"results":%d}`, strings.Join(items, ","), len(items))
}

func testRuntime(t *testing.T, routes apiRoutes) (*plugin.Runtime, *apiCalls) {
	t.Helper()
	calls := &apiCalls{n: map[string]int{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/v4")
		calls.Lock()
		calls.n[path]++
		calls.Unlock()
		w.Header().Set("Content-Type", "application/json")
		body, ok := routes[path]
		if !ok {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"errors":[{"reason":"Not found"}]}`))
			return
		}
		// A body of the form "!403 {...}" answers with that status.
		if strings.HasPrefix(body, "!") && len(body) > 5 {
			status, _ := strconv.Atoi(body[1:4])
			w.WriteHeader(status)
			body = body[5:]
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)

	c, err := connection.NewLinodeConnection(0, &inventory.Asset{}, &inventory.Config{
		Options: map[string]string{connection.OPTION_TOKEN: "test-token", connection.OPTION_API_URL: srv.URL},
	})
	require.NoError(t, err)
	return plugin.NewRuntime(c, nil, false, CreateResource, NewResource, GetData, SetData, nil), calls
}

func testRoot(t *testing.T, routes apiRoutes) (*mqlLinode, *apiCalls) {
	t.Helper()
	runtime, calls := testRuntime(t, routes)
	r, err := root(runtime)
	require.NoError(t, err)
	return r, calls
}

func apiError(status int) error {
	return &linodego.Error{Code: status, Message: http.StatusText(status), Response: &http.Response{StatusCode: status, Header: http.Header{}}}
}

// Synthetic: one Linode API error per status class; no target showed these.
func TestClassifyError(t *testing.T) {
	t.Run("401 is unauthenticated", func(t *testing.T) {
		err := classifyError(apiError(401), scopeLinodes)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED, llx.KindOf(err))
	})
	t.Run("403 is forbidden and names the scope", func(t *testing.T) {
		err := classifyError(apiError(403), scopeFirewall)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))
		var lerr *llx.Error
		require.True(t, errors.As(err, &lerr))
		assert.Equal(t, []string{"firewall:read_only"}, lerr.Permissions)
	})
	t.Run("429 carries the retry hint", func(t *testing.T) {
		e := apiError(429).(*linodego.Error)
		e.Response.Header.Set("Retry-After", "7")
		err := classifyError(e, scopeLinodes)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS, llx.KindOf(err))
		var lerr *llx.Error
		require.True(t, errors.As(err, &lerr))
		assert.Equal(t, 7*time.Second, lerr.RetryAfter)
	})
	t.Run("5xx is unavailable", func(t *testing.T) {
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAVAILABLE, llx.KindOf(classifyError(apiError(503), scopeLinodes)))
	})
	t.Run("404 stays unclassified", func(t *testing.T) {
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(classifyError(apiError(404), scopeLinodes)))
	})
	t.Run("a transport failure is not mistaken for a refusal", func(t *testing.T) {
		err := classifyError(errors.New("dial tcp: connection refused"), scopeLinodes)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(err))
	})
	t.Run("nil stays nil", func(t *testing.T) {
		assert.NoError(t, classifyError(nil, scopeLinodes))
	})
}

func TestAccount(t *testing.T) {
	runtime, _ := testRuntime(t, apiRoutes{
		// Synthetic: from https://techdocs.akamai.com/linode-api/reference/get-account
		"/account": `{"active_since":"2018-01-01T00:01:01","billing_source":"linode","capabilities":["Linodes","NodeBalancers","Block Storage","Object Storage"],"company":"Linode LLC","country":"US","email":"john.smith@linode.com","euuid":"E1AF5EEC-526F-487D-B317EBEB34C87D71","first_name":"John","last_name":"Smith","phone":"215-555-1212","tax_id":"ATU99999999"}`,
		// Synthetic: from https://techdocs.akamai.com/linode-api/reference/get-account-settings
		"/account/settings": `{"backups_enabled":true,"interfaces_for_new_linodes":"linode_only","longview_subscription":null,"maintenance_policy":"linode/migrate","managed":false,"network_helper":false,"object_storage":"active"}`,
	})
	r, err := root(runtime)
	require.NoError(t, err)
	acc := r.GetAccount()
	require.NoError(t, acc.Error)
	a := acc.Data
	assert.Equal(t, "E1AF5EEC-526F-487D-B317EBEB34C87D71", a.Euuid.Data)
	assert.Equal(t, "Linode LLC", a.Company.Data)
	assert.Equal(t, "linode", a.BillingSource.Data)
	assert.Equal(t, 2018, a.ActivatedAt.Data.Year())
	assert.Equal(t, []any{"Linodes", "NodeBalancers", "Block Storage", "Object Storage"}, a.Capabilities.Data)
	assert.True(t, a.BackupsEnabled.Data)
	assert.False(t, a.ManagedEnabled.Data)
	assert.False(t, a.NetworkHelperEnabled.Data)
	assert.True(t, a.LongviewSubscription.IsNull(), "a null subscription stays null")
	assert.Equal(t, "active", a.ObjectStorageStatus.Data)
	assert.Equal(t, "linode_only", a.InterfacesForNewLinodes.Data)
	assert.Equal(t, "linode/migrate", a.MaintenancePolicy.Data)
}

// Synthetic: a token without account:read_only gets 403 on /account.
func TestAccountRefused(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"errors":[{"reason":"Unauthorized"}]}`))
	}))
	t.Cleanup(srv.Close)
	c, err := connection.NewLinodeConnection(0, &inventory.Asset{}, &inventory.Config{
		Options: map[string]string{connection.OPTION_TOKEN: "t", connection.OPTION_API_URL: srv.URL},
	})
	require.NoError(t, err)
	runtime := plugin.NewRuntime(c, nil, false, CreateResource, NewResource, GetData, SetData, nil)

	_, err = NewResource(runtime, "linode.account", map[string]*llx.RawData{})
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))
}

// Synthetic: the account of TestAccount with firewall settings shaped after
// https://techdocs.akamai.com/linode-api/reference/get-firewall-settings: a
// different default per kind, none for NodeBalancers.
var defaultFirewallRoutes = apiRoutes{
	"/account":          `{"euuid":"E1AF5EEC-526F-487D-B317EBEB34C87D71","company":"Linode LLC"}`,
	"/account/settings": `{"backups_enabled":true}`,
	"/networking/firewalls": page(
		`{"id":10,"label":"fw10","status":"enabled","rules":{},"entities":[]}`,
		`{"id":11,"label":"fw11","status":"enabled","rules":{},"entities":[]}`,
		`{"id":12,"label":"fw12","status":"disabled","rules":{},"entities":[]}`,
	),
}

func testAccount(t *testing.T, settings string) (*mqlLinodeAccount, *apiCalls) {
	t.Helper()
	routes := apiRoutes{"/networking/firewalls/settings": settings}
	for k, v := range defaultFirewallRoutes {
		routes[k] = v
	}
	r, calls := testRoot(t, routes)
	acc := r.GetAccount()
	require.NoError(t, acc.Error)
	return acc.Data, calls
}

func TestAccountDefaultFirewalls(t *testing.T) {
	a, calls := testAccount(t, `{"default_firewall_ids":{"linode":10,"nodebalancer":null,"public_interface":12,"vpc_interface":11}}`)

	inst := a.GetDefaultInstanceFirewall()
	require.NoError(t, inst.Error)
	require.NotNil(t, inst.Data)
	assert.Equal(t, int64(10), inst.Data.Id.Data)

	nb := a.GetDefaultNodeBalancerFirewall()
	require.NoError(t, nb.Error)
	assert.True(t, nb.IsNull(), "no default for NodeBalancers is null")

	pub := a.GetDefaultPublicInterfaceFirewall()
	require.NoError(t, pub.Error)
	require.NotNil(t, pub.Data)
	assert.Equal(t, int64(12), pub.Data.Id.Data)
	assert.Equal(t, "disabled", pub.Data.Status.Data)

	vpc := a.GetDefaultVpcInterfaceFirewall()
	require.NoError(t, vpc.Error)
	require.NotNil(t, vpc.Data)
	assert.Equal(t, int64(11), vpc.Data.Id.Data)

	assert.Equal(t, 1, calls.get("/networking/firewalls/settings"), "the four defaults share one read")
	assert.Equal(t, 1, calls.get("/networking/firewalls"))
}

// Synthetic: settings without any default, with an absent object, and with
// a default the firewall list does not hold; no target showed these.
func TestAccountDefaultFirewallsAbsent(t *testing.T) {
	for name, settings := range map[string]string{
		"all null":      `{"default_firewall_ids":{"linode":null,"nodebalancer":null,"public_interface":null,"vpc_interface":null}}`,
		"absent object": `{}`,
		"not listed":    `{"default_firewall_ids":{"linode":77,"nodebalancer":77,"public_interface":77,"vpc_interface":77}}`,
	} {
		t.Run(name, func(t *testing.T) {
			a, _ := testAccount(t, settings)
			for _, fw := range []*plugin.TValue[*mqlLinodeFirewall]{
				a.GetDefaultInstanceFirewall(),
				a.GetDefaultNodeBalancerFirewall(),
				a.GetDefaultPublicInterfaceFirewall(),
				a.GetDefaultVpcInterfaceFirewall(),
			} {
				require.NoError(t, fw.Error)
				assert.True(t, fw.IsNull())
			}
		})
	}
}

// Synthetic: a token without firewall:read_only. The refusal is an error,
// not a missing default, and the next field asks again.
func TestAccountDefaultFirewallsRefused(t *testing.T) {
	a, calls := testAccount(t, `!403 {"errors":[{"reason":"Unauthorized"}]}`)
	fw := a.GetDefaultInstanceFirewall()
	require.Error(t, fw.Error)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(fw.Error))
	var lerr *llx.Error
	require.True(t, errors.As(fw.Error, &lerr))
	assert.Equal(t, []string{"firewall:read_only"}, lerr.Permissions)
	assert.True(t, errors.Is(a.GetDefaultNodeBalancerFirewall().Error, llx.ErrForbidden))
	assert.Equal(t, 2, calls.get("/networking/firewalls/settings"), "a failed read is not kept")
	assert.Equal(t, 0, calls.get("/networking/firewalls"))
}

// Synthetic: the empty string the SDK decodes a JSON null to.
func TestOptString(t *testing.T) {
	assert.Nil(t, optString("").Value)
	assert.Equal(t, "x", optString("x").Value)
}

// Synthetic: the values the API documents for disk and volume encryption,
// and an absent one.
func TestEnabledFlag(t *testing.T) {
	assert.Equal(t, llx.BoolData(true), enabledFlag("enabled"))
	assert.Equal(t, llx.BoolData(false), enabledFlag("disabled"))
	assert.Equal(t, llx.NilData, enabledFlag(""))
	assert.Equal(t, llx.NilData, enabledFlag("pending"))
}

// Synthetic: three instances, two firewalls on the same instance (one
// through an interface), a NodeBalancer firewall, and volumes on two
// instances; no target showed this layout.
func TestIndexes(t *testing.T) {
	r, calls := testRoot(t, apiRoutes{
		"/linode/instances": page(
			`{"id":1,"label":"a","region":"us-east","type":"g6-nanode-1","status":"running"}`,
			`{"id":2,"label":"b","region":"us-east","type":"g6-nanode-1","status":"running"}`,
			`{"id":3,"label":"c","region":"us-east","type":"g6-nanode-1","status":"running"}`,
		),
		"/networking/firewalls": page(
			`{"id":10,"label":"fw10","status":"enabled","rules":{},"entities":[{"id":1,"type":"linode"},{"id":2,"type":"linode"},{"id":7,"type":"nodebalancer"}]}`,
			`{"id":11,"label":"fw11","status":"enabled","rules":{},"entities":[{"id":99,"type":"linode_interface","parent_entity":{"id":1,"type":"linode"}}]}`,
		),
		"/volumes": page(
			`{"id":20,"label":"v20","region":"us-east","size":10,"status":"active","linode_id":1}`,
			`{"id":21,"label":"v21","region":"us-east","size":10,"status":"active","linode_id":1}`,
			`{"id":22,"label":"v22","region":"us-east","size":10,"status":"active","linode_id":2}`,
			`{"id":23,"label":"v23","region":"us-east","size":10,"status":"active","linode_id":null}`,
		),
	})
	insts := r.GetInstances()
	require.NoError(t, insts.Error)
	require.Len(t, insts.Data, 3)

	ids := func(list []any) []int64 {
		out := []int64{}
		for _, x := range list {
			switch v := x.(type) {
			case *mqlLinodeFirewall:
				out = append(out, v.Id.Data)
			case *mqlLinodeVolume:
				out = append(out, v.Id.Data)
			}
		}
		return out
	}
	want := map[int64]struct{ fws, vols []int64 }{
		1: {[]int64{10, 11}, []int64{20, 21}},
		2: {[]int64{10}, []int64{22}},
		3: {[]int64{}, []int64{}},
	}
	for _, x := range insts.Data {
		inst := x.(*mqlLinodeInstance)
		fws := inst.GetFirewalls()
		require.NoError(t, fws.Error)
		assert.Equal(t, want[inst.Id.Data].fws, ids(fws.Data), "firewalls of instance %d", inst.Id.Data)
		vols := inst.GetVolumes()
		require.NoError(t, vols.Error)
		assert.Equal(t, want[inst.Id.Data].vols, ids(vols.Data), "volumes of instance %d", inst.Id.Data)
	}

	nbFws, err := r.firewallsOfNodeBalancer(7)
	require.NoError(t, err)
	assert.Equal(t, []int64{10}, ids(nbFws))

	// A caller appending to a result must not change the index.
	got, err := r.firewallsOfInstance(2)
	require.NoError(t, err)
	_ = append(got, "x")
	again, err := r.firewallsOfInstance(2)
	require.NoError(t, err)
	assert.Len(t, again, 1)

	idx, err := r.instanceIndex()
	require.NoError(t, err)
	assert.Len(t, idx, 3)
	assert.Equal(t, "b", idx[2].Label.Data)

	assert.Equal(t, 1, calls.get("/networking/firewalls"))
	assert.Equal(t, 1, calls.get("/volumes"))
}

// Synthetic: a refused firewall list; no target showed this.
func TestIndexListError(t *testing.T) {
	r, _ := testRoot(t, apiRoutes{
		"/networking/firewalls": `!403 {"errors":[{"reason":"Unauthorized"}]}`,
	})
	_, err := r.firewallsOfInstance(1)
	require.Error(t, err)
	assert.True(t, errors.Is(err, llx.ErrForbidden))
	assert.Nil(t, r.firewallsByID, "a failed list leaves the index unset")
}
