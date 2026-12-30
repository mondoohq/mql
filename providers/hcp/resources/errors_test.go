// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	httptransport "github.com/go-openapi/runtime/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/hcp/connection"
	"go.mondoo.com/mql/utils/syncx"
)

type codeErr struct{ code int }

func (e codeErr) Error() string { return "boom" }
func (e codeErr) Code() int     { return e.code }

func TestIsServiceUnavailable(t *testing.T) {
	// A product that is not entitled surfaces as a 404, a 403, or an
	// unparseable gateway error.
	assert.True(t, isServiceUnavailable(codeErr{404}))
	assert.True(t, isServiceUnavailable(codeErr{403}))
	assert.True(t, isServiceUnavailable(errors.New(
		"&{0 []  } (*models.GrpcGatewayRuntimeError) is not supported by the TextConsumer, can be resolved by supporting TextUnmarshaler interface")))
	// Synthetic: discovery sees the error after it was classified.
	assert.True(t, isServiceUnavailable(llx.Forbidden(codeErr{403})))
	// A real failure (server error, auth) must still propagate.
	assert.False(t, isServiceUnavailable(codeErr{500}))
	assert.False(t, isServiceUnavailable(errors.New("connection refused")))
	assert.False(t, isServiceUnavailable(nil))
}

// answer is what the test server sends for every request to a product.
type answer struct {
	status      int
	contentType string
	body        string
}

// Synthetic: no HCP account was used. The bodies have the shape of the SDK's
// error models, the messages are invented.
var (
	deniedAnswer       = answer{403, "application/json", `{"code":7,"message":"permission denied"}`}
	notActivatedAnswer = answer{403, "application/json", `{"code":7,"message":"namespace has not been activated"}`}
	notFoundAnswer     = answer{404, "application/json", `{"code":5,"message":"not found"}`}
	textAnswer         = answer{403, "text/plain", "no"}
	unavailableAnswer  = answer{503, "application/json", `{"code":14,"message":"try again"}`}
	emptyAnswer        = answer{200, "application/json", `{}`}
)

func (a answer) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", a.contentType)
	w.WriteHeader(a.status)
	_, _ = w.Write([]byte(a.body))
}

// hcpTestRuntime connects to handler in place of the HCP API. The connection is
// scoped to the organization org-1.
func hcpTestRuntime(t *testing.T, handler http.Handler, targets ...string) *plugin.Runtime {
	t.Helper()
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)

	conf := &inventory.Config{
		Options: map[string]string{
			connection.OptionOrgID:    "org-1",
			connection.OptionClientID: "id",
		},
		Credentials: []*vault.Credential{{
			Type:   vault.CredentialType_password,
			User:   connection.CredentialClientSecret,
			Secret: []byte("placeholder"),
		}},
		Discover: &inventory.Discovery{Targets: targets},
	}
	conn, err := connection.NewHcpConnection(1, &inventory.Asset{Connections: []*inventory.Config{conf}}, conf)
	require.NoError(t, err)
	transport := conn.Transport().(*httptransport.Runtime)
	transport.Host = strings.TrimPrefix(srv.URL, "https://")
	transport.Transport = srv.Client().Transport
	return &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
}

func setStructuredErrors(t *testing.T, on bool) {
	t.Helper()
	off := []byte(mql.Features{byte(mql.ResourceContext)})
	plugin.ReadFeatures(off)
	if on {
		plugin.ReadFeatures([]byte(mql.Features{byte(mql.StructuredErrors)}))
	}
	t.Cleanup(func() { plugin.ReadFeatures(off) })
}

func testProject(runtime *plugin.Runtime) *mqlHcpProject {
	p := &mqlHcpProject{MqlRuntime: runtime}
	p.Id = plugin.TValue[string]{Data: "project-1", State: plugin.StateIsSet}
	return p
}

// listFields are the list accessors that degrade without structured errors.
var listFields = map[string]func(*plugin.Runtime) *plugin.TValue[[]any]{
	"vaultClusters":    func(r *plugin.Runtime) *plugin.TValue[[]any] { return testProject(r).GetVaultClusters() },
	"consulClusters":   func(r *plugin.Runtime) *plugin.TValue[[]any] { return testProject(r).GetConsulClusters() },
	"boundaryClusters": func(r *plugin.Runtime) *plugin.TValue[[]any] { return testProject(r).GetBoundaryClusters() },
	"waypointApplications": func(r *plugin.Runtime) *plugin.TValue[[]any] {
		return testProject(r).GetWaypointApplications()
	},
	"project servicePrincipals": func(r *plugin.Runtime) *plugin.TValue[[]any] {
		return testProject(r).GetServicePrincipals()
	},
	"organization servicePrincipals": func(r *plugin.Runtime) *plugin.TValue[[]any] {
		o := &mqlHcpOrganization{MqlRuntime: r}
		o.Id = plugin.TValue[string]{Data: "org-1", State: plugin.StateIsSet}
		return o.GetServicePrincipals()
	},
}

func TestRefusedListsWithoutStructuredErrors(t *testing.T) {
	setStructuredErrors(t, false)
	for name, get := range listFields {
		for _, a := range []answer{deniedAnswer, notActivatedAnswer, notFoundAnswer, emptyAnswer} {
			field := get(hcpTestRuntime(t, a))
			require.NoError(t, field.Error, "%s: %s", name, a.body)
			assert.Empty(t, field.Data, name)
		}
		assert.Error(t, get(hcpTestRuntime(t, unavailableAnswer)).Error, name)
	}
	for _, name := range []string{"vaultClusters", "consulClusters", "boundaryClusters"} {
		field := listFields[name](hcpTestRuntime(t, textAnswer))
		require.NoError(t, field.Error, name)
		assert.Empty(t, field.Data, name)
	}
}

func TestRefusedListsWithStructuredErrors(t *testing.T) {
	setStructuredErrors(t, true)
	for name, get := range listFields {
		kindOf := func(a answer) llx.ErrorKind {
			field := get(hcpTestRuntime(t, a))
			require.Error(t, field.Error, "%s: %s", name, a.body)
			return llx.KindOf(field.Error)
		}

		// Waypoint answers a namespace that is not activated with a 403, so
		// one that does not say why has no kind.
		denied := llx.ErrorKind_ERROR_KIND_FORBIDDEN
		if name == "waypointApplications" {
			denied = llx.ErrorKind_ERROR_KIND_UNSPECIFIED
		}
		assert.Equal(t, denied, kindOf(deniedAnswer), name)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE, kindOf(notActivatedAnswer), name)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_NOT_FOUND, kindOf(notFoundAnswer), name)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAVAILABLE, kindOf(unavailableAnswer), name)
		// The SDK drops the status of a body it cannot decode.
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, kindOf(textAnswer), name)

		// Nothing to list is not a refusal.
		field := get(hcpTestRuntime(t, emptyAnswer))
		require.NoError(t, field.Error, name)
		assert.Empty(t, field.Data, name)
	}
}
