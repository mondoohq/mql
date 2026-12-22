// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	runv2 "google.golang.org/api/run/v2"
)

// cloudRunTestService is a service whose GetIamPolicy is served with the given
// status and body.
func cloudRunTestService(t *testing.T, ingress string, invokerIamDisabled bool, status int, body string) *mqlGcpProjectCloudRunServiceService {
	t.Helper()
	env := setupTestEnv(t, []string{runv2.CloudPlatformScope})
	env.Mux.HandleFunc("/v2/projects/"+testProjectId+"/locations/us-east1/services/orders:getIamPolicy", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	})
	set := func(v string) plugin.TValue[string] { return plugin.TValue[string]{Data: v, State: plugin.StateIsSet} }
	return &mqlGcpProjectCloudRunServiceService{
		MqlRuntime:         env.Runtime,
		ProjectId:          set(testProjectId),
		Region:             set("us-east1"),
		Name:               set("orders"),
		Ingress:            set(ingress),
		InvokerIamDisabled: plugin.TValue[bool]{Data: invokerIamDisabled, State: plugin.StateIsSet},
	}
}

func TestCloudRunServicePublicInvocable(t *testing.T) {
	t.Cleanup(func() { plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)})) })
	plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)}))

	// Synthetic bodies.
	const (
		public  = `{"bindings":[{"role":"roles/run.invoker","members":["allUsers"]}]}`
		private = `{"bindings":[{"role":"roles/run.invoker","members":["user:jane@example.com"]}]}`
		empty   = `{}`
		denied  = `{"error":{"code":403,"message":"Permission denied","status":"PERMISSION_DENIED"}}`
	)

	for name, tc := range map[string]struct {
		ingress  string
		disabled bool
		status   int
		body     string
		want     bool
		null     bool
	}{
		"allUsers may invoke":                       {ingress: "INGRESS_TRAFFIC_ALL", status: 200, body: public, want: true},
		"private policy":                            {ingress: "INGRESS_TRAFFIC_ALL", status: 200, body: private},
		"empty policy":                              {ingress: "INGRESS_TRAFFIC_ALL", status: 200, body: empty},
		"invoker check disabled":                    {ingress: "INGRESS_TRAFFIC_ALL", disabled: true, status: 200, body: private, want: true},
		"invoker check disabled, policy refused":    {ingress: "INGRESS_TRAFFIC_ALL", disabled: true, status: 403, body: denied, want: true},
		"invoker check disabled, internal ingress":  {ingress: "INGRESS_TRAFFIC_INTERNAL_ONLY", disabled: true, status: 200, body: public},
		"policy refused":                            {ingress: "INGRESS_TRAFFIC_ALL", status: 403, body: denied, null: true},
		"policy refused, but ingress is not public": {ingress: "INGRESS_TRAFFIC_INTERNAL_ONLY", status: 403, body: denied},
	} {
		t.Run(name, func(t *testing.T) {
			got := cloudRunTestService(t, tc.ingress, tc.disabled, tc.status, tc.body).GetPublicInvocable()
			require.NoError(t, got.Error)
			assert.Equal(t, tc.null, got.IsNull())
			assert.Equal(t, tc.want, got.Data)
		})
	}

	t.Run("policy refused with structured errors", func(t *testing.T) {
		plugin.ReadFeatures([]byte(mql.Features{byte(mql.StructuredErrors)}))
		got := cloudRunTestService(t, "INGRESS_TRAFFIC_ALL", false, 403, denied).GetPublicInvocable()
		assert.ErrorIs(t, got.Error, llx.ErrForbidden)
	})
}

func TestCloudRunServicePublicInvocableBehindIAP(t *testing.T) {
	for _, iap := range []bool{true, false} {
		svc := &mqlGcpProjectCloudRunServiceService{
			Ingress:            plugin.TValue[string]{Data: "INGRESS_TRAFFIC_ALL", State: plugin.StateIsSet},
			InvokerIamDisabled: plugin.TValue[bool]{Data: true, State: plugin.StateIsSet},
			IapEnabled:         plugin.TValue[bool]{Data: iap, State: plugin.StateIsSet},
		}
		public, err := svc.publicInvocable()
		require.NoError(t, err)
		assert.Equal(t, !iap, public)
	}
}
