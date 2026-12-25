// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"cloud.google.com/go/run/apiv2/runpb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/utils/syncx"
	runv2 "google.golang.org/api/run/v2"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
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
	t.Cleanup(func() { plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)})) })

	// Synthetic: IAM policies of the service, and of the proxy's resources for
	// the service, its region and the project.
	const (
		invokerPrivate = `{"bindings":[{"role":"roles/run.invoker","members":["serviceAccount:service-123456789012@gcp-sa-iap.iam.gserviceaccount.com"]}]}`
		invokerPublic  = `{"bindings":[{"role":"roles/run.invoker","members":["allUsers"]}]}`
	)
	policy := func(member string) plugin.TValue[[]any] {
		return plugin.TValue[[]any]{State: plugin.StateIsSet, Data: []any{&mqlGcpResourcemanagerBinding{
			Members: plugin.TValue[[]any]{Data: []any{member}, State: plugin.StateIsSet},
		}}}
	}
	none := plugin.TValue[[]any]{Data: []any{}, State: plugin.StateIsSet}
	private := policy("user:jane@example.com")
	public := policy("allUsers")
	refused := plugin.TValue[[]any]{State: plugin.StateIsSet, Error: status.Error(codes.PermissionDenied, "denied")}
	failed := plugin.TValue[[]any]{State: plugin.StateIsSet, Error: status.Error(codes.Unavailable, "backend unavailable")}

	get := func(t *testing.T, checkDisabled bool, invoker string, service, region, project plugin.TValue[[]any]) *plugin.TValue[bool] {
		svc := cloudRunTestService(t, "INGRESS_TRAFFIC_ALL", checkDisabled, http.StatusOK, invoker)
		svc.IapEnabled = plugin.TValue[bool]{Data: true, State: plugin.StateIsSet}
		svc.iapPolicy = service
		obj, err := CreateResource(svc.MqlRuntime, "gcp.project.iapService", map[string]*llx.RawData{
			"projectId": llx.StringData(testProjectId),
		})
		require.NoError(t, err)
		iapService := obj.(*mqlGcpProjectIapService)
		iapService.IamPolicy = project
		iapService.cloudRunRegion("us-east1").policy = region
		return svc.GetPublicInvocable()
	}

	for name, tc := range map[string]struct {
		service, region, project plugin.TValue[[]any]
		want, refused            bool
	}{
		"private":                              {service: private, region: private, project: private},
		"no grants":                            {service: none, region: none, project: none},
		"public at the service":                {service: public, region: private, project: private, want: true},
		"public at the region":                 {service: private, region: public, project: private, want: true},
		"public at the project":                {service: private, region: private, project: policy("allAuthenticatedUsers"), want: true},
		"public at the service, others denied": {service: public, region: refused, project: refused, want: true},
		"public at the region, others denied":  {service: refused, region: public, project: refused, want: true},
		"public at the project, others denied": {service: refused, region: refused, project: public, want: true},
		"refused at the service":               {service: refused, region: private, project: private, refused: true},
		"refused at the region":                {service: private, region: refused, project: private, refused: true},
		"refused at the project":               {service: private, region: private, project: refused, refused: true},
	} {
		// The proxy decides alone: neither the invoker check nor the service's
		// own policy changes the answer.
		for _, checkDisabled := range []bool{false, true} {
			for invokerName, invoker := range map[string]string{"private": invokerPrivate, "public": invokerPublic} {
				t.Run(fmt.Sprintf("%s/check disabled %v/%s invoker policy", name, checkDisabled, invokerName), func(t *testing.T) {
					plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)}))
					got := get(t, checkDisabled, invoker, tc.service, tc.region, tc.project)
					require.NoError(t, got.Error)
					assert.Equal(t, tc.want, got.Data)
					assert.Equal(t, tc.refused, got.IsNull())

					plugin.ReadFeatures([]byte(mql.Features{byte(mql.StructuredErrors)}))
					got = get(t, checkDisabled, invoker, tc.service, tc.region, tc.project)
					assert.Equal(t, tc.want, got.Data)
					if tc.refused {
						assert.ErrorIs(t, got.Error, llx.ErrForbidden)
					} else {
						assert.NoError(t, got.Error)
					}
				})
			}
		}
	}

	t.Run("a failure is not hidden by a refusal", func(t *testing.T) {
		plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)}))
		assert.Equal(t, failed.Error, get(t, true, invokerPrivate, refused, failed, refused).Error)
	})
}

func TestMqlLatestExecution(t *testing.T) {
	const jobName = "projects/p1/locations/us-central1/jobs/nightly"
	created := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

	t.Run("finished", func(t *testing.T) {
		// Synthetic: a failed run.
		runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
		res, err := mqlLatestExecution(runtime, &runpb.Job{
			Name: jobName,
			LatestCreatedExecution: &runpb.ExecutionReference{
				Name:             "nightly-abc12",
				CreateTime:       timestamppb.New(created),
				CompletionTime:   timestamppb.New(created.Add(time.Minute)),
				CompletionStatus: runpb.ExecutionReference_EXECUTION_FAILED,
			},
		})
		require.NoError(t, err)
		e := res.(*mqlGcpProjectCloudRunServiceJobExecution)
		assert.Equal(t, jobName+"/executions/nightly-abc12", e.MqlID())
		assert.Equal(t, "nightly-abc12", e.Name.Data)
		assert.Equal(t, "EXECUTION_FAILED", e.CompletionStatus.Data)
		assert.Equal(t, created, e.CreatedAt.Data.UTC())
		assert.Equal(t, created.Add(time.Minute), e.CompletedAt.Data.UTC())
	})

	t.Run("still running", func(t *testing.T) {
		// Synthetic: no completion time yet reads null, not year 1.
		runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
		res, err := mqlLatestExecution(runtime, &runpb.Job{
			Name: jobName,
			LatestCreatedExecution: &runpb.ExecutionReference{
				Name:             "nightly-abc13",
				CompletionStatus: runpb.ExecutionReference_EXECUTION_RUNNING,
			},
		})
		require.NoError(t, err)
		e := res.(*mqlGcpProjectCloudRunServiceJobExecution)
		assert.True(t, e.CompletedAt.IsNull())
	})

	t.Run("never run", func(t *testing.T) {
		// Synthetic: a job without executions.
		res, err := mqlLatestExecution(&plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}, &runpb.Job{Name: jobName})
		require.NoError(t, err)
		assert.Nil(t, res)
	})
}

func TestJobBinaryAuthorizationOf(t *testing.T) {
	// Synthetic: each way a job can set Binary Authorization.
	t.Run("not set", func(t *testing.T) {
		assert.Equal(t, jobBinaryAuthorization{}, jobBinaryAuthorizationOf(nil))
	})
	t.Run("default policy with breakglass", func(t *testing.T) {
		got := jobBinaryAuthorizationOf(&runpb.BinaryAuthorization{
			BinauthzMethod:          &runpb.BinaryAuthorization_UseDefault{UseDefault: true},
			BreakglassJustification: "incident 42",
		})
		assert.Equal(t, jobBinaryAuthorization{useDefault: new(true), breakglassJustification: "incident 42"}, got)
	})
	t.Run("turned off", func(t *testing.T) {
		got := jobBinaryAuthorizationOf(&runpb.BinaryAuthorization{
			BinauthzMethod: &runpb.BinaryAuthorization_UseDefault{UseDefault: false},
		})
		assert.Equal(t, jobBinaryAuthorization{useDefault: new(false)}, got)
	})
	t.Run("own policy", func(t *testing.T) {
		got := jobBinaryAuthorizationOf(&runpb.BinaryAuthorization{
			BinauthzMethod: &runpb.BinaryAuthorization_Policy{Policy: "projects/p1/platforms/cloudRun/strict"},
		})
		assert.Equal(t, jobBinaryAuthorization{policy: "projects/p1/platforms/cloudRun/strict"}, got)
	})
}
