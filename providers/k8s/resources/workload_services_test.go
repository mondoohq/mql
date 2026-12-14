// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// The fixture has no Pod objects, so every match below comes from the pod
// template. All cases are synthetic: no live cluster was scanned.
const workloadServicesFixture = "./testdata/workload_services.yaml"

func workloadResource(t *testing.T, runtime *plugin.Runtime, kind, name string) plugin.Resource {
	t.Helper()
	r, err := NewResource(runtime, kind, map[string]*llx.RawData{
		"name":      llx.StringData(name),
		"namespace": llx.StringData("prod"),
	})
	require.NoError(t, err)
	return r
}

func TestWorkloadServices(t *testing.T) {
	runtime := newManifestRuntime(t, workloadServicesFixture)

	services := func(r plugin.Resource) *plugin.TValue[[]any] {
		switch w := r.(type) {
		case *mqlK8sDeployment:
			return w.GetServices()
		case *mqlK8sDaemonset:
			return w.GetServices()
		case *mqlK8sStatefulset:
			return w.GetServices()
		case *mqlK8sReplicaset:
			return w.GetServices()
		case *mqlK8sReplicationcontroller:
			return w.GetServices()
		case *mqlK8sJob:
			return w.GetServices()
		case *mqlK8sCronjob:
			return w.GetServices()
		}
		t.Fatalf("unhandled workload %T", r)
		return nil
	}

	tests := []struct {
		name string
		kind string
		obj  string
		want []string
	}{
		// Synthetic: template app=web,tier=frontend matches web-svc and the
		// stricter web-frontend, not web-backend (tier differs) or api-svc.
		// The ExternalName and selectorless Services in prod and the
		// same-selector web-svc in staging are excluded.
		{"deployment", "k8s.deployment", "web", []string{"web-svc", "web-frontend"}},
		// Synthetic: the deployment's own labels say app=web but its template
		// says app=api; only the template counts.
		{"deployment metadata labels ignored", "k8s.deployment", "api", []string{"api-svc"}},
		// Synthetic: a template without labels is selected by no Service.
		{"deployment unlabeled template", "k8s.deployment", "unlabeled", []string{}},
		{"daemonset", "k8s.daemonset", "web-agent", []string{"web-svc"}},
		{"replicaset", "k8s.replicaset", "web-rs", []string{"web-svc"}},
		{"replicationcontroller", "k8s.replicationcontroller", "web-rc", []string{"web-svc"}},
		{"job", "k8s.job", "web-job", []string{"web-svc"}},
		// Synthetic: the CronJob and its job template are labeled app=web,
		// but the pod template under spec.jobTemplate.spec.template is
		// app=batch, which is what Services select.
		{"cronjob", "k8s.cronjob", "nightly", []string{"batch-svc"}},
		{"statefulset", "k8s.statefulset", "db", []string{"db-headless"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := services(workloadResource(t, runtime, tc.kind, tc.obj))
			require.NoError(t, got.Error)
			assert.ElementsMatch(t, tc.want, mqlResourceNames(t, got.Data))
		})
	}
}

func TestStatefulsetGoverningService(t *testing.T) {
	runtime := newManifestRuntime(t, workloadServicesFixture)

	// Synthetic: serviceName db-headless exists in the StatefulSet's namespace.
	db := workloadResource(t, runtime, "k8s.statefulset", "db").(*mqlK8sStatefulset)
	svc := db.GetGoverningService()
	require.NoError(t, svc.Error)
	require.NotNil(t, svc.Data)
	assert.Equal(t, "db-headless", svc.Data.Name.Data)
	assert.Equal(t, "prod", svc.Data.Namespace.Data)

	// Synthetic: cache-headless exists only in staging, so the reference
	// from prod resolves to nothing.
	cache := workloadResource(t, runtime, "k8s.statefulset", "cache").(*mqlK8sStatefulset)
	missing := cache.GetGoverningService()
	require.NoError(t, missing.Error)
	assert.True(t, missing.IsNull())

	// Synthetic: no serviceName set.
	none := workloadResource(t, runtime, "k8s.statefulset", "no-governor").(*mqlK8sStatefulset)
	unset := none.GetGoverningService()
	require.NoError(t, unset.Error)
	assert.True(t, unset.IsNull())
}
