// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/k8s/connection/manifest"
	"go.mondoo.com/mql/utils/syncx"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestRCSelector(t *testing.T) {
	// Measured: minikube, Kubernetes v1.37.0, 2026-12-03: a controller
	// applied without a selector reads back with spec.selector set to the
	// template labels; a manifest scan sees the unset selector.
	tmpl := &corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "legacy"}}}
	assert.Equal(t, map[string]string{"app": "legacy"},
		rcSelector(&corev1.ReplicationController{Spec: corev1.ReplicationControllerSpec{Template: tmpl}}))

	explicit := &corev1.ReplicationController{Spec: corev1.ReplicationControllerSpec{
		Selector: map[string]string{"tier": "web"},
		Template: tmpl,
	}}
	assert.Equal(t, map[string]string{"tier": "web"}, rcSelector(explicit))

	// Synthetic: nothing to select by must not become an empty selector,
	// which matches every pod.
	assert.Nil(t, rcSelector(&corev1.ReplicationController{}))
	assert.Nil(t, rcSelector(&corev1.ReplicationController{Spec: corev1.ReplicationControllerSpec{Template: &corev1.PodTemplateSpec{}}}))
}

// Synthetic: three controllers in one namespace, one privileged and selecting
// by template labels only, one whose selector overlaps it, plus pods owned by
// them and an unrelated pod.
const rcManifest = `apiVersion: v1
kind: ReplicationController
metadata: {name: legacy, namespace: shop, uid: u1}
spec:
  replicas: 2
  template:
    metadata: {labels: {app: legacy}}
    spec:
      containers:
      - name: c
        image: nginx:latest
        securityContext: {privileged: true}
---
apiVersion: v1
kind: ReplicationController
metadata: {name: none, namespace: shop}
spec:
  template:
    spec:
      containers: [{name: c, image: nginx@sha256:0000000000000000000000000000000000000000000000000000000000000000}]
---
apiVersion: v1
kind: Pod
metadata:
  name: legacy-abcde
  namespace: shop
  labels: {app: legacy}
  ownerReferences: [{apiVersion: v1, kind: ReplicationController, name: legacy, uid: u1, controller: true}]
spec: {containers: [{name: c, image: nginx:latest}]}
---
apiVersion: v1
kind: Pod
metadata: {name: other, namespace: shop, labels: {app: other}}
spec: {containers: [{name: c, image: nginx:latest}]}
---
apiVersion: v1
kind: ReplicationController
metadata: {name: legacy-canary, namespace: shop, uid: u2}
spec:
  selector: {app: legacy, track: canary}
  template:
    metadata: {labels: {app: legacy, track: canary}}
    spec: {containers: [{name: c, image: nginx:latest}]}
---
apiVersion: v1
kind: Pod
metadata:
  name: legacy-canary-fghij
  namespace: shop
  labels: {app: legacy, track: canary}
  ownerReferences: [{apiVersion: v1, kind: ReplicationController, name: legacy-canary, uid: u2, controller: true}]
spec: {containers: [{name: c, image: nginx:latest}]}
`

func loadRCRuntime(t *testing.T) *plugin.Runtime {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rc.yaml")
	require.NoError(t, os.WriteFile(path, []byte(rcManifest), 0o600))
	conn, err := manifest.NewConnection(0, &inventory.Asset{
		Connections: []*inventory.Config{{Options: map[string]string{}}},
	}, manifest.WithManifestFile(path))
	require.NoError(t, err)
	rt := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
	rt.Connection = conn
	return rt
}

func rcByName(t *testing.T, rt *plugin.Runtime, name string) *mqlK8sReplicationcontroller {
	t.Helper()
	k, err := CreateResource(rt, "k8s", nil)
	require.NoError(t, err)
	rcs := k.(*mqlK8s).GetReplicationcontrollers()
	require.NoError(t, rcs.Error)
	for _, r := range rcs.Data {
		if rc := r.(*mqlK8sReplicationcontroller); rc.Name.Data == name {
			return rc
		}
	}
	t.Fatalf("replicationcontroller %s not found", name)
	return nil
}

func TestReplicationControllerFromManifest(t *testing.T) {
	rt := loadRCRuntime(t)

	legacy := rcByName(t, rt, "legacy")
	assert.Equal(t, "shop", legacy.Namespace.Data)
	assert.Equal(t, "replicationcontroller:shop:legacy", legacy.Id.Data)

	desired, err := legacy.desiredReplicas()
	require.NoError(t, err)
	assert.Equal(t, int64(2), desired)

	privileged, err := legacy.runsPrivileged()
	require.NoError(t, err)
	assert.True(t, privileged)

	latest, err := legacy.usesLatestTag()
	require.NoError(t, err)
	assert.True(t, latest)

	pods, err := legacy.pods()
	require.NoError(t, err)
	require.Len(t, pods, 1)
	assert.Equal(t, "legacy-abcde", pods[0].(*mqlK8sPod).Name.Data)

	none := rcByName(t, rt, "none")
	pods, err = none.pods()
	require.NoError(t, err)
	assert.Empty(t, pods)

	desired, err = none.desiredReplicas()
	require.NoError(t, err)
	assert.Equal(t, int64(1), desired)

	privileged, err = none.runsPrivileged()
	require.NoError(t, err)
	assert.False(t, privileged)
}

// Synthetic: legacy's selector app=legacy also matches the pod of
// legacy-canary; each controller lists only the pods it controls.
func TestReplicationControllerPodsOverlappingSelector(t *testing.T) {
	rt := loadRCRuntime(t)

	pods, err := rcByName(t, rt, "legacy").pods()
	require.NoError(t, err)
	assert.Equal(t, []string{"legacy-abcde"}, mqlResourceNames(t, pods))

	pods, err = rcByName(t, rt, "legacy-canary").pods()
	require.NoError(t, err)
	assert.Equal(t, []string{"legacy-canary-fghij"}, mqlResourceNames(t, pods))
}

func TestPodReplicationController(t *testing.T) {
	rt := loadRCRuntime(t)
	k, err := CreateResource(rt, "k8s", nil)
	require.NoError(t, err)
	pods := k.(*mqlK8s).GetPods()
	require.NoError(t, pods.Error)

	byName := map[string]*mqlK8sPod{}
	for _, p := range pods.Data {
		byName[p.(*mqlK8sPod).Name.Data] = p.(*mqlK8sPod)
	}

	rc, err := byName["legacy-abcde"].replicationController()
	require.NoError(t, err)
	require.NotNil(t, rc)
	assert.Equal(t, "legacy", rc.Name.Data)

	rc, err = byName["other"].replicationController()
	require.NoError(t, err)
	assert.Nil(t, rc)
}

func TestReplicationControllerPodSecurityReadsTemplateAnnotations(t *testing.T) {
	// Synthetic: a restricted pod template whose AppArmor annotation is
	// unconfined; the verdict must come from the template's annotations.
	rc := func(annotations map[string]string) *mqlK8sReplicationcontroller {
		return &mqlK8sReplicationcontroller{mqlK8sReplicationcontrollerInternal: mqlK8sReplicationcontrollerInternal{
			obj: &corev1.ReplicationController{Spec: corev1.ReplicationControllerSpec{Template: &corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Annotations: annotations},
				Spec:       *restrictedSpec(),
			}}},
		}}
	}
	level, err := rc(nil).podSecurityStandard()
	require.NoError(t, err)
	assert.Equal(t, "restricted", level)

	unconfined := rc(map[string]string{"container.apparmor.security.beta.kubernetes.io/app": "unconfined"})
	level, err = unconfined.podSecurityStandard()
	require.NoError(t, err)
	assert.Equal(t, "privileged", level)
	baseline, err := unconfined.meetsPodSecurityBaseline()
	require.NoError(t, err)
	assert.False(t, baseline)

	// Synthetic: a controller without a template keeps main's verdict for a nil spec.
	empty := &mqlK8sReplicationcontroller{mqlK8sReplicationcontrollerInternal: mqlK8sReplicationcontrollerInternal{obj: &corev1.ReplicationController{}}}
	_, err = empty.podSecurityStandard()
	require.NoError(t, err)
}

// Synthetic: a controller whose template names no account runs as the
// namespace's default one; no cluster was scanned.
func TestReplicationControllerServiceAccount(t *testing.T) {
	rt := serviceAccountResolutionRuntime(t)
	sa := rcByName(t, rt, "rc-unnamed").GetServiceAccount()
	require.NoError(t, sa.Error)
	require.NotNil(t, sa.Data)
	assert.Equal(t, "team/default", sa.Data.GetNamespace().Data+"/"+sa.Data.GetName().Data)
}
