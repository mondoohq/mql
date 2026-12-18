// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/k8s/connection/manifest"
	"go.mondoo.com/mql/utils/syncx"
	corev1 "k8s.io/api/core/v1"
)

// TestSecurityContextHardeningSpec covers the spec-level predicates directly,
// mutating a compliant spec to introduce exactly one violation at a time.
func TestSecurityContextHardeningSpec(t *testing.T) {
	t.Run("compliant spec trips nothing", func(t *testing.T) {
		s := restrictedSpec()
		assert.False(t, specUsesUnconfinedAppArmor(s))
		assert.False(t, specUsesUnmaskedProcMount(s))
		assert.False(t, specHasUnsafeSysctls(s))
	})

	t.Run("unconfined AppArmor", func(t *testing.T) {
		s := restrictedSpec()
		container(s).AppArmorProfile = &corev1.AppArmorProfile{Type: corev1.AppArmorProfileTypeUnconfined}
		assert.True(t, specUsesUnconfinedAppArmor(s))
	})

	t.Run("unmasked procMount", func(t *testing.T) {
		s := restrictedSpec()
		pm := corev1.UnmaskedProcMount
		container(s).ProcMount = &pm
		assert.True(t, specUsesUnmaskedProcMount(s))
	})

	// Synthetic: Kubernetes 1.35 baseline allows any procMount when
	// hostUsers is false; the fact predicate must still report Unmasked.
	t.Run("unmasked procMount in a pod with hostUsers false", func(t *testing.T) {
		s := restrictedSpec()
		hostUsers := false
		s.HostUsers = &hostUsers
		pm := corev1.UnmaskedProcMount
		container(s).ProcMount = &pm
		assert.True(t, specUsesUnmaskedProcMount(s))
		assert.True(t, specBaselineProcMount(s), "baseline still allows it")
	})

	t.Run("default procMount in a pod with hostUsers false", func(t *testing.T) {
		s := restrictedSpec()
		hostUsers := false
		s.HostUsers = &hostUsers
		pm := corev1.DefaultProcMount
		container(s).ProcMount = &pm
		assert.False(t, specUsesUnmaskedProcMount(s))
	})

	t.Run("unsafe sysctl", func(t *testing.T) {
		s := restrictedSpec()
		s.SecurityContext.Sysctls = []corev1.Sysctl{{Name: "kernel.msgmax", Value: "65536"}}
		assert.True(t, specHasUnsafeSysctls(s))
	})

	t.Run("safe sysctl is allowed", func(t *testing.T) {
		s := restrictedSpec()
		s.SecurityContext.Sysctls = []corev1.Sysctl{{Name: "net.ipv4.tcp_syncookies", Value: "1"}}
		assert.False(t, specHasUnsafeSysctls(s))
	})
}

// TestUsesUnconfinedAppArmorOf covers the AppArmor annotations of the pod or pod
// template next to the typed profile fields.
// Synthetic: annotation values follow the PodSecurity baseline allowed list
// (empty, runtime/default, localhost/*); no target showed these.
func TestUsesUnconfinedAppArmorOf(t *testing.T) {
	const key = appArmorAnnotationPrefix + "app"
	cases := []struct {
		name        string
		annotations map[string]string
		typed       corev1.AppArmorProfileType
		want        bool
	}{
		{name: "no annotations", want: false},
		{name: "annotation unconfined", annotations: map[string]string{key: "unconfined"}, want: true},
		{name: "annotation localhost profile", annotations: map[string]string{key: "localhost/k8s-apparmor-example"}, want: false},
		{name: "annotation runtime/default", annotations: map[string]string{key: "runtime/default"}, want: false},
		{name: "annotation empty", annotations: map[string]string{key: ""}, want: false},
		{name: "annotation unknown value", annotations: map[string]string{key: "custom"}, want: true},
		{name: "unrelated annotation", annotations: map[string]string{"example.com/apparmor": "unconfined"}, want: false},
		{name: "one of two containers unconfined", annotations: map[string]string{key: "runtime/default", appArmorAnnotationPrefix + "sidecar": "unconfined"}, want: true},
		{name: "typed unconfined, annotation localhost", annotations: map[string]string{key: "localhost/x"}, typed: corev1.AppArmorProfileTypeUnconfined, want: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := restrictedSpec()
			if tc.typed != "" {
				container(s).AppArmorProfile = &corev1.AppArmorProfile{Type: tc.typed}
			}
			got, err := usesUnconfinedAppArmorOf(tc.annotations, s, nil)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	_, err := usesUnconfinedAppArmorOf(nil, nil, assert.AnError)
	assert.ErrorIs(t, err, assert.AnError)
}

func hardeningRuntime(t *testing.T) *plugin.Runtime {
	t.Helper()
	conn, err := manifest.NewConnection(0, &inventory.Asset{
		Connections: []*inventory.Config{{}},
	}, manifest.WithManifestFile("./testdata/securitycontext_hardening.yaml"))
	require.NoError(t, err)
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
	runtime.Connection = conn
	return runtime
}

// TestSecurityContextHardeningWiring confirms the predicates resolve through the
// runtime for a Pod (podSpecTyped accessor) and a Deployment (securitySpec
// accessor).
func TestSecurityContextHardeningWiring(t *testing.T) {
	runtime := hardeningRuntime(t)

	violator, err := NewResource(runtime, "k8s.pod", map[string]*llx.RawData{
		"name":      llx.StringData("violator"),
		"namespace": llx.StringData("prod"),
	})
	require.NoError(t, err)
	vp := violator.(*mqlK8sPod)
	for field, tv := range map[string]*plugin.TValue[bool]{
		"usesUnconfinedAppArmor": vp.GetUsesUnconfinedAppArmor(),
		"usesUnmaskedProcMount":  vp.GetUsesUnmaskedProcMount(),
		"hasUnsafeSysctls":       vp.GetHasUnsafeSysctls(),
	} {
		require.NoError(t, tv.Error, field)
		assert.True(t, tv.Data, field)
	}

	clean, err := NewResource(runtime, "k8s.pod", map[string]*llx.RawData{
		"name":      llx.StringData("clean"),
		"namespace": llx.StringData("prod"),
	})
	require.NoError(t, err)
	cp := clean.(*mqlK8sPod)
	for field, tv := range map[string]*plugin.TValue[bool]{
		"usesUnconfinedAppArmor": cp.GetUsesUnconfinedAppArmor(),
		"usesUnmaskedProcMount":  cp.GetUsesUnmaskedProcMount(),
		"hasUnsafeSysctls":       cp.GetHasUnsafeSysctls(),
	} {
		require.NoError(t, tv.Error, field)
		assert.False(t, tv.Data, field)
	}

	// Controller spec accessor (securitySpec) path.
	deploy, err := NewResource(runtime, "k8s.deployment", map[string]*llx.RawData{
		"name":      llx.StringData("deploy-violator"),
		"namespace": llx.StringData("prod"),
	})
	require.NoError(t, err)
	aa := deploy.(*mqlK8sDeployment).GetUsesUnconfinedAppArmor()
	require.NoError(t, aa.Error)
	assert.True(t, aa.Data)

	// Template annotation on a Deployment (#13037 manifest shape).
	annotated, err := NewResource(runtime, "k8s.deployment", map[string]*llx.RawData{
		"name":      llx.StringData("deploy-annotation-unconfined"),
		"namespace": llx.StringData("prod"),
	})
	require.NoError(t, err)
	ad := annotated.(*mqlK8sDeployment)
	aa = ad.GetUsesUnconfinedAppArmor()
	require.NoError(t, aa.Error)
	assert.True(t, aa.Data, "usesUnconfinedAppArmor")
	baseline := ad.GetMeetsPodSecurityBaseline()
	require.NoError(t, baseline.Error)
	assert.False(t, baseline.Data, "meetsPodSecurityBaseline")

	// localhost/ profile annotation on a CronJob's job template.
	cron, err := NewResource(runtime, "k8s.cronjob", map[string]*llx.RawData{
		"name":      llx.StringData("cron-annotation-localhost"),
		"namespace": llx.StringData("prod"),
	})
	require.NoError(t, err)
	aa = cron.(*mqlK8sCronjob).GetUsesUnconfinedAppArmor()
	require.NoError(t, aa.Error)
	assert.False(t, aa.Data)

	// hostUsers: false does not hide an Unmasked procMount.
	userns, err := NewResource(runtime, "k8s.pod", map[string]*llx.RawData{
		"name":      llx.StringData("userns-unmasked"),
		"namespace": llx.StringData("prod"),
	})
	require.NoError(t, err)
	pm := userns.(*mqlK8sPod).GetUsesUnmaskedProcMount()
	require.NoError(t, pm.Error)
	assert.True(t, pm.Data)
}
