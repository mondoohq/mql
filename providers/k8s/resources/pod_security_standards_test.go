// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	corev1 "k8s.io/api/core/v1"
)

// boolPtr is defined in provenance_test.go.
//
//go:fix inline
func int64Ptr(v int64) *int64 { return new(v) }

// restrictedSpec returns a pod spec that satisfies the restricted profile. Each
// control test mutates a copy of it to drop exactly one requirement.
func restrictedSpec() *corev1.PodSpec {
	return &corev1.PodSpec{
		SecurityContext: &corev1.PodSecurityContext{
			SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
		},
		Containers: []corev1.Container{{
			Name: "app",
			SecurityContext: &corev1.SecurityContext{
				AllowPrivilegeEscalation: new(false),
				RunAsNonRoot:             new(true),
				RunAsUser:                int64Ptr(1000),
				Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
			},
		}},
	}
}

// container returns the single mutable container of a spec built by
// restrictedSpec, for terse per-control mutation.
func container(spec *corev1.PodSpec) *corev1.SecurityContext {
	return spec.Containers[0].SecurityContext
}

func TestPodSecurityStandard_Levels(t *testing.T) {
	t.Run("restricted base is restricted", func(t *testing.T) {
		spec := restrictedSpec()
		assert.True(t, specMeetsPodSecurityBaseline(spec), "baseline")
		assert.True(t, specMeetsPodSecurityRestricted(spec), "restricted")
		assert.Equal(t, "restricted", specPodSecurityStandard(spec))
	})

	t.Run("privileged container is privileged level", func(t *testing.T) {
		spec := restrictedSpec()
		container(spec).Privileged = new(true)
		assert.False(t, specMeetsPodSecurityBaseline(spec), "baseline")
		assert.Equal(t, "privileged", specPodSecurityStandard(spec))
	})

	t.Run("baseline-compliant but no seccomp is baseline level", func(t *testing.T) {
		spec := restrictedSpec()
		spec.SecurityContext.SeccompProfile = nil // unset: ok for baseline, fails restricted
		assert.True(t, specMeetsPodSecurityBaseline(spec), "baseline")
		assert.False(t, specMeetsPodSecurityRestricted(spec), "restricted")
		assert.Equal(t, "baseline", specPodSecurityStandard(spec))
	})

	t.Run("nil and empty specs resolve to baseline", func(t *testing.T) {
		assert.NotPanics(t, func() {
			assert.Equal(t, "baseline", specPodSecurityStandard(nil))
			assert.Equal(t, "baseline", specPodSecurityStandard(&corev1.PodSpec{}))
		})
	})
}

// TestPodSecurityRestricted_WindowsPods checks that the Linux-only restricted
// controls (seccomp, allowPrivilegeEscalation, capabilities) do not apply to a
// pod with spec.os.name: windows, while runAsNonRoot still does. Verdicts
// measured with server-side dry-run Pod creates into namespaces enforcing
// baseline and restricted at "latest" on a minikube Kubernetes 1.37.0
// apiserver, 2026-12-03.
func TestPodSecurityRestricted_WindowsPods(t *testing.T) {
	minimal := func(os corev1.OSName, podNonRoot *bool) *corev1.PodSpec {
		return &corev1.PodSpec{
			OS:              &corev1.PodOS{Name: os},
			SecurityContext: &corev1.PodSecurityContext{RunAsNonRoot: podNonRoot},
			Containers:      []corev1.Container{{Name: "app", SecurityContext: &corev1.SecurityContext{}}},
		}
	}
	// Measured: admitted by restricted.
	assert.Equal(t, "restricted", specPodSecurityStandard(minimal(corev1.Windows, new(true))), "windows pod")
	// Measured: denied by restricted, "pod or container "app" must set securityContext.runAsNonRoot=true".
	assert.Equal(t, "baseline", specPodSecurityStandard(minimal(corev1.Windows, nil)), "windows pod without runAsNonRoot")
	// Measured: denied by restricted for allowPrivilegeEscalation, capabilities and seccompProfile.
	assert.Equal(t, "baseline", specPodSecurityStandard(minimal(corev1.Linux, new(true))), "linux pod")
}

// TestPodSecurityBaseline_Controls checks that each baseline control, violated
// in isolation, drops the spec below baseline.
func TestPodSecurityBaseline_Controls(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*corev1.PodSpec)
	}{
		{"privileged", func(s *corev1.PodSpec) { container(s).Privileged = new(true) }},
		{"hostNetwork", func(s *corev1.PodSpec) { s.HostNetwork = true }},
		{"hostPort", func(s *corev1.PodSpec) {
			s.Containers[0].Ports = []corev1.ContainerPort{{HostPort: 8080}}
		}},
		{"disallowed capability", func(s *corev1.PodSpec) {
			container(s).Capabilities.Add = []corev1.Capability{"SYS_ADMIN"}
		}},
		{"unconfined seccomp", func(s *corev1.PodSpec) {
			s.SecurityContext.SeccompProfile.Type = corev1.SeccompProfileTypeUnconfined
		}},
		{"unconfined apparmor", func(s *corev1.PodSpec) {
			container(s).AppArmorProfile = &corev1.AppArmorProfile{Type: corev1.AppArmorProfileTypeUnconfined}
		}},
		{"selinux user set", func(s *corev1.PodSpec) {
			container(s).SELinuxOptions = &corev1.SELinuxOptions{User: "system_u"}
		}},
		{"selinux disallowed type", func(s *corev1.PodSpec) {
			container(s).SELinuxOptions = &corev1.SELinuxOptions{Type: "unconfined_t"}
		}},
		{"procMount unmasked", func(s *corev1.PodSpec) {
			pm := corev1.UnmaskedProcMount
			container(s).ProcMount = &pm
		}},
		{"unsafe sysctl", func(s *corev1.PodSpec) {
			s.SecurityContext.Sysctls = []corev1.Sysctl{{Name: "kernel.msgmax", Value: "65536"}}
		}},
		{"hostPath volume", func(s *corev1.PodSpec) {
			s.Volumes = []corev1.Volume{{
				Name:     "host",
				HostPath: &corev1.HostPathVolumeSource{Path: "/"},
			}}
		}},
		{"windows hostProcess", func(s *corev1.PodSpec) {
			container(s).WindowsOptions = &corev1.WindowsSecurityContextOptions{HostProcess: new(true)}
		}},
		// Measured: kind cluster, Kubernetes v1.38.0, 2026-12-17: server dry-run
		// into a baseline namespace was denied, "host namespaces (container
		// "app" must not set hostCgroupNamespace=true)".
		{"hostCgroupNamespace", func(s *corev1.PodSpec) { s.Containers[0].HostCgroupNamespace = new(true) }},
		{"init container hostCgroupNamespace", func(s *corev1.PodSpec) {
			s.InitContainers = []corev1.Container{{Name: "init", HostCgroupNamespace: new(true)}}
		}},
		// Measured: kind cluster, Kubernetes v1.38.0, 2026-12-17: server dry-run
		// into a baseline namespace was denied, "seccompProfile (container "app"
		// must not set securityContext.seccompProfile.type to "OCI")".
		{"container OCI seccomp profile", func(s *corev1.PodSpec) {
			s.Containers[0].SecurityContext = &corev1.SecurityContext{
				SeccompProfile: &corev1.SeccompProfile{
					Type: corev1.SeccompProfileTypeOCI,
					OCI:  &corev1.SecurityProfileOCI{Ref: "docker.io/library/profile@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},
				},
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec := restrictedSpec()
			tc.mutate(spec)
			assert.False(t, specMeetsPodSecurityBaseline(spec), "must fail baseline")
			assert.Equal(t, "privileged", specPodSecurityStandard(spec))
		})
	}
}

// TestPodSecurityRestricted_CapabilityNamesAreExact checks that restricted
// matches capability names case-sensitively, as the PodSecurity admission
// plugin does. Verdicts measured with server-side dry-run Pod creates into
// namespaces enforcing baseline and restricted at "latest" on a minikube
// Kubernetes 1.37.0 apiserver, 2026-12-03.
func TestPodSecurityRestricted_CapabilityNamesAreExact(t *testing.T) {
	cases := []struct {
		name string
		caps *corev1.Capabilities
		want string
	}{
		// Measured: admitted by restricted.
		{"drop ALL", &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}}, "restricted"},
		// Measured: denied by restricted, `must set securityContext.capabilities.drop=["ALL"]`.
		{"drop all lowercase", &corev1.Capabilities{Drop: []corev1.Capability{"all"}}, "baseline"},
		// Measured: denied by baseline, `must not include "net_bind_service" in securityContext.capabilities.add`.
		{"add net_bind_service lowercase", &corev1.Capabilities{
			Drop: []corev1.Capability{"ALL"},
			Add:  []corev1.Capability{"net_bind_service"},
		}, "privileged"},
		// Synthetic: NET_BIND_SERVICE is the one capability restricted lets a
		// container add; no target showed this.
		{"add NET_BIND_SERVICE", &corev1.Capabilities{
			Drop: []corev1.Capability{"ALL"},
			Add:  []corev1.Capability{"NET_BIND_SERVICE"},
		}, "restricted"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec := restrictedSpec()
			container(spec).Capabilities = tc.caps
			assert.Equal(t, tc.want, specPodSecurityStandard(spec))
		})
	}
}

// TestPodSecurityRestricted_Controls checks that each restricted-only control,
// violated in isolation, drops a baseline-compliant spec from restricted to
// baseline.
// TestPodSecurityStandard_CgroupSettingsThatPass checks the 1.38 cgroup
// settings the upstream checks still accept.
// Measured: kind cluster, Kubernetes v1.38.0, 2026-12-17: a pod with
// hostCgroupNamespace: false and cgroupOptions.mountMode: ReadOnly was admitted
// by server dry-run into a restricted namespace.
func TestPodSecurityStandard_CgroupSettingsThatPass(t *testing.T) {
	spec := restrictedSpec()
	spec.Containers[0].HostCgroupNamespace = new(false)
	ro := corev1.CgroupMountModeReadOnly
	container(spec).CgroupOptions = &corev1.CgroupOptions{MountMode: &ro}
	assert.Equal(t, "restricted", specPodSecurityStandard(spec))
	assert.False(t, specUsesHostNamespaces(spec), "usesHostNamespaces")

	container(spec).CgroupOptions = &corev1.CgroupOptions{}
	assert.Equal(t, "restricted", specPodSecurityStandard(spec), "unset mountMode")

	spec.Containers[0].HostCgroupNamespace = new(true)
	assert.True(t, specUsesHostNamespaces(spec), "usesHostNamespaces with hostCgroupNamespace")
}

func TestPodSecurityRestricted_Controls(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*corev1.PodSpec)
	}{
		{"allowPrivilegeEscalation unset", func(s *corev1.PodSpec) {
			container(s).AllowPrivilegeEscalation = nil
		}},
		{"allowPrivilegeEscalation true", func(s *corev1.PodSpec) {
			container(s).AllowPrivilegeEscalation = new(true)
		}},
		{"runAsNonRoot unset", func(s *corev1.PodSpec) {
			s.SecurityContext.RunAsNonRoot = nil
			container(s).RunAsNonRoot = nil
		}},
		{"runAsUser 0", func(s *corev1.PodSpec) {
			container(s).RunAsUser = int64Ptr(0)
		}},
		{"missing seccomp profile", func(s *corev1.PodSpec) {
			s.SecurityContext.SeccompProfile = nil
		}},
		{"does not drop ALL", func(s *corev1.PodSpec) {
			container(s).Capabilities = &corev1.Capabilities{Drop: []corev1.Capability{"NET_RAW"}}
		}},
		{"adds baseline-allowed cap beyond NET_BIND_SERVICE", func(s *corev1.PodSpec) {
			// CHOWN is allowed by baseline but not by restricted's add list.
			container(s).Capabilities.Add = []corev1.Capability{"CHOWN"}
		}},
		// Measured: kind cluster, Kubernetes v1.38.0, 2026-12-17: server dry-run
		// was admitted by baseline and denied by restricted, "cgroupOptions
		// (container "app" must not set securityContext.cgroupOptions.mountMode
		// ...)".
		{"cgroup mountMode ReadWrite", func(s *corev1.PodSpec) {
			m := corev1.CgroupMountModeReadWrite
			container(s).CgroupOptions = &corev1.CgroupOptions{MountMode: &m}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec := restrictedSpec()
			tc.mutate(spec)
			assert.True(t, specMeetsPodSecurityBaseline(spec), "still meets baseline")
			assert.False(t, specMeetsPodSecurityRestricted(spec), "must fail restricted")
			assert.Equal(t, "baseline", specPodSecurityStandard(spec))
		})
	}
}

// TestPodSecurityStandard_PodLevelValues checks that a forbidden pod-level
// value fails its control even when every container overrides it, as the
// PodSecurity admission plugin judges each level on its own. Verdicts measured
// with server-side dry-run Pod creates into namespaces enforcing baseline and
// restricted at "latest" on a minikube Kubernetes 1.37.0 apiserver, 2026-12-03.
func TestPodSecurityStandard_PodLevelValues(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*corev1.PodSpec)
		want   string
	}{
		// Measured: denied by restricted, "pod must not set runAsUser=0".
		{"pod runAsUser 0, container 1000", func(s *corev1.PodSpec) {
			s.SecurityContext.RunAsUser = int64Ptr(0)
		}, "baseline"},
		// Measured: denied by restricted, "pod must not set securityContext.runAsNonRoot=false".
		{"pod runAsNonRoot false, container true", func(s *corev1.PodSpec) {
			s.SecurityContext.RunAsNonRoot = new(false)
		}, "baseline"},
		// Measured: denied by baseline, "pod must not set securityContext.seccompProfile.type to \"Unconfined\"".
		{"pod seccomp Unconfined, container RuntimeDefault", func(s *corev1.PodSpec) {
			s.SecurityContext.SeccompProfile.Type = corev1.SeccompProfileTypeUnconfined
			container(s).SeccompProfile = &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}
		}, "privileged"},
		// Measured: admitted by restricted; a container-level profile suffices.
		{"no pod seccomp, container RuntimeDefault", func(s *corev1.PodSpec) {
			s.SecurityContext.SeccompProfile = nil
			container(s).SeccompProfile = &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}
		}, "restricted"},
		// Measured: admitted by restricted; the container inherits runAsNonRoot=true.
		{"pod runAsNonRoot true, container unset", func(s *corev1.PodSpec) {
			s.SecurityContext.RunAsNonRoot = new(true)
			container(s).RunAsNonRoot = nil
		}, "restricted"},
		// Synthetic: a pod-level seccomp type outside the allowed set fails
		// baseline like Unconfined does; no target showed this.
		{"pod seccomp unknown type", func(s *corev1.PodSpec) {
			s.SecurityContext.SeccompProfile.Type = "Bogus"
			container(s).SeccompProfile = &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}
		}, "privileged"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec := restrictedSpec()
			tc.mutate(spec)
			assert.Equal(t, tc.want, specPodSecurityStandard(spec))
		})
	}
}

// TestPodSecurityStandard_Wiring confirms each workload kind wires the computed
// level to its own accessor, using the shared fixtures: hardened is restricted,
// podlevelnonroot is baseline (no seccomp), and the privileged kinds are
// privileged.
func TestPodSecurityStandard_Wiring(t *testing.T) {
	k8s := workloadSecurityK8s(t)

	t.Run("deployment tiers", func(t *testing.T) {
		hardened := deploymentByName(t, k8s, "hardened")
		assert.Equal(t, "restricted", hardened.GetPodSecurityStandard().Data, "hardened")
		assert.True(t, hardened.GetMeetsPodSecurityRestricted().Data, "hardened restricted")

		baseline := deploymentByName(t, k8s, "podlevelnonroot")
		assert.Equal(t, "baseline", baseline.GetPodSecurityStandard().Data, "podlevelnonroot")
		assert.True(t, baseline.GetMeetsPodSecurityBaseline().Data, "podlevelnonroot baseline")
		assert.False(t, baseline.GetMeetsPodSecurityRestricted().Data, "podlevelnonroot restricted")

		risky := deploymentByName(t, k8s, "risky")
		assert.Equal(t, "privileged", risky.GetPodSecurityStandard().Data, "risky")
		assert.False(t, risky.GetMeetsPodSecurityBaseline().Data, "risky baseline")
	})

	t.Run("privileged kinds", func(t *testing.T) {
		cases := []struct {
			name string
			list *plugin.TValue[[]any]
		}{
			{"ds-privileged", k8s.GetDaemonsets()},
			{"ss-privileged", k8s.GetStatefulsets()},
			{"rs-privileged", k8s.GetReplicasets()},
			{"job-privileged", k8s.GetJobs()},
			{"cronjob-privileged", k8s.GetCronjobs()},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				require.NoError(t, tc.list.Error)
				r := findPSSReader(t, tc.list.Data, tc.name)
				assert.Equal(t, "privileged", r.GetPodSecurityStandard().Data)
				assert.False(t, r.GetMeetsPodSecurityBaseline().Data)
				assert.False(t, r.GetMeetsPodSecurityRestricted().Data)
			})
		}
	})
}

// TestPodSecurityBaseline_AppArmor checks the AppArmor control against both
// the beta container annotations of a pod or pod template and the typed
// appArmorProfile fields. Verdicts measured with server-side dry-run creates of
// Pods and of Deployments with the same pod template into namespaces enforcing
// and warning at baseline and restricted ("latest") on a minikube Kubernetes
// 1.37.0 apiserver, 2026-12-03.
func TestPodSecurityBaseline_AppArmor(t *testing.T) {
	const key = "container.apparmor.security.beta.kubernetes.io/app"
	annotationCases := []struct {
		name        string
		annotations map[string]string
		want        string
	}{
		// Measured: a Deployment template with this annotation would violate
		// baseline, "annotation must not set AppArmor profile type to ...unconfined".
		{"annotation unconfined", map[string]string{key: "unconfined"}, "privileged"},
		// Measured: admitted by restricted.
		{"annotation runtime/default", map[string]string{key: "runtime/default"}, "restricted"},
		// Measured: admitted by restricted.
		{"annotation localhost profile", map[string]string{key: "localhost/foo"}, "restricted"},
		// Synthetic: an empty value is allowed upstream; no target showed this.
		{"annotation empty", map[string]string{key: ""}, "restricted"},
		// Synthetic: annotations outside the AppArmor prefix are ignored.
		{"unrelated annotation", map[string]string{"example.com/profile": "unconfined"}, "restricted"},
	}
	for _, tc := range annotationCases {
		t.Run(tc.name, func(t *testing.T) {
			level, err := podSecurityStandardOf(tc.annotations, restrictedSpec(), nil)
			require.NoError(t, err)
			assert.Equal(t, tc.want, level)
			baseline, err := meetsPodSecurityBaselineOf(tc.annotations, restrictedSpec(), nil)
			require.NoError(t, err)
			assert.Equal(t, tc.want != "privileged", baseline, "meetsPodSecurityBaseline")
			restricted, err := meetsPodSecurityRestrictedOf(tc.annotations, restrictedSpec(), nil)
			require.NoError(t, err)
			assert.Equal(t, tc.want == "restricted", restricted, "meetsPodSecurityRestricted")
		})
	}

	fieldCases := []struct {
		name    string
		profile corev1.AppArmorProfileType
		want    string
	}{
		// Measured: denied by baseline, "pod must not set AppArmor profile type to Unconfined".
		{"pod field Unconfined", corev1.AppArmorProfileTypeUnconfined, "privileged"},
		// Synthetic: a type outside RuntimeDefault and Localhost fails upstream;
		// the apiserver rejects it, so only a manifest can carry it.
		{"pod field unknown type", "Bogus", "privileged"},
		// Synthetic: the allowed types keep the spec restricted.
		{"pod field RuntimeDefault", corev1.AppArmorProfileTypeRuntimeDefault, "restricted"},
	}
	for _, tc := range fieldCases {
		t.Run(tc.name, func(t *testing.T) {
			spec := restrictedSpec()
			spec.SecurityContext.AppArmorProfile = &corev1.AppArmorProfile{Type: tc.profile}
			assert.Equal(t, tc.want, specPodSecurityStandard(spec))
		})
	}
}

// pssReader is the PSS accessor surface shared by every workload kind.
type pssReader interface {
	GetName() *plugin.TValue[string]
	GetPodSecurityStandard() *plugin.TValue[string]
	GetMeetsPodSecurityBaseline() *plugin.TValue[bool]
	GetMeetsPodSecurityRestricted() *plugin.TValue[bool]
}

func findPSSReader(t *testing.T, list []any, name string) pssReader {
	t.Helper()
	for i := range list {
		r := list[i].(pssReader)
		if r.GetName().Data == name {
			return r
		}
	}
	require.FailNowf(t, "workload not found", "%q not found", name)
	return nil
}

// The Pod Security Standards "Sysctls" allowed-values list grows between
// Kubernetes releases, and a stale copy reports ordinary workloads as baseline
// violations. Each name below was accepted at baseline by a live 1.34
// apiserver, and pods setting them were admitted by the kubelet, which only
// allows its own safe set.
func TestPodSecurityBaselineAllowsCurrentSafeSysctls(t *testing.T) {
	for _, name := range []string{
		"net.ipv4.tcp_keepalive_time",  // added in 1.29
		"net.ipv4.tcp_fin_timeout",     // added in 1.29
		"net.ipv4.tcp_keepalive_intvl", // added in 1.29
		"net.ipv4.tcp_keepalive_probes",
		"net.ipv4.tcp_rmem", // added in 1.32
		"net.ipv4.tcp_wmem",
	} {
		t.Run(name, func(t *testing.T) {
			spec := restrictedSpec()
			spec.SecurityContext.Sysctls = []corev1.Sysctl{{Name: name, Value: "600"}}
			assert.True(t, specBaselineSysctls(spec), "%s is a safe sysctl", name)
			assert.True(t, specMeetsPodSecurityBaseline(spec),
				"%s must not drop the spec out of baseline", name)
		})
	}
}

// A sysctl outside the safe set must still fail, or the test above would pass
// on an implementation that simply allowed everything.
func TestPodSecurityBaselineRejectsUnsafeSysctl(t *testing.T) {
	spec := restrictedSpec()
	spec.SecurityContext.Sysctls = []corev1.Sysctl{{Name: "kernel.shmall", Value: "1"}}
	assert.False(t, specBaselineSysctls(spec))
	assert.Equal(t, "privileged", specPodSecurityStandard(spec))
}

// TestPodSecurityStandard_UpstreamControls covers the controls the upstream
// PodSecurity policy added or relaxed between Kubernetes 1.31 and 1.37.
// Verdicts measured with server-side dry-run Pod creates into namespaces
// enforcing baseline and restricted at "latest" on a minikube Kubernetes
// 1.37.0 apiserver, 2026-12-03.
func TestPodSecurityStandard_UpstreamControls(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*corev1.PodSpec)
		want   string
	}{
		// Measured: admitted by restricted (allowed since 1.31).
		{"selinux type container_engine_t", func(s *corev1.PodSpec) {
			s.SecurityContext.SELinuxOptions = &corev1.SELinuxOptions{Type: "container_engine_t"}
		}, "restricted"},
		// Measured: admitted by restricted (allowed since 1.37).
		{"sysctls added in 1.37", func(s *corev1.PodSpec) {
			s.SecurityContext.Sysctls = []corev1.Sysctl{
				{Name: "net.ipv4.tcp_slow_start_after_idle", Value: "0"},
				{Name: "net.ipv4.tcp_notsent_lowat", Value: "16384"},
			}
		}, "restricted"},
		// Measured: admitted by restricted.
		{"image volume", func(s *corev1.PodSpec) {
			s.Volumes = []corev1.Volume{{Name: "img", VolumeSource: corev1.VolumeSource{
				Image: &corev1.ImageVolumeSource{Reference: "registry.k8s.io/pause:3.10"},
			}}}
		}, "restricted"},
		// Measured: denied by baseline, `probe or lifecycle host (container "app" uses probe or lifecycle host "10.0.0.1")`.
		{"liveness httpGet host", func(s *corev1.PodSpec) {
			s.Containers[0].LivenessProbe = &corev1.Probe{ProbeHandler: corev1.ProbeHandler{
				HTTPGet: &corev1.HTTPGetAction{Host: "10.0.0.1"},
			}}
		}, "privileged"},
		// Measured: denied by baseline, `uses probe or lifecycle host "example.com"`.
		{"readiness tcpSocket host", func(s *corev1.PodSpec) {
			s.Containers[0].ReadinessProbe = &corev1.Probe{ProbeHandler: corev1.ProbeHandler{
				TCPSocket: &corev1.TCPSocketAction{Host: "example.com"},
			}}
		}, "privileged"},
		// Measured: denied by baseline, `uses probe or lifecycle host "10.0.0.1"`.
		{"preStop httpGet host", func(s *corev1.PodSpec) {
			s.Containers[0].Lifecycle = &corev1.Lifecycle{PreStop: &corev1.LifecycleHandler{
				HTTPGet: &corev1.HTTPGetAction{Host: "10.0.0.1"},
			}}
		}, "privileged"},
		// Synthetic: a probe without a host stays allowed; no target showed this.
		{"startup httpGet without host", func(s *corev1.PodSpec) {
			s.Containers[0].StartupProbe = &corev1.Probe{ProbeHandler: corev1.ProbeHandler{
				HTTPGet: &corev1.HTTPGetAction{Path: "/healthz"},
			}}
		}, "restricted"},
		// Measured: admitted by restricted; hostUsers: false relaxes runAsUser
		// and runAsNonRoot (since 1.35).
		{"user namespace running as root", func(s *corev1.PodSpec) {
			s.HostUsers = new(false)
			s.SecurityContext.RunAsUser = int64Ptr(0)
			s.SecurityContext.RunAsNonRoot = new(false)
			container(s).RunAsUser = int64Ptr(0)
			container(s).RunAsNonRoot = new(false)
		}, "restricted"},
		// Measured: denied by restricted with `container "app" must not set
		// runAsUser=0`; hostUsers: true keeps the host user namespace.
		{"hostUsers true running as root", func(s *corev1.PodSpec) {
			s.HostUsers = new(true)
			container(s).RunAsUser = int64Ptr(0)
		}, "baseline"},
		// Measured: admitted by baseline, denied by restricted with
		// `must not set securityContext.procMount to "Unmasked"`.
		{"user namespace with unmasked procMount", func(s *corev1.PodSpec) {
			s.HostUsers = new(false)
			pm := corev1.UnmaskedProcMount
			container(s).ProcMount = &pm
		}, "baseline"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec := restrictedSpec()
			tc.mutate(spec)
			assert.Equal(t, tc.want, specPodSecurityStandard(spec))
		})
	}
}
