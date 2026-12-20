// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

// This file computes a workload's Pod Security Standards (PSS) level — the
// upstream Kubernetes security benchmark that replaced PodSecurityPolicy. Each
// workload kind exposes:
//
//   - podSecurityStandard()       the highest level the pod template satisfies,
//                                 one of "restricted", "baseline", "privileged"
//   - meetsPodSecurityBaseline()  whether it satisfies the baseline profile
//   - meetsPodSecurityRestricted() whether it satisfies the restricted profile
//
// The controls are evaluated against the typed PodSpec and reuse the rollup
// helpers in workload_security.go. Coverage follows the PSS control list at
// https://kubernetes.io/docs/concepts/security/pod-security-standards/ with two
// documented simplifications: seccomp is read from the typed securityContext
// fields only (the alpha annotations stopped counting in Kubernetes 1.19), and
// Linux-only controls treat the absence of a field as "not set" rather than
// inferring node defaults. AppArmor is read from both the typed fields and the
// container.apparmor.security.beta.kubernetes.io/* annotations on the pod or
// pod template, as the upstream check still does. A pod template with no containers cannot satisfy the
// restricted "must explicitly set" controls, so it resolves to "baseline".

import (
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
)

// baselineAllowedCapabilities is the set of Linux capabilities a baseline pod
// may add beyond the runtime default. Adding anything outside this set (or the
// ALL meta-capability) violates baseline.
var baselineAllowedCapabilities = map[string]struct{}{
	"AUDIT_WRITE": {}, "CHOWN": {}, "DAC_OVERRIDE": {}, "FOWNER": {},
	"FSETID": {}, "KILL": {}, "MKNOD": {}, "NET_BIND_SERVICE": {},
	"SETFCAP": {}, "SETGID": {}, "SETPCAP": {}, "SETUID": {}, "SYS_CHROOT": {},
}

// allowedSELinuxTypes are the SELinux types permitted by baseline; an empty
// type is also allowed. User and role must always be empty. container_engine_t
// was added in Kubernetes 1.31.
var allowedSELinuxTypes = map[string]struct{}{
	"container_t": {}, "container_init_t": {}, "container_kvm_t": {}, "container_engine_t": {},
}

// safeSysctls is the kubelet's safe sysctl set; baseline forbids any sysctl
// outside it. It mirrors the Pod Security Standards "Sysctls" allowed values,
// which gained the TCP keepalive and fin_timeout entries in Kubernetes 1.29,
// net.ipv4.tcp_rmem / net.ipv4.tcp_wmem in 1.32, and
// net.ipv4.tcp_slow_start_after_idle / net.ipv4.tcp_notsent_lowat in 1.37. Tuning TCP keepalives is
// routine for long-lived connections, so a stale list here reports ordinary
// workloads as baseline violations.
var safeSysctls = map[string]struct{}{
	"kernel.shm_rmid_forced":              {},
	"net.ipv4.ip_local_port_range":        {},
	"net.ipv4.ip_unprivileged_port_start": {},
	"net.ipv4.tcp_syncookies":             {},
	"net.ipv4.ping_group_range":           {},
	"net.ipv4.ip_local_reserved_ports":    {},
	"net.ipv4.tcp_keepalive_time":         {},
	"net.ipv4.tcp_fin_timeout":            {},
	"net.ipv4.tcp_keepalive_intvl":        {},
	"net.ipv4.tcp_keepalive_probes":       {},
	"net.ipv4.tcp_rmem":                   {},
	"net.ipv4.tcp_wmem":                   {},
	"net.ipv4.tcp_slow_start_after_idle":  {},
	"net.ipv4.tcp_notsent_lowat":          {},
}

// ---- baseline controls ----

func specBaselineHostPorts(spec *corev1.PodSpec) bool {
	for _, c := range allWorkloadContainers(spec) {
		for _, p := range c.Ports {
			if p.HostPort != 0 {
				return false
			}
		}
	}
	return true
}

func specBaselineCapabilities(spec *corev1.PodSpec) bool {
	for _, name := range specAddedCapabilities(spec) {
		if _, ok := baselineAllowedCapabilities[name.(string)]; !ok {
			return false
		}
	}
	return true
}

func seLinuxAllowed(o *corev1.SELinuxOptions) bool {
	if o == nil {
		return true
	}
	if o.User != "" || o.Role != "" {
		return false
	}
	if o.Type == "" {
		return true
	}
	_, ok := allowedSELinuxTypes[o.Type]
	return ok
}

func specBaselineSELinux(spec *corev1.PodSpec) bool {
	if spec == nil {
		return true
	}
	if spec.SecurityContext != nil && !seLinuxAllowed(spec.SecurityContext.SELinuxOptions) {
		return false
	}
	for _, c := range allWorkloadContainers(spec) {
		if c.SecurityContext != nil && !seLinuxAllowed(c.SecurityContext.SELinuxOptions) {
			return false
		}
	}
	return true
}

// specBaselineProcMount reports whether every container keeps the default
// /proc masks. Since Kubernetes 1.35 baseline allows any procMount in a pod
// with its own user namespace (hostUsers: false); restricted does not.
func specBaselineProcMount(spec *corev1.PodSpec) bool {
	if !specHostUsers(spec) {
		return true
	}
	return specDefaultProcMount(spec)
}

// specDefaultProcMount reports whether no container sets a procMount other
// than Default.
func specDefaultProcMount(spec *corev1.PodSpec) bool {
	for _, c := range allWorkloadContainers(spec) {
		if c.SecurityContext != nil && c.SecurityContext.ProcMount != nil &&
			*c.SecurityContext.ProcMount != corev1.DefaultProcMount {
			return false
		}
	}
	return true
}

// appArmorAllowed reports whether a typed AppArmor profile is unset or one of
// the types baseline allows, RuntimeDefault or Localhost.
func appArmorAllowed(p *corev1.AppArmorProfile) bool {
	return p == nil || p.Type == corev1.AppArmorProfileTypeRuntimeDefault ||
		p.Type == corev1.AppArmorProfileTypeLocalhost
}

// appArmorAnnotationPrefix is the key prefix of the beta per-container AppArmor
// annotations, which the PodSecurity admission plugin still evaluates.
const appArmorAnnotationPrefix = "container.apparmor.security.beta.kubernetes.io/"

// appArmorAnnotationsAllowed reports whether every AppArmor annotation on the
// pod (or pod template) names an allowed profile: empty, runtime/default, or a
// localhost/ profile. Any other value, such as unconfined, fails baseline.
func appArmorAnnotationsAllowed(annotations map[string]string) bool {
	for k, v := range annotations {
		if !strings.HasPrefix(k, appArmorAnnotationPrefix) {
			continue
		}
		if v != "" && v != "runtime/default" && !strings.HasPrefix(v, "localhost/") {
			return false
		}
	}
	return true
}

func specBaselineAppArmor(spec *corev1.PodSpec) bool {
	if spec == nil {
		return true
	}
	if spec.SecurityContext != nil && !appArmorAllowed(spec.SecurityContext.AppArmorProfile) {
		return false
	}
	for _, c := range allWorkloadContainers(spec) {
		if c.SecurityContext != nil && !appArmorAllowed(c.SecurityContext.AppArmorProfile) {
			return false
		}
	}
	return true
}

// probeOrHandlerHost reports whether an HTTP GET or TCP socket action sets a host.
func probeOrHandlerHost(httpGet *corev1.HTTPGetAction, tcp *corev1.TCPSocketAction) bool {
	return (httpGet != nil && httpGet.Host != "") || (tcp != nil && tcp.Host != "")
}

// specBaselineProbeHosts reports whether no probe or lifecycle handler targets
// an explicit host. Baseline forbids the host field there since Kubernetes
// 1.34, because it lets the kubelet send requests to arbitrary addresses.
func specBaselineProbeHosts(spec *corev1.PodSpec) bool {
	for _, c := range allWorkloadContainers(spec) {
		for _, p := range []*corev1.Probe{c.LivenessProbe, c.ReadinessProbe, c.StartupProbe} {
			if p != nil && probeOrHandlerHost(p.HTTPGet, p.TCPSocket) {
				return false
			}
		}
		if c.Lifecycle == nil {
			continue
		}
		for _, h := range []*corev1.LifecycleHandler{c.Lifecycle.PostStart, c.Lifecycle.PreStop} {
			if h != nil && probeOrHandlerHost(h.HTTPGet, h.TCPSocket) {
				return false
			}
		}
	}
	return true
}

func specBaselineSysctls(spec *corev1.PodSpec) bool {
	if spec == nil || spec.SecurityContext == nil {
		return true
	}
	for _, s := range spec.SecurityContext.Sysctls {
		if _, ok := safeSysctls[s.Name]; !ok {
			return false
		}
	}
	return true
}

func specBaselineHostProcess(spec *corev1.PodSpec) bool {
	hostProcess := func(w *corev1.WindowsSecurityContextOptions) bool {
		return w != nil && w.HostProcess != nil && *w.HostProcess
	}
	if spec == nil {
		return true
	}
	if spec.SecurityContext != nil && hostProcess(spec.SecurityContext.WindowsOptions) {
		return false
	}
	for _, c := range allWorkloadContainers(spec) {
		if c.SecurityContext != nil && hostProcess(c.SecurityContext.WindowsOptions) {
			return false
		}
	}
	return true
}

func specMeetsPodSecurityBaseline(spec *corev1.PodSpec) bool {
	return !specRunsPrivileged(spec) &&
		!specUsesHostNamespaces(spec) &&
		// HostPath Volumes is a *baseline* control upstream, not restricted-only.
		// Omitting it here reported a node-agent DaemonSet as baseline-compliant
		// while PodSecurity enforcement refuses to admit it.
		!specUsesHostPath(spec) &&
		specBaselineSeccomp(spec) &&
		specBaselineHostPorts(spec) &&
		specBaselineCapabilities(spec) &&
		specBaselineSELinux(spec) &&
		specBaselineProcMount(spec) &&
		specBaselineAppArmor(spec) &&
		specBaselineSysctls(spec) &&
		specBaselineHostProcess(spec) &&
		specBaselineProbeHosts(spec)
}

// ---- restricted controls (evaluated on top of baseline) ----

// restrictedAllowedVolume reports whether a volume uses one of the restricted
// profile's allowed source types. Exactly one source is set on a volume, so a
// match on any allowed source means the volume is permitted.
func restrictedAllowedVolume(v corev1.Volume) bool {
	s := v.VolumeSource
	return s.ConfigMap != nil || s.CSI != nil || s.DownwardAPI != nil ||
		s.EmptyDir != nil || s.Ephemeral != nil || s.Image != nil ||
		s.PersistentVolumeClaim != nil || s.Projected != nil || s.Secret != nil
}

func specRestrictedVolumeTypes(spec *corev1.PodSpec) bool {
	if spec == nil {
		return true
	}
	for i := range spec.Volumes {
		if !restrictedAllowedVolume(spec.Volumes[i]) {
			return false
		}
	}
	return true
}

// specRestrictedRunAsNonRoot reports whether every container is required to run
// as non-root. As in the upstream PodSecurity admission check, the pod-level and
// container-level values are judged independently: runAsNonRoot=false is
// forbidden wherever it is set, even when every container overrides it, and a
// container that leaves the field unset needs runAsNonRoot=true on the pod.
func specRestrictedRunAsNonRoot(spec *corev1.PodSpec) bool {
	containers := allWorkloadContainers(spec)
	if len(containers) == 0 {
		return false
	}
	podNonRoot := false
	if spec.SecurityContext != nil && spec.SecurityContext.RunAsNonRoot != nil {
		if !*spec.SecurityContext.RunAsNonRoot {
			return false
		}
		podNonRoot = true
	}
	for _, c := range containers {
		if c.SecurityContext != nil && c.SecurityContext.RunAsNonRoot != nil {
			if !*c.SecurityContext.RunAsNonRoot {
				return false
			}
		} else if !podNonRoot {
			return false
		}
	}
	return true
}

// specRestrictedRunAsUser reports whether neither the pod nor any container sets
// runAsUser to 0. Upstream forbids the value at either level, so a pod-level 0
// fails even when every container sets its own non-zero user.
func specRestrictedRunAsUser(spec *corev1.PodSpec) bool {
	if spec == nil {
		return true
	}
	if spec.SecurityContext != nil && spec.SecurityContext.RunAsUser != nil && *spec.SecurityContext.RunAsUser == 0 {
		return false
	}
	for _, c := range allWorkloadContainers(spec) {
		if c.SecurityContext != nil && c.SecurityContext.RunAsUser != nil && *c.SecurityContext.RunAsUser == 0 {
			return false
		}
	}
	return true
}

// pssSeccompAllowed reports whether a seccomp profile type is one the Pod
// Security Standards accept when it is set: RuntimeDefault or Localhost.
// OCI is not accepted: pod-security-admission v0.38.0 rejects it at baseline,
// and a Kubernetes 1.38 API server denied a pod with an OCI profile.
func pssSeccompAllowed(p *corev1.SeccompProfile) bool {
	return p.Type == corev1.SeccompProfileTypeRuntimeDefault || p.Type == corev1.SeccompProfileTypeLocalhost
}

// specBaselineSeccomp reports whether no seccomp profile set on the pod or on
// any container is outside RuntimeDefault and Localhost. Each level is judged on
// its own value: an Unconfined pod default fails even when every container sets
// its own profile.
func specBaselineSeccomp(spec *corev1.PodSpec) bool {
	if spec == nil {
		return true
	}
	if spec.SecurityContext != nil && spec.SecurityContext.SeccompProfile != nil &&
		!pssSeccompAllowed(spec.SecurityContext.SeccompProfile) {
		return false
	}
	for _, c := range allWorkloadContainers(spec) {
		if c.SecurityContext != nil && c.SecurityContext.SeccompProfile != nil &&
			!pssSeccompAllowed(c.SecurityContext.SeccompProfile) {
			return false
		}
	}
	return true
}

// specRestrictedSeccomp adds the restricted requirement on top of
// specBaselineSeccomp: a container that sets no profile of its own needs an
// allowed profile on the pod.
func specRestrictedSeccomp(spec *corev1.PodSpec) bool {
	containers := allWorkloadContainers(spec)
	if len(containers) == 0 || !specBaselineSeccomp(spec) {
		return false
	}
	podSet := spec.SecurityContext != nil && spec.SecurityContext.SeccompProfile != nil
	for _, c := range containers {
		if (c.SecurityContext == nil || c.SecurityContext.SeccompProfile == nil) && !podSet {
			return false
		}
	}
	return true
}

// specRestrictedCapabilities reports whether every container drops ALL and adds
// nothing beyond NET_BIND_SERVICE. Both names are matched exactly, as the
// upstream PodSecurity admission check does: drop: ["all"] does not satisfy
// restricted, even though container runtimes treat it as ALL. dropsAllCapabilities
// keeps the runtime's case-insensitive reading.
func specRestrictedCapabilities(spec *corev1.PodSpec) bool {
	containers := allWorkloadContainers(spec)
	if len(containers) == 0 {
		return false
	}
	for _, c := range containers {
		if c.SecurityContext == nil || c.SecurityContext.Capabilities == nil ||
			!slices.Contains(c.SecurityContext.Capabilities.Drop, "ALL") {
			return false
		}
		for _, a := range c.SecurityContext.Capabilities.Add {
			if a != "NET_BIND_SERVICE" {
				return false
			}
		}
	}
	return true
}

// specRestrictedCgroupOptions reports whether every container leaves
// cgroupOptions.mountMode unset or ReadOnly. Restricted forbids a writable
// cgroup filesystem since Kubernetes 1.38; the upstream check does not exempt
// Windows pods.
func specRestrictedCgroupOptions(spec *corev1.PodSpec) bool {
	for _, c := range allWorkloadContainers(spec) {
		if c.SecurityContext == nil || c.SecurityContext.CgroupOptions == nil {
			continue
		}
		m := c.SecurityContext.CgroupOptions.MountMode
		if m != nil && *m != corev1.CgroupMountModeReadOnly {
			return false
		}
	}
	return true
}

func specMeetsPodSecurityRestricted(spec *corev1.PodSpec) bool {
	return specMeetsPodSecurityBaseline(spec) &&
		specRestrictedVolumeTypes(spec) &&
		specRestrictedCgroupOptions(spec) &&
		// Since Kubernetes 1.35 a pod with its own user namespace
		// (hostUsers: false) may run as UID 0, which maps to an unprivileged
		// user on the node.
		(!specHostUsers(spec) || specRestrictedRunAsNonRoot(spec)) &&
		(!specHostUsers(spec) || specRestrictedRunAsUser(spec)) &&
		specDefaultProcMount(spec) &&
		specRestrictedLinuxControls(spec)
}

// specIsWindows reports whether the pod declares spec.os.name: windows.
func specIsWindows(spec *corev1.PodSpec) bool {
	return spec != nil && spec.OS != nil && spec.OS.Name == corev1.Windows
}

// specRestrictedLinuxControls evaluates the restricted controls that apply only
// to Linux: seccomp, allowPrivilegeEscalation and capabilities. Since
// Kubernetes 1.25 the upstream checks pass a pod that sets spec.os.name to
// windows, where these fields do not exist.
func specRestrictedLinuxControls(spec *corev1.PodSpec) bool {
	if specIsWindows(spec) {
		return true
	}
	return specRestrictedSeccomp(spec) &&
		!specAllowsPrivilegeEscalation(spec) &&
		specRestrictedCapabilities(spec)
}

// specPodSecurityStandard returns the highest (most restrictive) Pod Security
// Standards level the pod template satisfies.
func specPodSecurityStandard(spec *corev1.PodSpec) string {
	switch {
	case specMeetsPodSecurityRestricted(spec):
		return "restricted"
	case specMeetsPodSecurityBaseline(spec):
		return "baseline"
	default:
		return "privileged"
	}
}

// podSecurityStandardOf, meetsPodSecurityBaselineOf and
// meetsPodSecurityRestrictedOf combine the pod spec controls with the AppArmor
// annotations of the pod or pod template, in the (value, error) shape the
// generated resource accessors expect. AppArmor is a baseline control, so a
// forbidden annotation drops the level to privileged.
func podSecurityStandardOf(annotations map[string]string, spec *corev1.PodSpec, err error) (string, error) {
	if err != nil {
		return "", err
	}
	if !appArmorAnnotationsAllowed(annotations) {
		return "privileged", nil
	}
	return specPodSecurityStandard(spec), nil
}

func meetsPodSecurityBaselineOf(annotations map[string]string, spec *corev1.PodSpec, err error) (bool, error) {
	if err != nil {
		return false, err
	}
	return appArmorAnnotationsAllowed(annotations) && specMeetsPodSecurityBaseline(spec), nil
}

func meetsPodSecurityRestrictedOf(annotations map[string]string, spec *corev1.PodSpec, err error) (bool, error) {
	if err != nil {
		return false, err
	}
	return appArmorAnnotationsAllowed(annotations) && specMeetsPodSecurityRestricted(spec), nil
}

// ---- per-kind wiring ----

// podSecurityTemplate returns the annotations and spec PodSecurity evaluates
// for the pod.
func (k *mqlK8sPod) podSecurityTemplate() (map[string]string, *corev1.PodSpec, error) {
	p, err := k.getPod()
	if err != nil {
		return nil, nil, err
	}
	return p.Annotations, &p.Spec, nil
}

func (k *mqlK8sPod) podSecurityStandard() (string, error) {
	return podSecurityStandardOf(k.podSecurityTemplate())
}

func (k *mqlK8sPod) meetsPodSecurityBaseline() (bool, error) {
	return meetsPodSecurityBaselineOf(k.podSecurityTemplate())
}

func (k *mqlK8sPod) meetsPodSecurityRestricted() (bool, error) {
	return meetsPodSecurityRestrictedOf(k.podSecurityTemplate())
}

// podSecurityTemplate returns the annotations and spec PodSecurity evaluates
// for the deployment.
func (k *mqlK8sDeployment) podSecurityTemplate() (map[string]string, *corev1.PodSpec, error) {
	d, err := k.getDeployment()
	if err != nil {
		return nil, nil, err
	}
	return d.Spec.Template.Annotations, &d.Spec.Template.Spec, nil
}

func (k *mqlK8sDeployment) podSecurityStandard() (string, error) {
	return podSecurityStandardOf(k.podSecurityTemplate())
}

func (k *mqlK8sDeployment) meetsPodSecurityBaseline() (bool, error) {
	return meetsPodSecurityBaselineOf(k.podSecurityTemplate())
}

func (k *mqlK8sDeployment) meetsPodSecurityRestricted() (bool, error) {
	return meetsPodSecurityRestrictedOf(k.podSecurityTemplate())
}

// podSecurityTemplate returns the annotations and spec PodSecurity evaluates
// for the daemonset.
func (k *mqlK8sDaemonset) podSecurityTemplate() (map[string]string, *corev1.PodSpec, error) {
	d, err := k.getDaemonSet()
	if err != nil {
		return nil, nil, err
	}
	return d.Spec.Template.Annotations, &d.Spec.Template.Spec, nil
}

func (k *mqlK8sDaemonset) podSecurityStandard() (string, error) {
	return podSecurityStandardOf(k.podSecurityTemplate())
}

func (k *mqlK8sDaemonset) meetsPodSecurityBaseline() (bool, error) {
	return meetsPodSecurityBaselineOf(k.podSecurityTemplate())
}

func (k *mqlK8sDaemonset) meetsPodSecurityRestricted() (bool, error) {
	return meetsPodSecurityRestrictedOf(k.podSecurityTemplate())
}

// podSecurityTemplate returns the annotations and spec PodSecurity evaluates
// for the statefulset.
func (k *mqlK8sStatefulset) podSecurityTemplate() (map[string]string, *corev1.PodSpec, error) {
	d, err := k.getStatefulSet()
	if err != nil {
		return nil, nil, err
	}
	return d.Spec.Template.Annotations, &d.Spec.Template.Spec, nil
}

func (k *mqlK8sStatefulset) podSecurityStandard() (string, error) {
	return podSecurityStandardOf(k.podSecurityTemplate())
}

func (k *mqlK8sStatefulset) meetsPodSecurityBaseline() (bool, error) {
	return meetsPodSecurityBaselineOf(k.podSecurityTemplate())
}

func (k *mqlK8sStatefulset) meetsPodSecurityRestricted() (bool, error) {
	return meetsPodSecurityRestrictedOf(k.podSecurityTemplate())
}

// podSecurityTemplate returns the annotations and spec PodSecurity evaluates
// for the replicaset.
func (k *mqlK8sReplicaset) podSecurityTemplate() (map[string]string, *corev1.PodSpec, error) {
	d, err := k.getReplicaSet()
	if err != nil {
		return nil, nil, err
	}
	return d.Spec.Template.Annotations, &d.Spec.Template.Spec, nil
}

func (k *mqlK8sReplicaset) podSecurityStandard() (string, error) {
	return podSecurityStandardOf(k.podSecurityTemplate())
}

func (k *mqlK8sReplicaset) meetsPodSecurityBaseline() (bool, error) {
	return meetsPodSecurityBaselineOf(k.podSecurityTemplate())
}

func (k *mqlK8sReplicaset) meetsPodSecurityRestricted() (bool, error) {
	return meetsPodSecurityRestrictedOf(k.podSecurityTemplate())
}

// podSecurityTemplate returns the annotations and spec PodSecurity evaluates
// for the job.
func (k *mqlK8sJob) podSecurityTemplate() (map[string]string, *corev1.PodSpec, error) {
	d, err := k.getJob()
	if err != nil {
		return nil, nil, err
	}
	return d.Spec.Template.Annotations, &d.Spec.Template.Spec, nil
}

func (k *mqlK8sJob) podSecurityStandard() (string, error) {
	return podSecurityStandardOf(k.podSecurityTemplate())
}

func (k *mqlK8sJob) meetsPodSecurityBaseline() (bool, error) {
	return meetsPodSecurityBaselineOf(k.podSecurityTemplate())
}

func (k *mqlK8sJob) meetsPodSecurityRestricted() (bool, error) {
	return meetsPodSecurityRestrictedOf(k.podSecurityTemplate())
}

// podSecurityTemplate returns the annotations and spec PodSecurity evaluates
// for the cronjob.
func (k *mqlK8sCronjob) podSecurityTemplate() (map[string]string, *corev1.PodSpec, error) {
	d, err := k.getCronJob()
	if err != nil {
		return nil, nil, err
	}
	return d.Spec.JobTemplate.Spec.Template.Annotations, &d.Spec.JobTemplate.Spec.Template.Spec, nil
}

func (k *mqlK8sCronjob) podSecurityStandard() (string, error) {
	return podSecurityStandardOf(k.podSecurityTemplate())
}

func (k *mqlK8sCronjob) meetsPodSecurityBaseline() (bool, error) {
	return meetsPodSecurityBaselineOf(k.podSecurityTemplate())
}

func (k *mqlK8sCronjob) meetsPodSecurityRestricted() (bool, error) {
	return meetsPodSecurityRestrictedOf(k.podSecurityTemplate())
}
