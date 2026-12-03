// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	corev1 "k8s.io/api/core/v1"
)

func TestContainerStatusUserArgs(t *testing.T) {
	// Measured: minikube, Kubernetes v1.37.0, containerd 2.3.4, 2026-12-03; a
	// postgres container whose image runs as root.
	got := containerStatusUserArgs(&corev1.ContainerUser{Linux: &corev1.LinuxContainerUser{
		UID: 0, GID: 0, SupplementalGroups: []int64{0, 1, 2, 3, 4, 6, 10, 11, 20, 26, 27, 70},
	}})
	assert.Equal(t, int64(0), got["userUid"].Value)
	assert.Equal(t, int64(0), got["userGid"].Value)
	assert.Equal(t, []any{int64(0), int64(1), int64(2), int64(3), int64(4), int64(6), int64(10), int64(11), int64(20), int64(26), int64(27), int64(70)}, got["userSupplementalGroups"].Value)

	// Synthetic: a non-root identity with no supplemental groups reads an empty
	// list, not null.
	got = containerStatusUserArgs(&corev1.ContainerUser{Linux: &corev1.LinuxContainerUser{UID: 65532, GID: 65532}})
	assert.Equal(t, int64(65532), got["userUid"].Value)
	assert.Equal(t, int64(65532), got["userGid"].Value)
	assert.Equal(t, []any{}, got["userSupplementalGroups"].Value)

	// Measured: same cluster, a container still in ContainerCreating carries no
	// user (nil); an empty ContainerUser is synthetic. The fields are null,
	// never 0, which would read as root.
	for _, user := range []*corev1.ContainerUser{nil, {}} {
		got = containerStatusUserArgs(user)
		for _, k := range []string{"userUid", "userGid", "userSupplementalGroups"} {
			assert.Nil(t, got[k].Value, k)
		}
	}
}

// Synthetic: the webhook's object selector matches the label value "true"
// exactly, so "false" and an absent label do not opt in.
func TestPodUsesAzureWorkloadIdentity(t *testing.T) {
	pods := cloudIdentityK8s(t).GetPods()
	name := func(p *mqlK8sPod) string { return p.Name.Data }
	cases := map[string]bool{
		"azure-opted-in":     true,
		"azure-not-opted-in": false,
		"no-label":           false,
	}
	for pod, want := range cases {
		t.Run(pod, func(t *testing.T) {
			assertValue(t, findByName(t, pods, pod, name).GetUsesAzureWorkloadIdentity(), want, "usesAzureWorkloadIdentity")
		})
	}
}
