// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
)

func TestPodImageRefs(t *testing.T) {
	t.Run("status wins over spec and refs are sorted and unique", func(t *testing.T) {
		pod := newTestPod("ns", "p", "u", nil, "nginx:1.25", "redis:7")
		pod.Status.ContainerStatuses[0].ImageID = "docker.io/library/nginx@sha256:aaa"
		pod.Status.ContainerStatuses[1].ImageID = "docker.io/library/redis@sha256:bbb"
		assert.Equal(t, []string{"docker.io/library/nginx@sha256:aaa", "docker.io/library/redis@sha256:bbb"}, podImageRefs(&pod))
	})
	t.Run("falls back to spec without status", func(t *testing.T) {
		pod := newTestPod("ns", "p", "u", nil, "nginx:1.25")
		pod.Status.ContainerStatuses = nil
		assert.Equal(t, []string{"nginx:1.25"}, podImageRefs(&pod))
	})
	t.Run("init containers count", func(t *testing.T) {
		pod := newTestPod("ns", "p", "u", nil)
		pod.Spec.InitContainers = []corev1.Container{{Name: "init", Image: "busybox:1.36"}}
		assert.Equal(t, []string{"busybox:1.36"}, podImageRefs(&pod))
	})
}

func TestImageTagRef(t *testing.T) {
	for image, want := range map[string]string{
		"registry.k8s.io/kube-proxy:v1.37.0": "registry.k8s.io/kube-proxy:v1.37.0",
		"nginx:1.25":                         "nginx:1.25",
		"localhost:5000/app:1.2":             "localhost:5000/app:1.2",
		"  nginx:1.25  ":                     "nginx:1.25",
		"nginx":                              "",
		"localhost:5000/app":                 "",
		"nginx@sha256:aaa":                   "",
		"nginx:1.25@sha256:aaa":              "",
		"sha256:aaa":                         "",
		"":                                   "",
	} {
		got, ok := imageTagRef(image)
		assert.Equal(t, want, got, image)
		assert.Equal(t, want != "", ok, image)
	}
}

func TestPodImageTags(t *testing.T) {
	t.Run("the status image is the tag the digest runs as", func(t *testing.T) {
		pod := newTestPod("kube-system", "kube-proxy-x", "u", nil, "registry.k8s.io/kube-proxy:v1.37.0")
		pod.Status.ContainerStatuses[0].ImageID = "registry.k8s.io/kube-proxy@sha256:aaa"
		images := resolvePodImages(&pod, nil)
		require.Contains(t, images, "registry.k8s.io/kube-proxy@sha256:aaa")
		assert.Equal(t, map[string]struct{}{"registry.k8s.io/kube-proxy:v1.37.0": {}}, images["registry.k8s.io/kube-proxy@sha256:aaa"].tags)
	})
	t.Run("two tags of one digest are both kept", func(t *testing.T) {
		pod := newTestPod("ns", "p", "u", nil, "app:1.2", "app:latest")
		pod.Status.ContainerStatuses[0].ImageID = "docker.io/library/app@sha256:aaa"
		pod.Status.ContainerStatuses[1].ImageID = "docker.io/library/app@sha256:aaa"
		images := resolvePodImages(&pod, nil)
		require.Len(t, images, 1)
		assert.Equal(t, map[string]struct{}{"app:1.2": {}, "app:latest": {}}, images["docker.io/library/app@sha256:aaa"].tags)
	})
	t.Run("an image named by digest or runtime id has no tag", func(t *testing.T) {
		pod := newTestPod("ns", "p", "u", nil, "app@sha256:aaa", "sha256:bbb")
		for _, img := range resolvePodImages(&pod, nil) {
			assert.Empty(t, img.tags, img.resolvedImage)
		}
	})
	t.Run("the spec image when there is no status", func(t *testing.T) {
		pod := newTestPod("ns", "p", "u", nil, "nginx:1.25")
		pod.Status.ContainerStatuses = nil
		assert.Equal(t, map[string]struct{}{"nginx:1.25": {}}, resolvePodImages(&pod, nil)["nginx:1.25"].tags)
	})
}
