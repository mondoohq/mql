// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMatchAddonImage(t *testing.T) {
	const digest = "sha256:594ceea76b01c592858f803f9ff4d2cb40542cae2060410b2c95f75907d659e1"

	tests := []struct {
		name    string
		image   string
		product string // empty: no match
		version string
	}{
		// Synthetic: default registry from the project's chart.
		{"upstream registry", "registry.k8s.io/ingress-nginx/controller:v1.15.1", "ingress-nginx", "1.15.1"},
		// Synthetic: a private mirror adds path segments in front of the repository.
		{"private mirror", "registry.example.com/mirror/ingress-nginx/controller:v1.15.1", "ingress-nginx", "1.15.1"},
		// Synthetic: a registry with a port.
		{"registry with port", "harbor.internal:5000/proxy/quay.io/cilium/cilium:v1.18.0", "cilium", "1.18.0"},
		// Synthetic: tag and digest together, as the ingress-nginx and cilium charts render them.
		{"tag and digest", "quay.io/cilium/cilium:v1.18.0@" + digest, "cilium", "1.18.0"},
		// Synthetic: digest only, no tag to read a version from.
		{"digest only", "quay.io/argoproj/argocd@" + digest, "argocd", ""},
		// Synthetic: latest names no version.
		{"latest", "quay.io/argoproj/argocd:latest", "argocd", ""},
		// Synthetic: no tag means latest.
		{"untagged", "quay.io/argoproj/argocd", "argocd", ""},
		// Synthetic: a tag without a leading v is kept as is.
		{"tag without v", "docker.io/istio/pilot:1.27.0", "istio", "1.27.0"},
		// Synthetic: a v that does not start a number stays.
		{"non-numeric tag", "cr.l5d.io/linkerd/controller:stable-2.14.10", "linkerd", "stable-2.14.10"},
		// Synthetic: Docker Hub official image, normalized to library/traefik.
		{"docker hub library image", "traefik:v3.1.0", "traefik", "3.1.0"},
		// Synthetic: Amazon EKS CoreDNS add-on image path.
		{"eks coredns", "602401143452.dkr.ecr.us-west-2.amazonaws.com/eks/coredns:v1.11.3-eksbuild.1", "coredns", "1.11.3-eksbuild.1"},
		// Synthetic: plain nginx is a web server, not ingress-nginx.
		{"plain nginx", "nginx:1.27", "", ""},
		// Synthetic: the F5 NGINX Ingress Controller is a different product.
		{"nginx inc ingress", "nginx/nginx-ingress:3.6.0", "", ""},
		// Synthetic: matching is by whole path segments, not by string suffix.
		{"partial segment", "example.com/notcilium/cilium:v1.0.0", "", ""},
		{"partial last segment", "example.com/cilium/xcilium:v1.0.0", "", ""},
		// Synthetic: injected sidecar proxies are not add-on components.
		{"istio sidecar", "docker.io/istio/proxyv2:1.27.0", "", ""},
		{"linkerd sidecar", "cr.l5d.io/linkerd/proxy:stable-2.14.10", "", ""},
		// Synthetic: an unparseable reference.
		{"invalid", "UPPER/Case:tag", "", ""},
		{"empty", "", "", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m, ok := matchAddonImage(tc.image)
			if tc.product == "" {
				assert.False(t, ok, "matched %q", tc.image)
				return
			}
			require.True(t, ok)
			assert.Equal(t, tc.product, addonSignatures[m.signature].product)
			assert.Equal(t, tc.version, m.version)
		})
	}
}

// Synthetic: every signature matches its own repository under a mirror
// registry, and no earlier signature shadows a later one.
func TestAddonSignaturesAreDistinct(t *testing.T) {
	categories := map[string]bool{
		addonCategoryAutoscaler: true, addonCategoryBackup: true, addonCategoryCertificates: true,
		addonCategoryCNI: true, addonCategoryDNS: true, addonCategoryGitOps: true,
		addonCategoryIngress: true, addonCategoryMonitoring: true, addonCategoryPolicy: true,
		addonCategoryRuntimeSecurity: true, addonCategorySecrets: true, addonCategoryServiceMesh: true,
	}
	for i, sig := range addonSignatures {
		m, ok := matchAddonImage("mirror.example.com/cache/" + sig.repo + ":v1.0.0")
		require.True(t, ok, sig.repo)
		assert.Equal(t, i, m.signature, "%s is shadowed by %s", sig.repo, addonSignatures[m.signature].repo)
		assert.True(t, categories[sig.category], "%s has unknown category %q", sig.repo, sig.category)
	}
}
