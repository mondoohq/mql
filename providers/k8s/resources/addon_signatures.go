// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"

	"github.com/distribution/reference"
)

// Add-on categories, the closed set k8s.addon.category reports.
const (
	addonCategoryAutoscaler      = "autoscaler"
	addonCategoryBackup          = "backup"
	addonCategoryCertificates    = "certificates"
	addonCategoryCNI             = "cni"
	addonCategoryDNS             = "dns"
	addonCategoryGitOps          = "gitops"
	addonCategoryIngress         = "ingress"
	addonCategoryMonitoring      = "monitoring"
	addonCategoryPolicy          = "policy"
	addonCategoryRuntimeSecurity = "runtimeSecurity"
	addonCategorySecrets         = "secrets"
	addonCategoryServiceMesh     = "serviceMesh"
)

// addonSignature recognizes one component image of an add-on.
//
// repo is matched against the trailing, whole path segments of the image's
// repository path, with the registry removed, so a mirror such as
// registry.example.com/mirror/cilium/cilium still matches "cilium/cilium",
// while "notcilium/cilium" does not. A single-segment repo is used only for a
// name no other project ships under (traefik, aws-load-balancer-controller).
//
// primary marks the component whose image tag is the product's release
// version; the add-on's version is read from it.
type addonSignature struct {
	product  string
	category string
	repo     string
	primary  bool
}

// addonSignatures lists the components recognized, grouped by product. The
// order matters only for the version: within one add-on, the earliest
// primary signature with a usable tag decides it.
//
// Sidecar images that are injected into application pods (istio/proxyv2,
// linkerd/proxy) are deliberately absent: they would report the mesh in every
// meshed application's namespace.
var addonSignatures = []addonSignature{
	// Cilium chart v1.18.0, install/kubernetes/cilium/values.yaml: image
	// quay.io/cilium/cilium; operator quay.io/cilium/operator plus the cloud
	// suffix from templates/cilium-operator/_helpers.tpl (generic, aws, azure,
	// alibabacloud); hubble.relay quay.io/cilium/hubble-relay.
	{product: "cilium", category: addonCategoryCNI, repo: "cilium/cilium", primary: true},
	{product: "cilium", category: addonCategoryCNI, repo: "cilium/operator-generic", primary: true},
	{product: "cilium", category: addonCategoryCNI, repo: "cilium/operator-aws", primary: true},
	{product: "cilium", category: addonCategoryCNI, repo: "cilium/operator-azure", primary: true},
	{product: "cilium", category: addonCategoryCNI, repo: "cilium/operator-alibabacloud", primary: true},
	{product: "cilium", category: addonCategoryCNI, repo: "cilium/hubble-relay"},

	// Calico v3.30.0, manifests/calico.yaml: docker.io/calico/node and
	// docker.io/calico/kube-controllers; calico/typha in calico-typha.yaml.
	{product: "calico", category: addonCategoryCNI, repo: "calico/node", primary: true},
	{product: "calico", category: addonCategoryCNI, repo: "calico/kube-controllers", primary: true},
	{product: "calico", category: addonCategoryCNI, repo: "calico/typha", primary: true},

	// ingress-nginx chart, charts/ingress-nginx/values.yaml: controller.image
	// registry.k8s.io + ingress-nginx/controller, with "-chroot" appended when
	// controller.image.chroot is set (templates/_helpers.tpl).
	{product: "ingress-nginx", category: addonCategoryIngress, repo: "ingress-nginx/controller", primary: true},
	{product: "ingress-nginx", category: addonCategoryIngress, repo: "ingress-nginx/controller-chroot", primary: true},

	// Traefik chart, traefik/templates/_helpers.tpl: repository defaults to
	// "traefik" on docker.io (docker.io/library/traefik).
	{product: "traefik", category: addonCategoryIngress, repo: "traefik", primary: true},

	// eks-charts stable/aws-load-balancer-controller/values.yaml:
	// public.ecr.aws/eks/aws-load-balancer-controller.
	{product: "aws-load-balancer-controller", category: addonCategoryIngress, repo: "aws-load-balancer-controller", primary: true},

	// Istio 1.27.0 release charts (istio-release.storage.googleapis.com):
	// istiod values global.hub docker.io/istio with image pilot; ztunnel
	// chart image ztunnel; cni chart image install-cni.
	{product: "istio", category: addonCategoryServiceMesh, repo: "istio/pilot", primary: true},
	{product: "istio", category: addonCategoryServiceMesh, repo: "istio/ztunnel", primary: true},
	{product: "istio", category: addonCategoryServiceMesh, repo: "istio/install-cni", primary: true},

	// linkerd2 charts/linkerd-control-plane/values.yaml: controllerImage
	// cr.l5d.io/linkerd/controller, policyController.image
	// cr.l5d.io/linkerd/policy-controller.
	{product: "linkerd", category: addonCategoryServiceMesh, repo: "linkerd/controller", primary: true},
	{product: "linkerd", category: addonCategoryServiceMesh, repo: "linkerd/policy-controller", primary: true},

	// cert-manager deploy/charts/cert-manager/values.yaml: imageRegistry
	// quay.io, imageNamespace jetstack, image names cert-manager-controller,
	// cert-manager-webhook, cert-manager-cainjector.
	{product: "cert-manager", category: addonCategoryCertificates, repo: "jetstack/cert-manager-controller", primary: true},
	{product: "cert-manager", category: addonCategoryCertificates, repo: "jetstack/cert-manager-webhook", primary: true},
	{product: "cert-manager", category: addonCategoryCertificates, repo: "jetstack/cert-manager-cainjector", primary: true},

	// external-dns charts/external-dns/values.yaml:
	// registry.k8s.io/external-dns/external-dns.
	{product: "external-dns", category: addonCategoryDNS, repo: "external-dns/external-dns", primary: true},

	// coredns/helm charts/coredns/values.yaml: coredns/coredns (also
	// registry.k8s.io/coredns/coredns in kubeadm clusters). Amazon EKS add-on
	// docs: 602401143452.dkr.ecr.<region>.amazonaws.com/eks/coredns.
	{product: "coredns", category: addonCategoryDNS, repo: "coredns/coredns", primary: true},
	{product: "coredns", category: addonCategoryDNS, repo: "eks/coredns", primary: true},

	// metrics-server charts/metrics-server/values.yaml:
	// registry.k8s.io/metrics-server/metrics-server.
	{product: "metrics-server", category: addonCategoryMonitoring, repo: "metrics-server/metrics-server", primary: true},

	// kube-prometheus-stack values.yaml: prometheusOperator.image quay.io +
	// prometheus-operator/prometheus-operator.
	{product: "prometheus-operator", category: addonCategoryMonitoring, repo: "prometheus-operator/prometheus-operator", primary: true},

	// prometheus-community charts/kube-state-metrics/values.yaml:
	// registry.k8s.io + kube-state-metrics/kube-state-metrics.
	{product: "kube-state-metrics", category: addonCategoryMonitoring, repo: "kube-state-metrics/kube-state-metrics", primary: true},

	// kyverno charts/kyverno/values.yaml: admissionController
	// kyverno/kyverno, backgroundController kyverno/background-controller,
	// cleanupController kyverno/cleanup-controller, reportsController
	// kyverno/reports-controller.
	{product: "kyverno", category: addonCategoryPolicy, repo: "kyverno/kyverno", primary: true},
	{product: "kyverno", category: addonCategoryPolicy, repo: "kyverno/background-controller", primary: true},
	{product: "kyverno", category: addonCategoryPolicy, repo: "kyverno/cleanup-controller", primary: true},
	{product: "kyverno", category: addonCategoryPolicy, repo: "kyverno/reports-controller", primary: true},

	// gatekeeper charts/gatekeeper/values.yaml: image.repository
	// openpolicyagent/gatekeeper (controller manager and audit).
	{product: "gatekeeper", category: addonCategoryPolicy, repo: "openpolicyagent/gatekeeper", primary: true},

	// falcosecurity/charts charts/falco/values.yaml: docker.io +
	// falcosecurity/falco.
	{product: "falco", category: addonCategoryRuntimeSecurity, repo: "falcosecurity/falco", primary: true},

	// karpenter-provider-aws charts/karpenter/values.yaml:
	// public.ecr.aws/karpenter/controller.
	{product: "karpenter", category: addonCategoryAutoscaler, repo: "karpenter/controller", primary: true},

	// kubernetes/autoscaler charts/cluster-autoscaler/values.yaml:
	// registry.k8s.io/autoscaling/cluster-autoscaler.
	{product: "cluster-autoscaler", category: addonCategoryAutoscaler, repo: "autoscaling/cluster-autoscaler", primary: true},

	// kedacore/charts keda/values.yaml: ghcr.io + kedacore/keda,
	// kedacore/keda-metrics-apiserver, kedacore/keda-admission-webhooks.
	{product: "keda", category: addonCategoryAutoscaler, repo: "kedacore/keda", primary: true},
	{product: "keda", category: addonCategoryAutoscaler, repo: "kedacore/keda-metrics-apiserver", primary: true},
	{product: "keda", category: addonCategoryAutoscaler, repo: "kedacore/keda-admission-webhooks", primary: true},

	// argo-helm charts/argo-cd/values.yaml and argo-cd manifests/install.yaml:
	// quay.io/argoproj/argocd for every Argo CD component.
	{product: "argocd", category: addonCategoryGitOps, repo: "argoproj/argocd", primary: true},

	// flux2 v2.6.4 release install.yaml: ghcr.io/fluxcd/<name>-controller.
	// Each controller carries its own version (source-controller v1.6.2 in
	// Flux v2.6.4), so none is primary and flux reports no version.
	{product: "flux", category: addonCategoryGitOps, repo: "fluxcd/source-controller"},
	{product: "flux", category: addonCategoryGitOps, repo: "fluxcd/kustomize-controller"},
	{product: "flux", category: addonCategoryGitOps, repo: "fluxcd/helm-controller"},
	{product: "flux", category: addonCategoryGitOps, repo: "fluxcd/notification-controller"},
	{product: "flux", category: addonCategoryGitOps, repo: "fluxcd/image-reflector-controller"},
	{product: "flux", category: addonCategoryGitOps, repo: "fluxcd/image-automation-controller"},

	// external-secrets deploy/charts/external-secrets/values.yaml:
	// ghcr.io/external-secrets/external-secrets (controller, webhook and
	// cert controller).
	{product: "external-secrets", category: addonCategorySecrets, repo: "external-secrets/external-secrets", primary: true},

	// vmware-tanzu/helm-charts charts/velero/values.yaml:
	// docker.io/velero/velero (server and node agent).
	{product: "velero", category: addonCategoryBackup, repo: "velero/velero", primary: true},
}

// addonImageMatch is a container image recognized as an add-on component.
type addonImageMatch struct {
	// index into addonSignatures
	signature int
	// version from the image tag, empty when the tag gives none
	version string
}

// matchAddonImage reports which add-on component, if any, an image runs.
func matchAddonImage(image string) (addonImageMatch, bool) {
	named, err := reference.ParseNormalizedNamed(strings.TrimSpace(image))
	if err != nil {
		return addonImageMatch{}, false
	}
	path := reference.Path(named)
	for i := range addonSignatures {
		repo := addonSignatures[i].repo
		if path == repo || strings.HasSuffix(path, "/"+repo) {
			return addonImageMatch{signature: i, version: addonVersionFromRef(named)}, true
		}
	}
	return addonImageMatch{}, false
}

// addonVersionFromRef reads a version from an image tag. A reference with
// both a tag and a digest still has its tag. No tag, and the tag "latest",
// give no version. A leading "v" before a digit is dropped.
func addonVersionFromRef(named reference.Named) string {
	tagged, ok := named.(reference.Tagged)
	if !ok {
		return ""
	}
	tag := tagged.Tag()
	if tag == "" || tag == "latest" {
		return ""
	}
	if len(tag) > 1 && tag[0] == 'v' && tag[1] >= '0' && tag[1] <= '9' {
		tag = tag[1:]
	}
	return tag
}
