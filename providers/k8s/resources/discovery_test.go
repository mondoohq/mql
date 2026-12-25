// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	admissionconn "go.mondoo.com/mql/providers/k8s/connection/admission"
	"go.mondoo.com/mql/providers/k8s/connection/manifest"
	"go.mondoo.com/mql/providers/k8s/connection/shared"
	"go.mondoo.com/mql/providers/k8s/connection/shared/distro"
	sharedres "go.mondoo.com/mql/providers/k8s/connection/shared/resources"
	"go.mondoo.com/mql/utils/syncx"
	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/version"
)

func TestDiscoverStagedDiscoveryWithCommaSeparatedNamespacesStartsClusterStage(t *testing.T) {
	cfg := &inventory.Config{
		Type: "k8s",
		Options: map[string]string{
			plugin.OptionStagedDiscovery: "",
			shared.OPTION_NAMESPACE:      "team-a,team-b",
		},
		Discover: &inventory.Discovery{
			Targets: []string{DiscoveryNamespaces},
		},
	}
	asset := &inventory.Asset{
		Name:        "K8s Cluster test",
		Connections: []*inventory.Config{cfg},
	}
	conn := &namespaceDiscoveryConnection{
		Connection: plugin.NewConnection(1, asset),
		asset:      asset,
		namespaces: []corev1.Namespace{
			newTestNamespace("team-a", "uid-team-a"),
			newTestNamespace("team-b", "uid-team-b"),
		},
	}
	pluginRuntime := &plugin.Runtime{
		Resources:  &syncx.Map[plugin.Resource]{},
		Connection: conn,
	}
	pluginRuntime.CreateResource = func(runtime *plugin.Runtime, name string, args map[string]*llx.RawData) (plugin.Resource, error) {
		return &mqlK8s{MqlRuntime: runtime}, nil
	}

	inv, err := Discover(pluginRuntime, mql.Features{})
	require.NoError(t, err)
	require.Len(t, inv.Spec.Assets, 2)
	require.Empty(t, conn.namespaceGetCalls)
	require.Equal(t, "team-a", inv.Spec.Assets[0].Connections[0].Options[shared.OPTION_NAMESPACE])
	require.Equal(t, "team-b", inv.Spec.Assets[1].Connections[0].Options[shared.OPTION_NAMESPACE])
}

// refusedPodList is the error the API connection returns for a pod list the
// API server refused, with structured errors on.
func refusedPodList() error {
	return sharedres.ClassifyListRefusal(
		apierrors.NewForbidden(schema.GroupResource{Resource: "pods"}, "", errors.New("denied")),
		sharedres.ApiResource{
			Resource:     metav1.APIResource{Name: "pods", Namespaced: true, Kind: "Pod"},
			GroupVersion: schema.GroupVersion{Version: "v1"},
		})
}

// One kind the scan may not list is left out of discovery; it does not fail
// the whole inventory. Anything else still does.
func TestSkipRefusedDiscovery(t *testing.T) {
	assert.NoError(t, skipRefusedDiscovery("pods", nil))
	assert.NoError(t, skipRefusedDiscovery("pods", refusedPodList()))

	unauthenticated := sharedres.ClassifyListRefusal(apierrors.NewUnauthorized("expired"), sharedres.ApiResource{})
	assert.ErrorIs(t, skipRefusedDiscovery("pods", unauthenticated), llx.ErrUnauthenticated)

	other := errors.New("etcdserver: request timed out")
	assert.ErrorIs(t, skipRefusedDiscovery("pods", other), other)
}

func TestDiscoverStagedDiscoveryWithNamespaceGlobStartsClusterStage(t *testing.T) {
	cfg := &inventory.Config{
		Type: "k8s",
		Options: map[string]string{
			plugin.OptionStagedDiscovery: "",
			shared.OPTION_NAMESPACE:      "team-*",
		},
		Discover: &inventory.Discovery{
			Targets: []string{DiscoveryNamespaces},
		},
	}
	asset := &inventory.Asset{
		Name:        "K8s Cluster test",
		Connections: []*inventory.Config{cfg},
	}
	conn := &namespaceDiscoveryConnection{
		Connection: plugin.NewConnection(1, asset),
		asset:      asset,
		namespaces: []corev1.Namespace{
			newTestNamespace("team-a", "uid-team-a"),
			newTestNamespace("team-b", "uid-team-b"),
		},
	}
	pluginRuntime := &plugin.Runtime{
		Resources:  &syncx.Map[plugin.Resource]{},
		Connection: conn,
	}
	pluginRuntime.CreateResource = func(runtime *plugin.Runtime, name string, args map[string]*llx.RawData) (plugin.Resource, error) {
		return &mqlK8s{MqlRuntime: runtime}, nil
	}

	inv, err := Discover(pluginRuntime, mql.Features{})
	require.NoError(t, err)
	require.Len(t, inv.Spec.Assets, 2)
	require.Empty(t, conn.namespaceGetCalls)
}

func TestDiscoverKyvernoWithNamespaceFilterUsesNamespaceAssets(t *testing.T) {
	for _, staged := range []bool{false, true} {
		t.Run(fmt.Sprintf("staged=%t", staged), func(t *testing.T) {
			options := map[string]string{shared.OPTION_NAMESPACE: "team-a"}
			if staged {
				options[plugin.OptionStagedDiscovery] = ""
			}
			cfg := &inventory.Config{
				Type:    "k8s",
				Options: options,
				Discover: &inventory.Discovery{
					Targets: []string{DiscoveryKyverno},
				},
			}
			asset := &inventory.Asset{
				Name:        "K8s Cluster test",
				Connections: []*inventory.Config{cfg},
			}
			conn := &namespaceDiscoveryConnection{
				Connection: plugin.NewConnection(1, asset),
				asset:      asset,
				namespaces: []corev1.Namespace{newTestNamespace("team-a", "uid-team-a")},
			}
			pluginRuntime := &plugin.Runtime{
				Resources:  &syncx.Map[plugin.Resource]{},
				Connection: conn,
			}
			pluginRuntime.CreateResource = func(runtime *plugin.Runtime, name string, args map[string]*llx.RawData) (plugin.Resource, error) {
				return &mqlK8s{MqlRuntime: runtime}, nil
			}

			inv, err := Discover(pluginRuntime, mql.Features{})
			require.NoError(t, err)
			require.Len(t, inv.Spec.Assets, 1)
			assert.Equal(t, "team-a", inv.Spec.Assets[0].Name)
			assert.NotEmpty(t, inv.Spec.Assets[0].PlatformIds)
			assert.Contains(t, inv.Spec.Assets[0].PlatformIds[0], "/namespace/team-a")
			assert.Equal(t, "team-a", inv.Spec.Assets[0].Connections[0].Options[shared.OPTION_NAMESPACE])
		})
	}
}

func TestDiscoverKyvernoWithNamespaceLabelSelectorUsesNamespaceAssets(t *testing.T) {
	for _, staged := range []bool{false, true} {
		t.Run(fmt.Sprintf("staged=%t", staged), func(t *testing.T) {
			options := map[string]string{shared.OPTION_NAMESPACE_LABEL_SELECTOR: "team=platform"}
			if staged {
				options[plugin.OptionStagedDiscovery] = ""
			}
			cfg := &inventory.Config{
				Type:    "k8s",
				Options: options,
				Discover: &inventory.Discovery{
					Targets: []string{DiscoveryKyverno},
				},
			}
			asset := &inventory.Asset{
				Name:        "K8s Cluster test",
				Connections: []*inventory.Config{cfg},
			}
			teamNamespace := newTestNamespace("team-a", "uid-team-a")
			teamNamespace.Labels = map[string]string{"team": "platform"}
			otherNamespace := newTestNamespace("other", "uid-other")
			otherNamespace.Labels = map[string]string{"team": "app"}
			conn := &namespaceDiscoveryConnection{
				Connection: plugin.NewConnection(1, asset),
				asset:      asset,
				namespaces: []corev1.Namespace{teamNamespace, otherNamespace},
			}
			pluginRuntime := &plugin.Runtime{
				Resources:  &syncx.Map[plugin.Resource]{},
				Connection: conn,
			}
			pluginRuntime.CreateResource = func(runtime *plugin.Runtime, name string, args map[string]*llx.RawData) (plugin.Resource, error) {
				return &mqlK8s{MqlRuntime: runtime}, nil
			}

			inv, err := Discover(pluginRuntime, mql.Features{})
			require.NoError(t, err)
			require.Len(t, inv.Spec.Assets, 1)
			assert.Equal(t, "team-a", inv.Spec.Assets[0].Name)
			assert.NotEmpty(t, inv.Spec.Assets[0].PlatformIds)
			assert.Equal(t, "team-a", inv.Spec.Assets[0].Connections[0].Options[shared.OPTION_NAMESPACE])
		})
	}
}

func TestDiscoverStagedKyvernoRemovesTargetFromNamespaceAssets(t *testing.T) {
	cfg := &inventory.Config{
		Type: "k8s",
		Options: map[string]string{
			plugin.OptionStagedDiscovery: "",
		},
		Discover: &inventory.Discovery{
			Targets: []string{DiscoveryKyverno, DiscoveryPods},
		},
	}
	asset := &inventory.Asset{
		Name:        "K8s Cluster test",
		Connections: []*inventory.Config{cfg},
	}
	conn := &namespaceDiscoveryConnection{
		Connection: plugin.NewConnection(1, asset),
		asset:      asset,
		namespaces: []corev1.Namespace{newTestNamespace("team-a", "uid-team-a")},
	}
	pluginRuntime := &plugin.Runtime{
		Resources:  &syncx.Map[plugin.Resource]{},
		Connection: conn,
	}

	inv, err := Discover(pluginRuntime, mql.Features{})
	require.NoError(t, err)
	require.Len(t, inv.Spec.Assets, 2)
	byName := map[string]*inventory.Asset{}
	for _, a := range inv.Spec.Assets {
		byName[a.Name] = a
	}
	require.Contains(t, byName, asset.Name)
	require.Contains(t, byName, "team-a")
	assert.Empty(t, byName[asset.Name].Connections[0].Discover.Targets)
	assert.Equal(t, []string{DiscoveryPods}, byName["team-a"].Connections[0].Discover.Targets)
}

// A stage-2 connection (OPTION_NAMESPACE_STAGE set) must run the namespace
// stage even if its targets still name Kyverno. Otherwise a manually supplied
// kyverno target re-enters cluster discovery and re-emits the namespace assets.
func TestDiscoverStagedNamespaceStageIgnoresStaleKyvernoTarget(t *testing.T) {
	conn := inheritanceTestConn(
		nil,
		[]string{DiscoveryKyverno, DiscoveryPods},
		newTestPod("team-a", "web", "uid-web", map[string]string{"app": "web"}),
	)

	inv, err := Discover(newDiscoveryTestRuntime(conn), mql.Features{})
	require.NoError(t, err)
	require.Len(t, inv.Spec.Assets, 1)
	assert.Equal(t, "team-a/web", inv.Spec.Assets[0].Name)
}

func newTestNamespace(name, uid string) corev1.Namespace {
	return corev1.Namespace{
		APIVersion: "v1",
		Kind:       "Namespace",
		Name:       name,
		UID:        types.UID(uid),
	}
}

type namespaceDiscoveryConnection struct {
	plugin.Connection
	asset      *inventory.Asset
	namespaces []corev1.Namespace
	pods       []corev1.Pod
	nodes      []corev1.Node
	// forbidClusterWidePods makes a cluster-wide pod list come back empty, as the
	// API connection does when namespace-scoped RBAC forbids it.
	forbidClusterWidePods bool
	// refusedPodNamespaces answers a pod list in these namespaces with the
	// classified Forbidden the API connection returns under structured errors.
	refusedPodNamespaces map[string]bool
	namespaceGetCalls    []string
}

func (c *namespaceDiscoveryConnection) Name() string {
	return c.asset.Name
}

func (c *namespaceDiscoveryConnection) Runtime() string {
	return "k8s-cluster"
}

// Resources serves the fake's pods for the pods kind, its nodes for the nodes
// kind and nothing for any other kind, so other discovery targets find an
// empty cluster.
func (c *namespaceDiscoveryConnection) Resources(kind string, name string, namespace string) (*shared.ResourceResult, error) {
	res := &shared.ResourceResult{Kind: kind, Name: name, Namespace: namespace}
	if kind == gvkString(corev1.SchemeGroupVersion.WithKind("nodes")) {
		for i := range c.nodes {
			res.Resources = append(res.Resources, &c.nodes[i])
		}
		return res, nil
	}
	if kind != gvkString(corev1.SchemeGroupVersion.WithKind("pods")) {
		return res, nil
	}
	if namespace == "" && c.forbidClusterWidePods {
		return res, nil
	}
	if c.refusedPodNamespaces[namespace] {
		return nil, refusedPodList()
	}
	for i := range c.pods {
		if namespace != "" && c.pods[i].Namespace != namespace {
			continue
		}
		res.Resources = append(res.Resources, &c.pods[i])
	}
	return res, nil
}

func (c *namespaceDiscoveryConnection) ServerVersion() *version.Info {
	return nil
}

func (c *namespaceDiscoveryConnection) Distro() *distro.Result {
	return &distro.Result{Name: distro.Unknown}
}

func (c *namespaceDiscoveryConnection) SupportedResourceTypes() (*sharedres.ApiResourceIndex, error) {
	return nil, nil
}

func (c *namespaceDiscoveryConnection) Platform() *inventory.Platform {
	return &inventory.Platform{
		Name:    "k8s-cluster",
		Family:  []string{"k8s"},
		Kind:    "api",
		Runtime: c.Runtime(),
		Title:   "Kubernetes Cluster",
	}
}

func (c *namespaceDiscoveryConnection) Asset() *inventory.Asset {
	return c.asset
}

func (c *namespaceDiscoveryConnection) AssetId() (string, error) {
	return shared.NewPlatformId("cluster-uid"), nil
}

func (c *namespaceDiscoveryConnection) BasePlatformId() (string, error) {
	return shared.IdPrefix, nil
}

func (c *namespaceDiscoveryConnection) AdmissionReviews() ([]admissionv1.AdmissionReview, error) {
	return []admissionv1.AdmissionReview{}, nil
}

func (c *namespaceDiscoveryConnection) Namespace(name string) (*corev1.Namespace, error) {
	c.namespaceGetCalls = append(c.namespaceGetCalls, name)
	for i := range c.namespaces {
		if c.namespaces[i].Name == name {
			return &c.namespaces[i], nil
		}
	}
	return nil, fmt.Errorf("namespace %q not found", name)
}

func (c *namespaceDiscoveryConnection) Namespaces() ([]corev1.Namespace, error) {
	return c.namespaces, nil
}

func (c *namespaceDiscoveryConnection) InventoryConfig() *inventory.Config {
	return c.asset.Connections[0]
}

var _ shared.Connection = (*namespaceDiscoveryConnection)(nil)

func TestLabelSelectorFilters(t *testing.T) {
	cfg := &inventory.Config{
		Options: map[string]string{
			shared.OPTION_NAMESPACE_LABEL_SELECTOR: "tenant=t1",
			shared.OPTION_OBJECT_LABEL_SELECTOR:    "app in (api,worker)",
		},
	}

	filters, err := labelSelectorFilters(cfg)
	require.NoError(t, err)

	assert.False(t, filters.IsEmpty())
	assert.True(t, filters.MatchNamespace(&corev1.Namespace{
		Labels: map[string]string{"tenant": "t1"},
	}))
	assert.False(t, filters.MatchNamespace(&corev1.Namespace{
		Labels: map[string]string{"tenant": "t2"},
	}))
	assert.True(t, filters.MatchObject(&corev1.Pod{
		Labels: map[string]string{"app": "api"},
	}))
	assert.False(t, filters.MatchObject(&corev1.Pod{
		Labels: map[string]string{"app": "db"},
	}))
}

func TestLabelSelectorFilters_EmptySelectorsMatchAll(t *testing.T) {
	filters, err := labelSelectorFilters(&inventory.Config{Options: map[string]string{}})
	require.NoError(t, err)

	assert.True(t, filters.IsEmpty())
	assert.True(t, filters.MatchNamespace(&corev1.Namespace{}))
	assert.True(t, filters.MatchObject(&corev1.Pod{}))
}

func TestLabelSelectorFilters_InvalidSelector(t *testing.T) {
	_, err := labelSelectorFilters(&inventory.Config{
		Options: map[string]string{
			shared.OPTION_OBJECT_LABEL_SELECTOR: "app in (",
		},
	})

	require.Error(t, err)
	assert.Contains(t, err.Error(), shared.OPTION_OBJECT_LABEL_SELECTOR)
}

func TestAdmissionReviewObjectNamespace(t *testing.T) {
	assert.Equal(t, "object-ns", admissionReviewObjectNamespace(admissionv1.AdmissionReview{
		Request: &admissionv1.AdmissionRequest{Namespace: "request-ns"},
	}, &corev1.Pod{Namespace: "object-ns"}))

	assert.Equal(t, "request-ns", admissionReviewObjectNamespace(admissionv1.AdmissionReview{
		Request: &admissionv1.AdmissionRequest{Namespace: "request-ns"},
	}, &corev1.Pod{}))

	assert.Empty(t, admissionReviewObjectNamespace(admissionv1.AdmissionReview{}, &corev1.Namespace{}))
}

func TestAssetFromAdmissionReviewRejectsMalformedRequestObject(t *testing.T) {
	tests := []struct {
		name       string
		review     admissionv1.AdmissionReview
		wantErrMsg string
	}{
		{
			name:       "nil request",
			review:     admissionv1.AdmissionReview{},
			wantErrMsg: "admission review request is nil",
		},
		{
			name: "empty object",
			review: admissionv1.AdmissionReview{
				Request: &admissionv1.AdmissionRequest{},
			},
			wantErrMsg: "admission review request object is empty",
		},
		{
			name: "no resources",
			review: admissionv1.AdmissionReview{
				Request: &admissionv1.AdmissionRequest{
					Object: runtime.RawExtension{Raw: []byte("# no resources\n")},
				},
			},
			wantErrMsg: "admission review request object did not contain any resources",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			asset, matched, err := assetFromAdmissionReview(nil, tt.review, "k8s-admission", &inventory.Config{}, "", FilterOpts{}, nil)

			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErrMsg)
			assert.False(t, matched)
			assert.Nil(t, asset)
		})
	}
}

func TestAssetFromAdmissionReviewUsesAdmittedObjectPlatform(t *testing.T) {
	podRaw := []byte(`{
  "apiVersion": "v1",
  "kind": "Pod",
  "metadata": {
    "name": "admitted-pod",
    "namespace": "default",
    "uid": "pod-uid",
    "resourceVersion": "42",
    "labels": {
      "app": "api"
    }
  }
}`)
	review := admissionv1.AdmissionReview{
		APIVersion: "admission.k8s.io/v1",
		Kind:       "AdmissionReview",
		Request: &admissionv1.AdmissionRequest{
			UID:       types.UID("review-uid"),
			Namespace: "default",
			Object:    runtime.RawExtension{Raw: podRaw},
		},
	}
	reviewJSON, err := json.Marshal(review)
	require.NoError(t, err)

	connection := &inventory.Config{Options: map[string]string{}}
	parent := &inventory.Asset{
		Name:        "admission-review",
		Connections: []*inventory.Config{connection},
	}
	conn, err := admissionconn.NewConnection(1, parent, base64.StdEncoding.EncodeToString(reviewJSON))
	require.NoError(t, err)

	asset, matched, err := assetFromAdmissionReview(conn, review, conn.Runtime(), connection, "cluster-id", FilterOpts{}, nil)

	require.NoError(t, err)
	require.True(t, matched)
	require.NotNil(t, asset)
	assert.Equal(t, "default/admitted-pod", asset.Name)
	assert.Equal(t, "k8s-pod", asset.Platform.Name)
	assert.Equal(t, "Kubernetes Pod", asset.Platform.Title)
	assert.Equal(t, "v1", asset.Platform.Version)
	assert.Equal(t, "42", asset.Platform.Build)
	assert.Equal(t, "Pod", asset.Labels["k8s.mondoo.com/kind"])
	assert.Equal(t, "v1", asset.Labels["k8s.mondoo.com/apiVersion"])
	assert.NotContains(t, asset.PlatformIds[0], "admissionreview")
	assert.Contains(t, asset.PlatformIds[0], "pod")
}

// TestDiscoverAdmissionReviewsReadsThroughParentConnection guards the
// admissionreviews target: the admitted object's asset must neither discover
// again nor open a connection of its own, or every query on it fails with
// "connection N not found".
func TestDiscoverAdmissionReviewsReadsThroughParentConnection(t *testing.T) {
	deployRaw := []byte(`{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "web", "namespace": "default", "uid": "deploy-uid"}}`)
	review := admissionv1.AdmissionReview{
		APIVersion: "admission.k8s.io/v1",
		Kind:       "AdmissionReview",
		Request: &admissionv1.AdmissionRequest{
			UID:       types.UID("review-uid"),
			Namespace: "default",
			Object:    runtime.RawExtension{Raw: deployRaw},
		},
	}
	reviewJSON, err := json.Marshal(review)
	require.NoError(t, err)

	connection := &inventory.Config{
		Id:       7,
		Type:     "k8s",
		Options:  map[string]string{shared.OPTION_ADMISSION: base64.StdEncoding.EncodeToString(reviewJSON)},
		Discover: &inventory.Discovery{Targets: []string{DiscoveryAdmissionReviews}},
	}
	parent := &inventory.Asset{Name: "admission-review", Connections: []*inventory.Config{connection}}
	conn, err := admissionconn.NewConnection(7, parent, connection.Options[shared.OPTION_ADMISSION])
	require.NoError(t, err)

	assets, err := discoverAdmissionReviews(conn, connection, "cluster-id", nil, nil, FilterOpts{}, nil)
	require.NoError(t, err)
	require.Len(t, assets, 1)
	require.Len(t, assets[0].Connections, 1)
	child := assets[0].Connections[0]
	assert.Empty(t, child.GetDiscover().GetTargets(), "the admitted object is not discovered again")
	assert.Equal(t, uint32(7), child.ParentConnectionId, "the admitted object reads through the review's connection")
	assert.Equal(t, connection.Options[shared.OPTION_ADMISSION], child.Options[shared.OPTION_ADMISSION])
	assert.Equal(t, []string{DiscoveryAdmissionReviews}, connection.Discover.Targets, "the parent's config is left as it was")
}

func TestAssetFromAdmissionReviewAppliesNamespaceLabelSelector(t *testing.T) {
	podRaw := []byte(`{
  "apiVersion": "v1",
  "kind": "Pod",
  "metadata": {
    "name": "admitted-pod",
    "namespace": "default",
    "uid": "pod-uid",
    "labels": {
      "app": "api"
    }
  }
}`)
	review := admissionv1.AdmissionReview{
		Request: &admissionv1.AdmissionRequest{
			Namespace: "default",
			Object:    runtime.RawExtension{Raw: podRaw},
		},
	}
	filters, err := labelSelectorFilters(&inventory.Config{Options: map[string]string{
		shared.OPTION_NAMESPACE_LABEL_SELECTOR: "tenant=t1",
	}})
	require.NoError(t, err)

	asset, matched, err := assetFromAdmissionReview(nil, review, "k8s-admission", &inventory.Config{}, "", FilterOpts{}, filters)

	require.NoError(t, err)
	assert.False(t, matched)
	assert.Nil(t, asset)
}

func TestAssetFromAdmissionReviewUsesGenericPlatformForUnsupportedObjectKind(t *testing.T) {
	configMapRaw := []byte(`{
  "apiVersion": "v1",
  "kind": "ConfigMap",
  "metadata": {
    "name": "admitted-config",
    "namespace": "default",
    "uid": "configmap-uid",
    "resourceVersion": "43",
    "labels": {
      "app": "api"
    }
  }
}`)
	review := admissionv1.AdmissionReview{
		APIVersion: "admission.k8s.io/v1",
		Kind:       "AdmissionReview",
		Request: &admissionv1.AdmissionRequest{
			UID:       types.UID("review-uid"),
			Namespace: "default",
			Object:    runtime.RawExtension{Raw: configMapRaw},
		},
	}
	reviewJSON, err := json.Marshal(review)
	require.NoError(t, err)

	connection := &inventory.Config{Options: map[string]string{}}
	parent := &inventory.Asset{
		Name:        "admission-review",
		Connections: []*inventory.Config{connection},
	}
	conn, err := admissionconn.NewConnection(1, parent, base64.StdEncoding.EncodeToString(reviewJSON))
	require.NoError(t, err)

	asset, matched, err := assetFromAdmissionReview(conn, review, conn.Runtime(), connection, "cluster-id", FilterOpts{}, nil)

	require.NoError(t, err)
	require.True(t, matched)
	require.NotNil(t, asset)
	assert.Equal(t, "default/admitted-config", asset.Name)
	assert.Equal(t, "k8s-object", asset.Platform.Name)
	assert.Equal(t, "Kubernetes ConfigMap", asset.Platform.Title)
	assert.Equal(t, "ConfigMap", asset.Labels["k8s.mondoo.com/kind"])
	assert.Contains(t, asset.PlatformIds[0], "configmap")
	assert.NotContains(t, asset.PlatformIds[0], "admissionreview")
}

func TestInheritedLabelKeys(t *testing.T) {
	cases := []struct {
		name    string
		set     bool
		value   string
		want    []string
		wantErr string
	}{
		{name: "absent", set: false, want: nil},
		{name: "empty", set: true, value: "", want: nil},
		{name: "only separators", set: true, value: " , ,", want: nil},
		{name: "keys and globs", set: true, value: "my.company.com/team, my.company.com/*", want: []string{"my.company.com/team", "my.company.com/*"}},
		{name: "invalid glob", set: true, value: "my.company.com/[team", wantErr: "inherit-namespace-labels"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &inventory.Config{Options: map[string]string{}}
			if tc.set {
				cfg.Options[shared.OPTION_INHERIT_NAMESPACE_LABELS] = tc.value
			}
			got, err := inheritedLabelKeys(cfg)
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestInheritNamespaceLabels(t *testing.T) {
	ns := map[string]string{
		"my.company.com/team":         "aaabbbccc",
		"my.company.com/department":   "d-42",
		"kubernetes.io/metadata.name": "team-a",
	}
	workload := func(labels map[string]string) *inventory.Asset {
		return &inventory.Asset{
			PlatformIds: []string{"//platformid.api.mondoo.app/runtime/k8s/uid/c/namespace/team-a/pods/name/web"},
			Labels:      labels,
			Connections: []*inventory.Config{{Type: "k8s"}},
		}
	}

	t.Run("exact key is copied", func(t *testing.T) {
		a := workload(map[string]string{"app": "web"})
		inheritNamespaceLabels([]*inventory.Asset{a}, ns, []string{"my.company.com/team"})
		assert.Equal(t, map[string]string{"app": "web", "my.company.com/team": "aaabbbccc"}, a.Labels)
	})
	t.Run("glob copies every matching key", func(t *testing.T) {
		a := workload(map[string]string{})
		inheritNamespaceLabels([]*inventory.Asset{a}, ns, []string{"my.company.com/*"})
		assert.Equal(t, map[string]string{"my.company.com/team": "aaabbbccc", "my.company.com/department": "d-42"}, a.Labels)
	})
	t.Run("workload's own value wins", func(t *testing.T) {
		a := workload(map[string]string{"my.company.com/team": "zzz"})
		inheritNamespaceLabels([]*inventory.Asset{a}, ns, []string{"my.company.com/team"})
		assert.Equal(t, "zzz", a.Labels["my.company.com/team"])
	})
	t.Run("namespace lacking the key changes nothing", func(t *testing.T) {
		a := workload(map[string]string{"app": "web"})
		inheritNamespaceLabels([]*inventory.Asset{a}, ns, []string{"other.io/owner"})
		assert.Equal(t, map[string]string{"app": "web"}, a.Labels)
	})
	t.Run("nil labels map is initialised", func(t *testing.T) {
		a := workload(nil)
		inheritNamespaceLabels([]*inventory.Asset{a}, ns, []string{"my.company.com/team"})
		assert.Equal(t, "aaabbbccc", a.Labels["my.company.com/team"])
	})
	t.Run("image assets are skipped", func(t *testing.T) {
		image := &inventory.Asset{Connections: []*inventory.Config{{Type: registryImageConnectionType, Host: "nginx@sha256:abc"}}}
		inheritNamespaceLabels([]*inventory.Asset{image}, ns, []string{"*"})
		assert.Nil(t, image.Labels)
	})
	t.Run("no patterns is a no-op", func(t *testing.T) {
		a := workload(map[string]string{"app": "web"})
		inheritNamespaceLabels([]*inventory.Asset{a}, ns, nil)
		assert.Equal(t, map[string]string{"app": "web"}, a.Labels)
	})
}

// newTestPod builds a pod with no owner references. Each image becomes one
// container whose status reports that image as already resolved.
func newTestPod(namespace, name, uid string, labels map[string]string, images ...string) corev1.Pod {
	pod := corev1.Pod{
		APIVersion: "v1", Kind: "Pod",
		Namespace: namespace,
		Name:      name,
		UID:       types.UID(uid),
		Labels:    labels,
	}
	for i, image := range images {
		containerName := fmt.Sprintf("c%d", i)
		pod.Spec.Containers = append(pod.Spec.Containers, corev1.Container{Name: containerName, Image: image})
		pod.Status.ContainerStatuses = append(pod.Status.ContainerStatuses, corev1.ContainerStatus{Name: containerName, Image: image, ImageID: image})
	}
	return pod
}

// newDiscoveryTestRuntime wires the fake connection into a runtime whose
// CreateResource serves the k8s root resource and delegates every other
// resource to the generated factories.
func newDiscoveryTestRuntime(conn shared.Connection) *plugin.Runtime {
	rt := &plugin.Runtime{
		Resources:  &syncx.Map[plugin.Resource]{},
		Connection: conn,
	}
	rt.CreateResource = func(runtime *plugin.Runtime, name string, args map[string]*llx.RawData) (plugin.Resource, error) {
		if name == "k8s" {
			return &mqlK8s{MqlRuntime: runtime}, nil
		}
		return CreateResource(runtime, name, args)
	}
	return rt
}

// inheritanceTestConn returns a fake cluster with one namespace "team-a"
// labeled with a team id, serving the given pods, and the staged namespace
// stage config for it. options are merged into the connection options.
func inheritanceTestConn(options map[string]string, targets []string, pods ...corev1.Pod) *namespaceDiscoveryConnection {
	cfg := &inventory.Config{
		Type: "k8s",
		Options: map[string]string{
			plugin.OptionStagedDiscovery:  "",
			shared.OPTION_NAMESPACE:       "team-a",
			shared.OPTION_NAMESPACE_STAGE: "",
		},
		Discover: &inventory.Discovery{Targets: targets},
	}
	maps.Copy(cfg.Options, options)
	asset := &inventory.Asset{Name: "K8s Cluster test", Connections: []*inventory.Config{cfg}}
	ns := newTestNamespace("team-a", "uid-team-a")
	ns.Labels = map[string]string{"my.company.com/team": "aaabbbccc", "other": "x"}
	return &namespaceDiscoveryConnection{
		Connection: plugin.NewConnection(1, asset),
		asset:      asset,
		namespaces: []corev1.Namespace{ns},
		pods:       pods,
	}
}

func TestDiscoverNamespaceStageInheritsNamespaceLabels(t *testing.T) {
	conn := inheritanceTestConn(
		map[string]string{shared.OPTION_INHERIT_NAMESPACE_LABELS: "my.company.com/team"},
		[]string{DiscoveryPods},
		newTestPod("team-a", "web", "uid-web", map[string]string{"app": "web"}),
	)

	inv, err := Discover(newDiscoveryTestRuntime(conn), mql.Features{})
	require.NoError(t, err)
	require.Len(t, inv.Spec.Assets, 1)
	got := inv.Spec.Assets[0]
	assert.Equal(t, "team-a/web", got.Name)
	assert.Equal(t, "aaabbbccc", got.Labels["my.company.com/team"])
	assert.Equal(t, "web", got.Labels["app"])
	assert.NotContains(t, got.Labels, "other")
}

func TestDiscoverNamespaceStageKeepsWorkloadLabelOnCollision(t *testing.T) {
	conn := inheritanceTestConn(
		map[string]string{shared.OPTION_INHERIT_NAMESPACE_LABELS: "my.company.com/team"},
		[]string{DiscoveryPods},
		newTestPod("team-a", "web", "uid-web", map[string]string{"my.company.com/team": "zzz"}),
	)

	inv, err := Discover(newDiscoveryTestRuntime(conn), mql.Features{})
	require.NoError(t, err)
	require.Len(t, inv.Spec.Assets, 1)
	assert.Equal(t, "zzz", inv.Spec.Assets[0].Labels["my.company.com/team"])
}

func TestDiscoverNamespaceStageWithoutOptionLeavesLabelsUnchanged(t *testing.T) {
	conn := inheritanceTestConn(
		nil,
		[]string{DiscoveryPods},
		newTestPod("team-a", "web", "uid-web", map[string]string{"app": "web"}),
	)

	inv, err := Discover(newDiscoveryTestRuntime(conn), mql.Features{})
	require.NoError(t, err)
	require.Len(t, inv.Spec.Assets, 1)
	assert.NotContains(t, inv.Spec.Assets[0].Labels, "my.company.com/team")
	assert.Equal(t, "web", inv.Spec.Assets[0].Labels["app"])
}

func TestDiscoverManifestUndeclaredNamespaceInheritsNothing(t *testing.T) {
	cfg := &inventory.Config{
		Type: "k8s",
		Options: map[string]string{
			plugin.OptionStagedDiscovery:           "",
			shared.OPTION_NAMESPACE:                "undeclared",
			shared.OPTION_NAMESPACE_STAGE:          "",
			shared.OPTION_INHERIT_NAMESPACE_LABELS: "*",
		},
		Discover: &inventory.Discovery{Targets: []string{DiscoveryPods}},
	}
	asset := &inventory.Asset{Connections: []*inventory.Config{cfg}}
	conn, err := manifest.NewConnection(0, asset, manifest.WithManifestFile("testdata/inherit_namespace_labels_undeclared_ns.yaml"))
	require.NoError(t, err)

	inv, err := Discover(newDiscoveryTestRuntime(conn), mql.Features{})
	require.NoError(t, err)
	require.Len(t, inv.Spec.Assets, 1)
	got := inv.Spec.Assets[0]
	assert.Equal(t, "web", got.Labels["app"])
	for k := range got.Labels {
		if k == "app" {
			continue
		}
		assert.True(t, strings.HasPrefix(k, "k8s.mondoo.com/"), "unexpected inherited label %q", k)
	}
}

func TestDiscoverNamespacesReturnsOwnLabels(t *testing.T) {
	cfg := &inventory.Config{Type: "k8s", Options: map[string]string{}}
	asset := &inventory.Asset{Name: "K8s Cluster test", Connections: []*inventory.Config{cfg}}
	ns := newTestNamespace("team-a", "uid-team-a")
	ns.Labels = map[string]string{"my.company.com/team": "aaabbbccc", "kubernetes.io/metadata.name": "team-a"}
	conn := &namespaceDiscoveryConnection{
		Connection: plugin.NewConnection(1, asset),
		asset:      asset,
		namespaces: []corev1.Namespace{ns},
	}
	nsFilter, err := newFilterOpts(nil, nil)
	require.NoError(t, err)

	assets, own, err := discoverNamespaces(conn, cfg, "", nil, nsFilter, &LabelSelectorFilters{})
	require.NoError(t, err)
	require.Len(t, assets, 1)
	assert.Equal(t, "team-a", assets[0].Labels["k8s.mondoo.com/name"])
	assert.Equal(t, map[string]string{"my.company.com/team": "aaabbbccc", "kubernetes.io/metadata.name": "team-a"}, own["team-a"])
}

func TestDiscoverLegacyInheritsNamespaceLabels(t *testing.T) {
	conn := inheritanceTestConn(
		map[string]string{shared.OPTION_INHERIT_NAMESPACE_LABELS: "my.company.com/team"},
		[]string{DiscoveryPods},
		newTestPod("team-a", "web", "uid-web", map[string]string{"app": "web"}),
	)
	delete(conn.asset.Connections[0].Options, plugin.OptionStagedDiscovery)

	inv, err := Discover(newDiscoveryTestRuntime(conn), mql.Features{})
	require.NoError(t, err)
	require.Len(t, inv.Spec.Assets, 1)
	got := inv.Spec.Assets[0]
	assert.Equal(t, "team-a/web", got.Name)
	assert.Equal(t, "aaabbbccc", got.Labels["my.company.com/team"])
	assert.NotContains(t, got.Labels, "other")
}

func TestInheritedNamespaceLabels(t *testing.T) {
	ns := map[string]string{
		"my.company.com/team":         "aaabbbccc",
		"my.company.com/department":   "d-42",
		"kubernetes.io/metadata.name": "team-a",
	}
	t.Run("returns the matching subset", func(t *testing.T) {
		got := inheritedNamespaceLabels(ns, []string{"my.company.com/*"})
		assert.Equal(t, map[string]string{"my.company.com/team": "aaabbbccc", "my.company.com/department": "d-42"}, got)
	})
	t.Run("star matches every own label", func(t *testing.T) {
		got := inheritedNamespaceLabels(ns, []string{"*"})
		assert.Equal(t, ns, got)
	})
	t.Run("nothing matching is nil", func(t *testing.T) {
		assert.Nil(t, inheritedNamespaceLabels(ns, []string{"other.io/*"}))
	})
	t.Run("no patterns is nil", func(t *testing.T) {
		assert.Nil(t, inheritedNamespaceLabels(ns, nil))
	})
}

// clusterStageImageConn is a cluster with team-alpha {team=alpha}, team-beta
// {team=beta} and an unlabeled platform-tools, where nginx is shared by alpha and
// beta and web is shared by alpha and platform-tools.
func clusterStageImageConn(targets []string, options map[string]string) *namespaceDiscoveryConnection {
	cfg := &inventory.Config{
		Type:     "k8s",
		Options:  map[string]string{plugin.OptionStagedDiscovery: ""},
		Discover: &inventory.Discovery{Targets: targets},
	}
	maps.Copy(cfg.Options, options)
	asset := &inventory.Asset{Name: "K8s Cluster test", Connections: []*inventory.Config{cfg}}
	alpha := newTestNamespace("team-alpha", "uid-alpha")
	alpha.Labels = map[string]string{"my.company.com/team": "alpha"}
	beta := newTestNamespace("team-beta", "uid-beta")
	beta.Labels = map[string]string{"my.company.com/team": "beta"}
	tools := newTestNamespace("platform-tools", "uid-tools")
	return &namespaceDiscoveryConnection{
		Connection: plugin.NewConnection(1, asset),
		asset:      asset,
		namespaces: []corev1.Namespace{alpha, beta, tools},
		pods: []corev1.Pod{
			newTestPod("team-alpha", "web", "u1", nil, "nginx@sha256:shared", "web@sha256:alpha"),
			newTestPod("team-beta", "proxy", "u2", nil, "nginx@sha256:shared"),
			newTestPod("platform-tools", "agent", "u3", nil, "web@sha256:alpha"),
		},
	}
}

func TestDiscoverClusterStageAttachesImageVerdicts(t *testing.T) {
	conn := clusterStageImageConn([]string{DiscoveryContainerImages}, map[string]string{shared.OPTION_INHERIT_NAMESPACE_LABELS: "my.company.com/team"})

	inv, err := Discover(newDiscoveryTestRuntime(conn), mql.Features{})
	require.NoError(t, err)
	require.Len(t, inv.Spec.Assets, 3)

	payloads := map[string]map[string]imageLabelVerdict{}
	for _, ns := range inv.Spec.Assets {
		raw, ok := ns.Connections[0].Options[shared.OPTION_INHERIT_NAMESPACE_LABELS_VERDICTS]
		require.True(t, ok, "namespace %s has no verdict option", ns.Name)
		verdicts, skip, err := decodeImageLabelVerdicts(raw)
		require.NoError(t, err)
		require.False(t, skip)
		payloads[ns.Name] = verdicts
	}
	conflict := imageLabelVerdict{Conflicts: []string{"my.company.com/team"}}
	alphaOnly := imageLabelVerdict{Labels: map[string]string{"my.company.com/team": "alpha"}}
	assert.Equal(t, map[string]imageLabelVerdict{"nginx@sha256:shared": conflict, "web@sha256:alpha": alphaOnly}, payloads["team-alpha"])
	assert.Equal(t, map[string]imageLabelVerdict{"nginx@sha256:shared": conflict}, payloads["team-beta"])
	// the unlabeled namespace carries alpha's verdict for the image it shares with alpha
	assert.Equal(t, map[string]imageLabelVerdict{"web@sha256:alpha": alphaOnly}, payloads["platform-tools"])
}

func TestDiscoverClusterStageWithoutImagesTargetAttachesNoVerdicts(t *testing.T) {
	conn := clusterStageImageConn([]string{DiscoveryPods}, map[string]string{shared.OPTION_INHERIT_NAMESPACE_LABELS: "my.company.com/team"})

	inv, err := Discover(newDiscoveryTestRuntime(conn), mql.Features{})
	require.NoError(t, err)
	require.Len(t, inv.Spec.Assets, 3)
	for _, ns := range inv.Spec.Assets {
		assert.NotContains(t, ns.Connections[0].Options, shared.OPTION_INHERIT_NAMESPACE_LABELS_VERDICTS)
	}
}

const testImageRef = "docker.io/library/nginx@sha256:0123456789abcdef"

// splitImageAndWorkload returns the single registry-image asset and the single
// workload asset of a stage-2 run that targeted pods and container images.
func splitImageAndWorkload(t *testing.T, inv *inventory.Inventory) (image, workload *inventory.Asset) {
	t.Helper()
	require.Len(t, inv.Spec.Assets, 2)
	for _, a := range inv.Spec.Assets {
		if a.Connections[0].Type == registryImageConnectionType {
			image = a
		} else {
			workload = a
		}
	}
	require.NotNil(t, image)
	require.NotNil(t, workload)
	return image, workload
}

func TestDiscoverNamespaceStageLabelsImagesFromVerdicts(t *testing.T) {
	verdicts := encodeImageLabelVerdicts(map[string]imageLabelVerdict{
		testImageRef: {Labels: map[string]string{"my.company.com/team": "aaabbbccc"}, Conflicts: []string{"my.company.com/department"}},
	})
	conn := inheritanceTestConn(
		map[string]string{
			shared.OPTION_INHERIT_NAMESPACE_LABELS:          "my.company.com/team",
			shared.OPTION_INHERIT_NAMESPACE_LABELS_VERDICTS: verdicts,
		},
		[]string{DiscoveryPods, DiscoveryContainerImages},
		newTestPod("team-a", "web", "uid-web", map[string]string{"app": "web"}, testImageRef),
	)

	inv, err := Discover(newDiscoveryTestRuntime(conn), mql.Features{})
	require.NoError(t, err)
	image, workload := splitImageAndWorkload(t, inv)
	assert.Equal(t, map[string]string{"my.company.com/team": "aaabbbccc", LabelNamespaceLabelConflict: "my.company.com/department"}, image.Labels)
	assert.Equal(t, "aaabbbccc", workload.Labels["my.company.com/team"])
}

func TestDiscoverNamespaceStageStandaloneFoldsOwnNamespace(t *testing.T) {
	conn := inheritanceTestConn(
		map[string]string{shared.OPTION_INHERIT_NAMESPACE_LABELS: "my.company.com/team"},
		[]string{DiscoveryPods, DiscoveryContainerImages},
		newTestPod("team-a", "web", "uid-web", map[string]string{"app": "web"}, testImageRef),
	)

	inv, err := Discover(newDiscoveryTestRuntime(conn), mql.Features{})
	require.NoError(t, err)
	image, _ := splitImageAndWorkload(t, inv)
	assert.Equal(t, map[string]string{"my.company.com/team": "aaabbbccc"}, image.Labels)
}

func TestDiscoverNamespaceStageSentinelSkipsImageLabels(t *testing.T) {
	conn := inheritanceTestConn(
		map[string]string{
			shared.OPTION_INHERIT_NAMESPACE_LABELS:          "my.company.com/team",
			shared.OPTION_INHERIT_NAMESPACE_LABELS_VERDICTS: imageLabelVerdictsSentinel,
		},
		[]string{DiscoveryPods, DiscoveryContainerImages},
		newTestPod("team-a", "web", "uid-web", map[string]string{"app": "web"}, testImageRef),
	)

	inv, err := Discover(newDiscoveryTestRuntime(conn), mql.Features{})
	require.NoError(t, err)
	image, workload := splitImageAndWorkload(t, inv)
	assert.Nil(t, image.Labels)
	assert.Equal(t, "aaabbbccc", workload.Labels["my.company.com/team"])
}

func TestDiscoverNamespaceStageWithoutOptionLeavesImagesUnchanged(t *testing.T) {
	conn := inheritanceTestConn(
		nil,
		[]string{DiscoveryPods, DiscoveryContainerImages},
		newTestPod("team-a", "web", "uid-web", map[string]string{"app": "web"}, testImageRef),
	)

	inv, err := Discover(newDiscoveryTestRuntime(conn), mql.Features{})
	require.NoError(t, err)
	image, _ := splitImageAndWorkload(t, inv)
	assert.Nil(t, image.Labels)
}

func TestDiscoverLegacyLabelsImagesAcrossNamespaces(t *testing.T) {
	conn := clusterStageImageConn([]string{DiscoveryContainerImages}, map[string]string{
		shared.OPTION_INHERIT_NAMESPACE_LABELS: "my.company.com/team",
		shared.OPTION_NAMESPACE:                "team-*,platform-tools",
	})
	delete(conn.asset.Connections[0].Options, plugin.OptionStagedDiscovery)

	inv, err := Discover(newDiscoveryTestRuntime(conn), mql.Features{})
	require.NoError(t, err)

	// Legacy discovery emits an image once per namespace that runs it; every copy
	// must carry the same verdict.
	byHost := map[string][]*inventory.Asset{}
	for _, a := range inv.Spec.Assets {
		require.Equal(t, registryImageConnectionType, a.Connections[0].Type)
		byHost[a.Connections[0].Host] = append(byHost[a.Connections[0].Host], a)
	}
	require.Len(t, byHost["nginx@sha256:shared"], 2)
	for _, a := range byHost["nginx@sha256:shared"] {
		assert.Equal(t, map[string]string{LabelNamespaceLabelConflict: "my.company.com/team"}, a.Labels)
	}
	require.Len(t, byHost["web@sha256:alpha"], 2)
	for _, a := range byHost["web@sha256:alpha"] {
		assert.Equal(t, map[string]string{"my.company.com/team": "alpha"}, a.Labels)
	}
}

// discoverGatewayManifest runs discovery over the gateway fixture.
func discoverGatewayManifest(t *testing.T, options map[string]string, targets ...string) *inventory.Inventory {
	t.Helper()
	cfg := &inventory.Config{Type: "k8s", Options: options, Discover: &inventory.Discovery{Targets: targets}}
	asset := &inventory.Asset{Connections: []*inventory.Config{cfg}}
	conn, err := manifest.NewConnection(0, asset, manifest.WithManifestFile("testdata/gateway_discovery.yaml"))
	require.NoError(t, err)
	inv, err := Discover(newDiscoveryTestRuntime(conn), mql.Features{})
	require.NoError(t, err)
	return inv
}

func assetsByName(inv *inventory.Inventory, platform string) map[string]*inventory.Asset {
	out := map[string]*inventory.Asset{}
	for _, a := range inv.Spec.Assets {
		if a.GetPlatform().GetName() == platform {
			out[a.Name] = a
		}
	}
	return out
}

func TestDiscoverGateways(t *testing.T) {
	// Synthetic: testdata/gateway_discovery.yaml.
	inv := discoverGatewayManifest(t, map[string]string{}, DiscoveryGateways, DiscoveryDeployments)

	gateways := assetsByName(inv, "k8s-gateway")
	require.Len(t, gateways, 1, "only the Gateway API Gateway is discovered, not the Istio one")
	gw := gateways["prod/public"]
	require.NotNil(t, gw)
	assert.Equal(t, "Kubernetes Gateway", gw.Platform.Title)
	assert.Equal(t, []string{"k8s", "k8s-gateway"}, gw.Platform.Family)
	require.Len(t, gw.PlatformIds, 1)
	assert.True(t, strings.HasSuffix(gw.PlatformIds[0], "/namespace/prod/gateways/name/public"), gw.PlatformIds[0])
	assert.Equal(t, "edge", gw.Labels["team"])
	assert.Equal(t, "public", gw.Labels["k8s.mondoo.com/name"])
	assert.Equal(t, "prod", gw.Labels["k8s.mondoo.com/namespace"])

	deployments := assetsByName(inv, "k8s-deployment")
	require.Contains(t, deployments, "prod/public-istio")
	assert.Contains(t, relatedPlatformIDs(deployments["prod/public-istio"]), gw.PlatformIds[0],
		"the data plane Deployment is related to the Gateway that owns it")

	require.Contains(t, deployments, "prod/legacy")
	for _, r := range deployments["prod/legacy"].RelatedAssets {
		assert.NotEqual(t, "k8s-gateway", r.GetPlatform().GetName(),
			"an Istio Gateway owner must not be related as a Gateway API Gateway")
	}
}

func TestDiscoverGatewaysInAuto(t *testing.T) {
	inv := discoverGatewayManifest(t, map[string]string{}, DiscoveryAuto)
	assert.Contains(t, assetsByName(inv, "k8s-gateway"), "prod/public")
}

func TestDiscoverGatewaysAppliesFilters(t *testing.T) {
	t.Run("resource filter for another kind", func(t *testing.T) {
		inv := discoverGatewayManifest(t, map[string]string{"k8s-resources": "deployment:prod:legacy"}, DiscoveryGateways)
		assert.Empty(t, assetsByName(inv, "k8s-gateway"))
	})
	t.Run("resource filter naming the gateway", func(t *testing.T) {
		inv := discoverGatewayManifest(t, map[string]string{"k8s-resources": "gateway:prod:public"}, DiscoveryGateways)
		assert.Contains(t, assetsByName(inv, "k8s-gateway"), "prod/public")
	})
	t.Run("excluded namespace", func(t *testing.T) {
		inv := discoverGatewayManifest(t, map[string]string{shared.OPTION_NAMESPACE_EXCLUDE: "prod"}, DiscoveryGateways)
		assert.Empty(t, assetsByName(inv, "k8s-gateway"))
	})
	t.Run("object label selector", func(t *testing.T) {
		inv := discoverGatewayManifest(t, map[string]string{shared.OPTION_OBJECT_LABEL_SELECTOR: "team=core"}, DiscoveryGateways)
		assert.Empty(t, assetsByName(inv, "k8s-gateway"))
	})
}

func TestCoveredByOwner(t *testing.T) {
	controller := func(apiVersion, kind string) metav1.OwnerReference {
		return metav1.OwnerReference{APIVersion: apiVersion, Kind: kind, Name: "owner", Controller: new(true)}
	}
	auto := []string{DiscoveryAuto}

	tests := []struct {
		name    string
		refs    []metav1.OwnerReference
		targets []string
		owners  []workloadOwner
		want    bool
	}{
		// Synthetic: no owner references.
		{name: "no owner references", refs: nil, targets: auto, owners: podOwners, want: false},
		// Synthetic: a Deployment-controlled ReplicaSet pod chain of apps/v1 kinds.
		{name: "apps ReplicaSet controller", refs: []metav1.OwnerReference{controller("apps/v1", "ReplicaSet")}, targets: auto, owners: podOwners, want: true},
		{name: "apps StatefulSet controller", refs: []metav1.OwnerReference{controller("apps/v1", "StatefulSet")}, targets: auto, owners: podOwners, want: true},
		{name: "apps DaemonSet controller", refs: []metav1.OwnerReference{controller("apps/v1", "DaemonSet")}, targets: auto, owners: podOwners, want: true},
		{name: "batch Job controller", refs: []metav1.OwnerReference{controller("batch/v1", "Job")}, targets: auto, owners: podOwners, want: true},
		{name: "batch CronJob controller of a job", refs: []metav1.OwnerReference{controller("batch/v1", "CronJob")}, targets: auto, owners: jobOwners, want: true},
		{name: "apps Deployment controller of a replicaset", refs: []metav1.OwnerReference{controller("apps/v1", "Deployment")}, targets: []string{DiscoveryAll}, owners: replicaSetOwners, want: true},
		// Synthetic: same-named kinds of other API groups, which discovery does not list.
		{name: "OpenKruise StatefulSet controller", refs: []metav1.OwnerReference{controller("apps.kruise.io/v1beta1", "StatefulSet")}, targets: auto, owners: podOwners, want: false},
		{name: "OpenKruise DaemonSet controller", refs: []metav1.OwnerReference{controller("apps.kruise.io/v1alpha1", "DaemonSet")}, targets: auto, owners: podOwners, want: false},
		{name: "Volcano Job controller", refs: []metav1.OwnerReference{controller("batch.volcano.sh/v1alpha1", "Job")}, targets: auto, owners: podOwners, want: false},
		{name: "core group Job is not batch", refs: []metav1.OwnerReference{controller("v1", "Job")}, targets: auto, owners: podOwners, want: false},
		{name: "unparsable apiVersion", refs: []metav1.OwnerReference{controller("a/b/c", "ReplicaSet")}, targets: auto, owners: podOwners, want: false},
		// Synthetic: owner references that are not the controller.
		{name: "non-controller ReplicaSet reference", refs: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "rs"}}, targets: auto, owners: podOwners, want: false},
		{name: "controller false", refs: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "rs", Controller: new(false)}}, targets: auto, owners: podOwners, want: false},
		{
			name: "non-controller modeled reference beside an unmodeled controller",
			refs: []metav1.OwnerReference{
				{APIVersion: "apps/v1", Kind: "StatefulSet", Name: "sts"},
				controller("apps.kruise.io/v1beta1", "StatefulSet"),
			},
			targets: auto, owners: podOwners, want: false,
		},
		{
			name: "modeled controller after a non-controller reference",
			refs: []metav1.OwnerReference{
				{APIVersion: "v1", Kind: "ConfigMap", Name: "cm"},
				controller("apps/v1", "ReplicaSet"),
			},
			targets: auto, owners: podOwners, want: true,
		},
		// Synthetic: the owner's kind is not a discovery target.
		{name: "pods target alone keeps a ReplicaSet pod", refs: []metav1.OwnerReference{controller("apps/v1", "ReplicaSet")}, targets: []string{DiscoveryPods}, owners: podOwners, want: false},
		{name: "replicasets target covers a ReplicaSet pod", refs: []metav1.OwnerReference{controller("apps/v1", "ReplicaSet")}, targets: []string{DiscoveryPods, DiscoveryReplicaSets}, owners: podOwners, want: true},
		{name: "jobs target alone keeps a CronJob job", refs: []metav1.OwnerReference{controller("batch/v1", "CronJob")}, targets: []string{DiscoveryJobs}, owners: jobOwners, want: false},
		{name: "replicasets target alone keeps a Deployment replicaset", refs: []metav1.OwnerReference{controller("apps/v1", "Deployment")}, targets: []string{DiscoveryReplicaSets}, owners: replicaSetOwners, want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, coveredByOwner(tc.refs, tc.targets, tc.owners))
		})
	}
}

// discoverOwnersManifest runs discovery over the controller ownership fixture.
func discoverOwnersManifest(t *testing.T, options map[string]string, targets ...string) *inventory.Inventory {
	t.Helper()
	cfg := &inventory.Config{Type: "k8s", Options: options, Discover: &inventory.Discovery{Targets: targets}}
	asset := &inventory.Asset{Connections: []*inventory.Config{cfg}}
	conn, err := manifest.NewConnection(0, asset, manifest.WithManifestFile("testdata/discovery_owners.yaml"))
	require.NoError(t, err)
	inv, err := Discover(newDiscoveryTestRuntime(conn), mql.Features{})
	require.NoError(t, err)
	return inv
}

func TestDiscoverSkipsObjectsCoveredByTheirController(t *testing.T) {
	// Synthetic: testdata/discovery_owners.yaml.
	t.Run("auto", func(t *testing.T) {
		inv := discoverOwnersManifest(t, map[string]string{}, DiscoveryAuto)
		pods := assetsByName(inv, "k8s-pod")
		assert.NotContains(t, pods, "prod/web-5d9c-x2k4p", "the ReplicaSet asset covers its pod")
		assert.Contains(t, pods, "prod/kruise-0", "an OpenKruise StatefulSet is not discovered, so its pod is")
		assert.Contains(t, pods, "prod/volcano-0", "a Volcano Job is not discovered, so its pod is")
		assert.Contains(t, pods, "prod/gc-dependent", "an owner reference that is not the controller does not cover the pod")
		assert.NotContains(t, assetsByName(inv, "k8s-replicaset"), "prod/web-5d9c", "the Deployment asset covers its ReplicaSet")
		assert.NotContains(t, assetsByName(inv, "k8s-job"), "prod/nightly-29000000", "the CronJob asset covers its Job")
	})
	t.Run("pods target alone", func(t *testing.T) {
		inv := discoverOwnersManifest(t, map[string]string{}, DiscoveryPods)
		assert.Contains(t, assetsByName(inv, "k8s-pod"), "prod/web-5d9c-x2k4p", "replicasets is no target, so the pod is discovered")
	})
	t.Run("owner kind not a target", func(t *testing.T) {
		inv := discoverOwnersManifest(t, map[string]string{}, DiscoveryPods, DiscoveryJobs, DiscoveryReplicaSets)
		assert.NotContains(t, assetsByName(inv, "k8s-pod"), "prod/web-5d9c-x2k4p", "replicasets is a target, so its asset covers the pod")
		assert.Contains(t, assetsByName(inv, "k8s-replicaset"), "prod/web-5d9c", "deployments is no target, so the ReplicaSet is discovered")
		assert.Contains(t, assetsByName(inv, "k8s-job"), "prod/nightly-29000000", "cronjobs is no target, so the Job is discovered")
	})
	t.Run("resource filter names an owned pod", func(t *testing.T) {
		inv := discoverOwnersManifest(t, map[string]string{"k8s-resources": "pod:prod:web-5d9c-x2k4p"}, DiscoveryAuto)
		assert.Contains(t, assetsByName(inv, "k8s-pod"), "prod/web-5d9c-x2k4p")
	})
}

func TestNamespaceStageName(t *testing.T) {
	cases := []struct {
		name    string
		options map[string]string
		want    string
		wantOk  bool
	}{
		{
			name:    "namespace emitted by the cluster stage",
			options: map[string]string{shared.OPTION_NAMESPACE: "prod", shared.OPTION_NAMESPACE_STAGE: ""},
			want:    "prod",
			wantOk:  true,
		},
		{
			name:    "user selects one namespace",
			options: map[string]string{shared.OPTION_NAMESPACE: "prod"},
		},
		{
			name:    "user selects and excludes the same namespace",
			options: map[string]string{shared.OPTION_NAMESPACE: "prod", shared.OPTION_NAMESPACE_EXCLUDE: "prod"},
		},
		{
			name:    "marker with a glob",
			options: map[string]string{shared.OPTION_NAMESPACE: "prod-*", shared.OPTION_NAMESPACE_STAGE: ""},
		},
		{
			name:    "marker with two namespaces",
			options: map[string]string{shared.OPTION_NAMESPACE: "prod,dev", shared.OPTION_NAMESPACE_STAGE: ""},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := namespaceStageName(&inventory.Config{Options: tc.options})
			assert.Equal(t, tc.wantOk, ok)
			assert.Equal(t, tc.want, got)
		})
	}
}

// A user's --namespaces naming one namespace runs the cluster stage, so the
// namespace asset is scanned along with its workloads, as legacy discovery
// does. An exclude list naming the same namespace changes nothing: the
// include list wins, as it does for every other namespace filter.
func TestDiscoverStagedSingleNamespaceEmitsNamespace(t *testing.T) {
	legacy := discoverCrossReferences(t, false)
	var wantWorkloads []string
	for _, a := range legacy.Spec.Assets {
		if a.GetPlatform().GetName() != "k8s-namespace" {
			wantWorkloads = append(wantWorkloads, a.Name)
		}
	}
	require.NotEmpty(t, wantWorkloads)

	for _, exclude := range []string{"", "prod"} {
		t.Run("exclude="+exclude, func(t *testing.T) {
			cfg := &inventory.Config{
				Type: "k8s",
				Options: map[string]string{
					plugin.OptionStagedDiscovery: "",
					shared.OPTION_NAMESPACE:      "prod",
				},
				Discover: &inventory.Discovery{Targets: []string{DiscoveryAll}},
			}
			if exclude != "" {
				cfg.Options[shared.OPTION_NAMESPACE_EXCLUDE] = exclude
			}
			conn, err := manifest.NewConnection(0, &inventory.Asset{Connections: []*inventory.Config{cfg}}, manifest.WithManifestFile(crossRefFixture))
			require.NoError(t, err)
			inv, err := Discover(newDiscoveryTestRuntime(conn), mql.Features{})
			require.NoError(t, err)

			require.Len(t, inv.Spec.Assets, 1)
			ns := inv.Spec.Assets[0]
			assert.Equal(t, "k8s-namespace", ns.GetPlatform().GetName())
			assert.Equal(t, "prod", ns.Name)
			assert.NotEmpty(t, ns.PlatformIds, "the namespace is scanned")

			nsCfg := ns.Connections[0]
			assert.Equal(t, "prod", nsCfg.Options[shared.OPTION_NAMESPACE])
			assert.Contains(t, nsCfg.Options, shared.OPTION_NAMESPACE_STAGE)
			assert.NotContains(t, nsCfg.Options, shared.OPTION_NAMESPACE_EXCLUDE)

			nsConn, err := manifest.NewConnection(0, &inventory.Asset{Connections: []*inventory.Config{nsCfg}}, manifest.WithManifestFile(crossRefFixture))
			require.NoError(t, err)
			workloads, err := Discover(newDiscoveryTestRuntime(nsConn), mql.Features{})
			require.NoError(t, err)
			var got []string
			for _, a := range workloads.Spec.Assets {
				got = append(got, a.Name)
			}
			assert.ElementsMatch(t, wantWorkloads, got)
		})
	}
}

// barrierListConnection holds every list until want of them are in flight, and
// records the kinds listed.
type barrierListConnection struct {
	*namespaceDiscoveryConnection
	want int

	mu       sync.Mutex
	kinds    []string
	released chan struct{}
}

func (c *barrierListConnection) Resources(kind string, name string, namespace string) (*shared.ResourceResult, error) {
	c.mu.Lock()
	c.kinds = append(c.kinds, kind)
	if len(c.kinds) == c.want {
		close(c.released)
	}
	c.mu.Unlock()
	select {
	case <-c.released:
	case <-time.After(5 * time.Second):
		return nil, fmt.Errorf("the list of %s waited for the lists before it", kind)
	}
	return c.namespaceDiscoveryConnection.Resources(kind, name, namespace)
}

func TestDiscoverAssetsListsKindsInParallel(t *testing.T) {
	// Synthetic: a fake cluster with one pod.
	conn := &barrierListConnection{
		namespaceDiscoveryConnection: inheritanceTestConn(nil, []string{DiscoveryAuto},
			newTestPod("team-a", "web", "uid-web", nil)),
		want:     10,
		released: make(chan struct{}),
	}

	inv, err := Discover(newDiscoveryTestRuntime(conn), mql.Features{})
	require.NoError(t, err)
	require.Len(t, inv.Spec.Assets, 1)
	assert.Equal(t, "team-a/web", inv.Spec.Assets[0].Name)
	assert.Len(t, conn.kinds, 10, "each kind is listed once")
}

func TestDiscoverAssetsListsOnlyFilteredKinds(t *testing.T) {
	// Synthetic: a resource filter that names one pod.
	conn := &barrierListConnection{
		namespaceDiscoveryConnection: inheritanceTestConn(
			map[string]string{"k8s-resources": "pod:team-a:web"}, []string{DiscoveryAuto},
			newTestPod("team-a", "web", "uid-web", nil),
			newTestPod("team-a", "db", "uid-db", nil)),
		want:     1,
		released: make(chan struct{}),
	}

	inv, err := Discover(newDiscoveryTestRuntime(conn), mql.Features{})
	require.NoError(t, err)
	require.Len(t, inv.Spec.Assets, 1)
	assert.Equal(t, "team-a/web", inv.Spec.Assets[0].Name)
	assert.Equal(t, []string{gvkString(corev1.SchemeGroupVersion.WithKind("pods"))}, conn.kinds)
}
