// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"errors"
	"sort"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/k8s/connection/manifest"
	"go.mondoo.com/mql/providers/k8s/connection/shared"
	sharedres "go.mondoo.com/mql/providers/k8s/connection/shared/resources"
	"go.mondoo.com/mql/utils/syncx"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// failingKindConnection serves a manifest but fails the list of the named
// kinds, the way a cluster answers for one CRD it refuses or cannot list.
type failingKindConnection struct {
	shared.Connection
	fail map[string]error
}

func (c *failingKindConnection) Resources(kind, name, namespace string) (*shared.ResourceResult, error) {
	if err, ok := c.fail[kind]; ok {
		return nil, err
	}
	return c.Connection.Resources(kind, name, namespace)
}

// Synthetic: an Istio Gateway and a Gateway API Gateway with the same
// namespace and name, as on a cluster that runs both.
func customResourceRuntime(t *testing.T, fail map[string]error) *plugin.Runtime {
	t.Helper()
	conn, err := manifest.NewConnection(0, &inventory.Asset{
		Connections: []*inventory.Config{
			{Options: map[string]string{shared.OPTION_NAMESPACE: "default"}},
		},
	}, manifest.WithManifestFile("../connection/shared/resources/testdata/cr/same-kind-gateways.yaml"))
	require.NoError(t, err)

	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
	runtime.Connection = &failingKindConnection{Connection: conn, fail: fail}
	return runtime
}

func customResourceAPIVersions(t *testing.T, runtime *plugin.Runtime) ([]string, error) {
	t.Helper()
	k, err := CreateResource(runtime, "k8s", nil)
	require.NoError(t, err)
	crs, err := k.(*mqlK8s).customresources()
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(crs))
	for _, cr := range crs {
		c := cr.(*mqlK8sCustomresource)
		m := c.GetManifest()
		require.NoError(t, m.Error)
		doc, _ := m.Data.(map[string]any)
		apiVersion, _ := doc["apiVersion"].(string)
		out = append(out, apiVersion+" "+c.Namespace.Data+"/"+c.Name.Data)
	}
	sort.Strings(out)
	return out, nil
}

func TestCustomResourcesSameKindInTwoGroups(t *testing.T) {
	got, err := customResourceAPIVersions(t, customResourceRuntime(t, nil))
	require.NoError(t, err)
	assert.Equal(t, []string{
		"gateway.networking.k8s.io/v1 default/edge",
		"networking.istio.io/v1 default/edge",
	}, got)
}

func TestCustomResourcesSkipRefusedCRD(t *testing.T) {
	setStructuredErrors(t, true)
	istio := sharedres.ApiResource{
		Resource:     metav1.APIResource{Name: "gateways", Namespaced: true, Kind: "Gateway"},
		GroupVersion: schema.GroupVersion{Group: "networking.istio.io", Version: "v1"},
	}
	refused := sharedres.ClassifyListRefusal(apierrors.NewForbidden(
		schema.GroupResource{Group: "networking.istio.io", Resource: "gateways"},
		"", errors.New("denied")), istio)

	got, err := customResourceAPIVersions(t, customResourceRuntime(t, map[string]error{
		"gateways.networking.istio.io": refused,
	}))
	require.NoError(t, err)
	assert.Equal(t, []string{"gateway.networking.k8s.io/v1 default/edge"}, got)
}

func TestCustomResourcesSkipUnservedCRD(t *testing.T) {
	got, err := customResourceAPIVersions(t, customResourceRuntime(t, map[string]error{
		"gateways.networking.istio.io": errors.New(`could not find api kind "gateways.networking.istio.io"`),
	}))
	require.NoError(t, err)
	assert.Equal(t, []string{"gateway.networking.k8s.io/v1 default/edge"}, got)
}

func TestCustomResourcesReturnOtherListErrors(t *testing.T) {
	wanted := errors.New("conversion webhook for networking.istio.io/v1, Kind=Gateway failed: connection refused")
	_, err := customResourceAPIVersions(t, customResourceRuntime(t, map[string]error{
		"gateways.networking.istio.io": wanted,
	}))
	assert.ErrorIs(t, err, wanted)
}

func TestSkipCustomResourceListError(t *testing.T) {
	setStructuredErrors(t, true)
	assert.NoError(t, skipCustomResourceListError("cluster-a", "x", llx.Forbidden(errors.New("denied"))))
	assert.NoError(t, skipCustomResourceListError("cluster-a", "x", apierrors.NewNotFound(schema.GroupResource{Group: "example.com", Resource: "widgets"}, "")))
	other := errors.New("etcdserver: request timed out")
	assert.ErrorIs(t, skipCustomResourceListError("cluster-a", "x", other), other)
}

// A refused CRD warns once per cluster: repeated assets of one cluster scan
// stay quiet, and another cluster scanned by the same process warns again.
func TestSkipCustomResourceListErrorWarnsOncePerCluster(t *testing.T) {
	setStructuredErrors(t, true)
	var buf bytes.Buffer
	old := log.Logger
	log.Logger = zerolog.New(&buf).Level(zerolog.WarnLevel)
	t.Cleanup(func() { log.Logger = old })

	refused := llx.Forbidden(errors.New("denied"))
	for _, cluster := range []string{"warn-once-a", "warn-once-a", "warn-once-b"} {
		require.NoError(t, skipCustomResourceListError(cluster, "widgets.example.com", refused))
	}
	assert.Equal(t, 2, strings.Count(buf.String(), "no permission to list this custom resource"))
}
