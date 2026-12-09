// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/k8s/connection/manifest"
	"go.mondoo.com/mql/utils/syncx"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
)

func admissionWebhooksK8s(t *testing.T) *mqlK8s {
	t.Helper()
	conn, err := manifest.NewConnection(0, &inventory.Asset{
		Connections: []*inventory.Config{{}},
	}, manifest.WithManifestFile("./testdata/admission_webhooks.yaml"))
	require.NoError(t, err)
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
	runtime.Connection = conn

	o, err := CreateResource(runtime, "k8s", nil)
	require.NoError(t, err)
	return o.(*mqlK8s)
}

func webhookByName(t *testing.T, list []any, name string) *mqlK8sAdmissionWebhook {
	t.Helper()
	for _, w := range list {
		if wh := w.(*mqlK8sAdmissionWebhook); wh.Name.Data == name {
			return wh
		}
	}
	t.Fatalf("webhook %s not found", name)
	return nil
}

func TestValidatingWebhookConfigurationRegisteredWebhooks(t *testing.T) {
	k := admissionWebhooksK8s(t)
	configs := k.GetValidatingWebhookConfigurations()
	require.NoError(t, configs.Error)
	require.Len(t, configs.Data, 1)
	hooks := configs.Data[0].(*mqlK8sAdmissionValidatingwebhookconfiguration).GetRegisteredWebhooks()
	require.NoError(t, hooks.Error)
	require.Len(t, hooks.Data, 2)

	// Measured: every field set explicitly.
	svc := webhookByName(t, hooks.Data, "svc.policy.example.com")
	assert.Equal(t, "", svc.Url.Data)
	assert.Equal(t, "/validate", svc.ServicePath.Data)
	assert.Equal(t, int64(8443), svc.ServicePort.Data)
	assert.True(t, svc.HasCaBundle.Data)
	assert.Equal(t, []byte("ca-bundle"), svc.caBundle, "caCertificates reads the webhook's own CA bundle")
	assert.Equal(t, "Ignore", svc.FailurePolicy.Data)
	assert.Equal(t, "None", svc.SideEffects.Data)
	assert.Equal(t, int64(5), svc.TimeoutSeconds.Data)
	assert.Equal(t, map[string]any{"matchLabels": map[string]any{"team": "platform"}}, svc.NamespaceSelector.Data)
	assert.Equal(t, map[string]any{}, svc.ObjectSelector.Data)
	assert.Equal(t, []any{map[string]any{"name": "not-system", "expression": "!request.userInfo.username.startsWith('system:')"}}, svc.MatchConditions.Data)
	require.Len(t, svc.Rules.Data, 1)
	assert.Equal(t, []any{"widgets"}, svc.Rules.Data[0].(map[string]any)["resources"])
	assert.True(t, svc.ReinvocationPolicy.IsNull(), "validating webhooks have no reinvocation policy")

	resolved := svc.GetService()
	require.NoError(t, resolved.Error)
	require.NotNil(t, resolved.Data)
	assert.Equal(t, "policy", resolved.Data.Namespace.Data)
	assert.Equal(t, "policy-svc", resolved.Data.Name.Data)

	// Measured: unset fields read as the defaults the API server stored
	// (Fail, Equivalent, 10, port 443, empty selectors).
	missing := webhookByName(t, hooks.Data, "missing.policy.example.com")
	assert.Equal(t, "Fail", missing.FailurePolicy.Data)
	assert.Equal(t, "Equivalent", missing.MatchPolicy.Data)
	assert.Equal(t, int64(10), missing.TimeoutSeconds.Data)
	assert.Equal(t, int64(443), missing.ServicePort.Data)
	assert.Equal(t, "", missing.ServicePath.Data)
	assert.False(t, missing.HasCaBundle.Data)
	assert.Empty(t, missing.caBundle)
	assert.Equal(t, map[string]any{}, missing.NamespaceSelector.Data)
	assert.Equal(t, []any{"v1", "v1beta1"}, missing.AdmissionReviewVersions.Data)

	// Measured: the Service it names does not exist.
	gone := missing.GetService()
	require.NoError(t, gone.Error)
	assert.Nil(t, gone.Data)
	assert.True(t, gone.IsNull())
}

func TestMutatingWebhookConfigurationRegisteredWebhooks(t *testing.T) {
	k := admissionWebhooksK8s(t)
	configs := k.GetMutatingWebhookConfigurations()
	require.NoError(t, configs.Error)
	require.Len(t, configs.Data, 1)
	hooks := configs.Data[0].(*mqlK8sAdmissionMutatingwebhookconfiguration).GetRegisteredWebhooks()
	require.NoError(t, hooks.Error)
	require.Len(t, hooks.Data, 2)

	// Measured: a webhook called by url.
	url := webhookByName(t, hooks.Data, "url.policy.example.com")
	assert.Equal(t, "https://hooks.example.com/mutate", url.Url.Data)
	assert.Equal(t, int64(0), url.ServicePort.Data)
	assert.Equal(t, "IfNeeded", url.ReinvocationPolicy.Data)
	assert.Equal(t, map[string]any{"matchExpressions": []any{map[string]any{"key": "policy.example.com/enforce", "operator": "Exists"}}}, url.ObjectSelector.Data)
	svc := url.GetService()
	require.NoError(t, svc.Error)
	assert.Nil(t, svc.Data)

	// Measured: the API server stores reinvocationPolicy Never when unset.
	defaults := webhookByName(t, hooks.Data, "defaults.policy.example.com")
	assert.Equal(t, "Never", defaults.ReinvocationPolicy.Data)
	assert.Equal(t, "Fail", defaults.FailurePolicy.Data)
}

func TestAdmissionWebhookArgsId(t *testing.T) {
	// Synthetic: validating and mutating configurations of the same name each
	// registering a webhook of the same name.
	w := admissionWebhookSpec{name: "hook.example.com"}
	v, err := admissionWebhookArgs("validatingwebhookconfiguration:policy", w)
	require.NoError(t, err)
	m, err := admissionWebhookArgs("mutatingwebhookconfiguration:policy", w)
	require.NoError(t, err)
	assert.Equal(t, "validatingwebhookconfiguration:policy/webhooks/hook.example.com", v["__id"].Value)
	assert.NotEqual(t, v["__id"].Value, m["__id"].Value)

	// Synthetic: an explicit sideEffects and its absence.
	none := admissionregistrationv1.SideEffectClassNone
	w.sideEffects = &none
	got, err := admissionWebhookArgs("c", w)
	require.NoError(t, err)
	assert.Equal(t, "None", got["sideEffects"].Value)
	w.sideEffects = nil
	got, err = admissionWebhookArgs("c", w)
	require.NoError(t, err)
	assert.Nil(t, got["sideEffects"].Value)
}
