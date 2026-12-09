// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/types"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type mqlK8sAdmissionWebhookInternal struct {
	serviceRef *admissionregistrationv1.ServiceReference
	caBundle   []byte
}

// admissionWebhookSpec holds the fields validating and mutating webhooks share.
// reinvocationPolicy is only set for mutating webhooks.
type admissionWebhookSpec struct {
	name                    string
	clientConfig            admissionregistrationv1.WebhookClientConfig
	rules                   []admissionregistrationv1.RuleWithOperations
	failurePolicy           *admissionregistrationv1.FailurePolicyType
	matchPolicy             *admissionregistrationv1.MatchPolicyType
	namespaceSelector       *metav1.LabelSelector
	objectSelector          *metav1.LabelSelector
	sideEffects             *admissionregistrationv1.SideEffectClass
	timeoutSeconds          *int32
	admissionReviewVersions []string
	matchConditions         []admissionregistrationv1.MatchCondition
	mutating                bool
	reinvocationPolicy      *admissionregistrationv1.ReinvocationPolicyType
}

func validatingWebhookSpec(w *admissionregistrationv1.ValidatingWebhook) admissionWebhookSpec {
	return admissionWebhookSpec{
		name:                    w.Name,
		clientConfig:            w.ClientConfig,
		rules:                   w.Rules,
		failurePolicy:           w.FailurePolicy,
		matchPolicy:             w.MatchPolicy,
		namespaceSelector:       w.NamespaceSelector,
		objectSelector:          w.ObjectSelector,
		sideEffects:             w.SideEffects,
		timeoutSeconds:          w.TimeoutSeconds,
		admissionReviewVersions: w.AdmissionReviewVersions,
		matchConditions:         w.MatchConditions,
	}
}

func mutatingWebhookSpec(w *admissionregistrationv1.MutatingWebhook) admissionWebhookSpec {
	return admissionWebhookSpec{
		name:                    w.Name,
		clientConfig:            w.ClientConfig,
		rules:                   w.Rules,
		failurePolicy:           w.FailurePolicy,
		matchPolicy:             w.MatchPolicy,
		namespaceSelector:       w.NamespaceSelector,
		objectSelector:          w.ObjectSelector,
		sideEffects:             w.SideEffects,
		timeoutSeconds:          w.TimeoutSeconds,
		admissionReviewVersions: w.AdmissionReviewVersions,
		matchConditions:         w.MatchConditions,
		mutating:                true,
		reinvocationPolicy:      w.ReinvocationPolicy,
	}
}

// labelSelectorDict converts a webhook selector. An unset selector matches
// everything, the same as the empty selector the API server stores for it.
func labelSelectorDict(sel *metav1.LabelSelector) (map[string]any, error) {
	if sel == nil {
		return map[string]any{}, nil
	}
	return convert.JsonToDict(sel)
}

// admissionWebhookArgs builds the k8s.admission.webhook arguments for one
// webhook of a configuration. Fields the API server defaults (failurePolicy,
// matchPolicy, timeoutSeconds, reinvocationPolicy, service port) report that
// default when unset, as in a manifest, so a manifest scan reads the same as
// the stored object.
func admissionWebhookArgs(configurationId string, w admissionWebhookSpec) (map[string]*llx.RawData, error) {
	rules, err := convert.JsonToDictSlice(w.rules)
	if err != nil {
		return nil, err
	}
	matchConditions, err := convert.JsonToDictSlice(w.matchConditions)
	if err != nil {
		return nil, err
	}
	namespaceSelector, err := labelSelectorDict(w.namespaceSelector)
	if err != nil {
		return nil, err
	}
	objectSelector, err := labelSelectorDict(w.objectSelector)
	if err != nil {
		return nil, err
	}

	url := ""
	if w.clientConfig.URL != nil {
		url = *w.clientConfig.URL
	}
	servicePath := ""
	var servicePort int64
	if svc := w.clientConfig.Service; svc != nil {
		servicePort = 443
		if svc.Port != nil {
			servicePort = int64(*svc.Port)
		}
		if svc.Path != nil {
			servicePath = *svc.Path
		}
	}

	failurePolicy := string(admissionregistrationv1.Fail)
	if w.failurePolicy != nil {
		failurePolicy = string(*w.failurePolicy)
	}
	matchPolicy := string(admissionregistrationv1.Equivalent)
	if w.matchPolicy != nil {
		matchPolicy = string(*w.matchPolicy)
	}
	var timeoutSeconds int64 = 10
	if w.timeoutSeconds != nil {
		timeoutSeconds = int64(*w.timeoutSeconds)
	}
	sideEffects := llx.NilData
	if w.sideEffects != nil {
		sideEffects = llx.StringData(string(*w.sideEffects))
	}
	reinvocationPolicy := llx.NilData
	if w.mutating {
		reinvocationPolicy = llx.StringData(string(admissionregistrationv1.NeverReinvocationPolicy))
		if w.reinvocationPolicy != nil {
			reinvocationPolicy = llx.StringData(string(*w.reinvocationPolicy))
		}
	}

	return map[string]*llx.RawData{
		"__id":                    llx.StringData(configurationId + "/webhooks/" + w.name),
		"name":                    llx.StringData(w.name),
		"url":                     llx.StringData(url),
		"servicePath":             llx.StringData(servicePath),
		"servicePort":             llx.IntData(servicePort),
		"hasCaBundle":             llx.BoolData(len(w.clientConfig.CABundle) > 0),
		"rules":                   llx.ArrayData(rules, types.Dict),
		"failurePolicy":           llx.StringData(failurePolicy),
		"matchPolicy":             llx.StringData(matchPolicy),
		"namespaceSelector":       llx.DictData(namespaceSelector),
		"objectSelector":          llx.DictData(objectSelector),
		"sideEffects":             sideEffects,
		"timeoutSeconds":          llx.IntData(timeoutSeconds),
		"admissionReviewVersions": llx.ArrayData(convert.SliceAnyToInterface(w.admissionReviewVersions), types.String),
		"matchConditions":         llx.ArrayData(matchConditions, types.Dict),
		"reinvocationPolicy":      reinvocationPolicy,
	}, nil
}

func newAdmissionWebhooks(runtime *plugin.Runtime, configurationId string, specs []admissionWebhookSpec) ([]any, error) {
	out := make([]any, 0, len(specs))
	for i := range specs {
		args, err := admissionWebhookArgs(configurationId, specs[i])
		if err != nil {
			return nil, err
		}
		r, err := CreateResource(runtime, "k8s.admission.webhook", args)
		if err != nil {
			return nil, err
		}
		r.(*mqlK8sAdmissionWebhook).serviceRef = specs[i].clientConfig.Service
		r.(*mqlK8sAdmissionWebhook).caBundle = specs[i].clientConfig.CABundle
		out = append(out, r)
	}
	return out, nil
}

// service resolves the in-cluster Service the API server calls, from the
// already-listed Services. Null when the webhook is called by url or the
// Service does not exist.
func (k *mqlK8sAdmissionWebhook) service() (*mqlK8sService, error) {
	ref := k.serviceRef
	if ref == nil {
		k.Service.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	o, err := CreateResource(k.MqlRuntime, "k8s", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	services := o.(*mqlK8s).GetServices()
	if services.Error != nil {
		return nil, services.Error
	}
	for i := range services.Data {
		svc, ok := services.Data[i].(*mqlK8sService)
		if ok && svc.Namespace.Data == ref.Namespace && svc.Name.Data == ref.Name {
			return svc, nil
		}
	}
	k.Service.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (k *mqlK8sAdmissionValidatingwebhookconfiguration) registeredWebhooks() ([]any, error) {
	specs := make([]admissionWebhookSpec, 0, len(k.obj.Webhooks))
	for i := range k.obj.Webhooks {
		specs = append(specs, validatingWebhookSpec(&k.obj.Webhooks[i]))
	}
	return newAdmissionWebhooks(k.MqlRuntime, k.Id.Data, specs)
}

func (k *mqlK8sAdmissionMutatingwebhookconfiguration) registeredWebhooks() ([]any, error) {
	specs := make([]admissionWebhookSpec, 0, len(k.obj.Webhooks))
	for i := range k.obj.Webhooks {
		specs = append(specs, mutatingWebhookSpec(&k.obj.Webhooks[i]))
	}
	return newAdmissionWebhooks(k.MqlRuntime, k.Id.Data, specs)
}

func (k *mqlK8sAdmissionWebhook) caCertificates() ([]any, error) {
	return certificateList(k.MqlRuntime, k.caBundle)
}
