// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
)

// MutatingAdmissionPolicy is GA (admissionregistration.k8s.io/v1) since
// Kubernetes 1.36; earlier clusters serve it as v1beta1 or v1alpha1 behind a
// feature gate, or not at all. The kinds are looked up by their plural name,
// which resolves to the version the cluster prefers, and every version is
// decoded into the v1 types: the three versions share one wire format. A
// cluster that serves none of them has no such policies.
const (
	mutatingAdmissionPolicyKind        = "mutatingadmissionpolicies"
	mutatingAdmissionPolicyBindingKind = "mutatingadmissionpolicybindings"
)

// decodeAdmissionObject returns resource as the v1 type T. It serves every
// kind whose older versions share the v1 wire format. A v1 object is
// already typed; v1beta1 and v1alpha1 objects are not in the client scheme
// and arrive unstructured.
func decodeAdmissionObject[T any, PT interface {
	*T
	runtime.Object
}](resource runtime.Object) (PT, error) {
	if typed, ok := resource.(PT); ok {
		return typed, nil
	}
	u, ok := resource.(*unstructured.Unstructured)
	if !ok {
		return nil, fmt.Errorf("unexpected object type %T", resource)
	}
	out := PT(new(T))
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, out); err != nil {
		return nil, err
	}
	return out, nil
}

type mqlK8sAdmissionMutatingadmissionpolicyInternal struct {
	obj *admissionregistrationv1.MutatingAdmissionPolicy
}

func (k *mqlK8s) mutatingAdmissionPolicies() ([]any, error) {
	return k8sOptionalResourceToMql(k.MqlRuntime, mutatingAdmissionPolicyKind, func(kind string, resource runtime.Object, obj metav1.Object, objT metav1.Type) (any, error) {
		p, err := decodeAdmissionObject[admissionregistrationv1.MutatingAdmissionPolicy](resource)
		if err != nil {
			return nil, err
		}

		// The API server defaults an unset failurePolicy to Fail.
		failurePolicy := string(admissionregistrationv1.Fail)
		if p.Spec.FailurePolicy != nil {
			failurePolicy = string(*p.Spec.FailurePolicy)
		}

		ts := obj.GetCreationTimestamp()
		r, err := CreateResource(k.MqlRuntime, "k8s.admission.mutatingadmissionpolicy", map[string]*llx.RawData{
			"id":                 llx.StringData(objIdFromK8sObj(k.MqlRuntime, obj, objT)),
			"uid":                llx.StringData(string(obj.GetUID())),
			"resourceVersion":    llx.StringData(obj.GetResourceVersion()),
			"name":               llx.StringData(obj.GetName()),
			"kind":               llx.StringData(objT.GetKind()),
			"created":            creationTimestampData(ts),
			"failurePolicy":      llx.StringData(failurePolicy),
			"reinvocationPolicy": llx.StringData(string(p.Spec.ReinvocationPolicy)),
		})
		if err != nil {
			return nil, err
		}
		r.(*mqlK8sAdmissionMutatingadmissionpolicy).obj = p
		return r, nil
	})
}

func initK8sAdmissionMutatingadmissionpolicy(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initResource[*mqlK8sAdmissionMutatingadmissionpolicy](runtime, args, func(k *mqlK8s) *plugin.TValue[[]any] {
		return k.GetMutatingAdmissionPolicies()
	})
}

func (k *mqlK8sAdmissionMutatingadmissionpolicy) id() (string, error) {
	return k.Id.Data, nil
}

func (k *mqlK8sAdmissionMutatingadmissionpolicy) manifest() (map[string]any, error) {
	return convert.JsonToDict(k.obj)
}

func (k *mqlK8sAdmissionMutatingadmissionpolicy) annotations() (map[string]any, error) {
	return convert.MapToInterfaceMap(k.obj.GetAnnotations()), nil
}

func (k *mqlK8sAdmissionMutatingadmissionpolicy) labels() (map[string]any, error) {
	return convert.MapToInterfaceMap(k.obj.GetLabels()), nil
}

func (k *mqlK8sAdmissionMutatingadmissionpolicy) mutations() ([]any, error) {
	return convert.JsonToDictSlice(k.obj.Spec.Mutations)
}

func (k *mqlK8sAdmissionMutatingadmissionpolicy) matchConditions() ([]any, error) {
	return convert.JsonToDictSlice(k.obj.Spec.MatchConditions)
}

func (k *mqlK8sAdmissionMutatingadmissionpolicy) matchConstraints() (map[string]any, error) {
	return convert.JsonToDict(k.obj.Spec.MatchConstraints)
}

func (k *mqlK8sAdmissionMutatingadmissionpolicy) variables() ([]any, error) {
	return convert.JsonToDictSlice(k.obj.Spec.Variables)
}

func (k *mqlK8sAdmissionMutatingadmissionpolicy) paramKind() (map[string]any, error) {
	if k.obj.Spec.ParamKind == nil {
		k.ParamKind.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return convert.JsonToDict(k.obj.Spec.ParamKind)
}

func (k *mqlK8sAdmissionMutatingadmissionpolicy) bindings() ([]any, error) {
	o, err := CreateResource(k.MqlRuntime, "k8s", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	bindings := o.(*mqlK8s).GetMutatingAdmissionPolicyBindings()
	if bindings.Error != nil {
		return nil, bindings.Error
	}

	out := []any{}
	for i := range bindings.Data {
		b, ok := bindings.Data[i].(*mqlK8sAdmissionMutatingadmissionpolicybinding)
		if !ok {
			continue
		}
		if b.obj.Spec.PolicyName == k.Name.Data {
			out = append(out, b)
		}
	}
	return out, nil
}

func (k *mqlK8sAdmissionMutatingadmissionpolicy) ownerReferences() ([]any, error) {
	return k8sOwnerReferences(k.MqlRuntime, k.obj)
}

func (k *mqlK8sAdmissionMutatingadmissionpolicy) managedFields() ([]any, error) {
	return k8sManagedFields(k.MqlRuntime, k.obj)
}

type mqlK8sAdmissionMutatingadmissionpolicybindingInternal struct {
	obj *admissionregistrationv1.MutatingAdmissionPolicyBinding
}

func (k *mqlK8s) mutatingAdmissionPolicyBindings() ([]any, error) {
	return k8sOptionalResourceToMql(k.MqlRuntime, mutatingAdmissionPolicyBindingKind, func(kind string, resource runtime.Object, obj metav1.Object, objT metav1.Type) (any, error) {
		b, err := decodeAdmissionObject[admissionregistrationv1.MutatingAdmissionPolicyBinding](resource)
		if err != nil {
			return nil, err
		}

		ts := obj.GetCreationTimestamp()
		r, err := CreateResource(k.MqlRuntime, "k8s.admission.mutatingadmissionpolicybinding", map[string]*llx.RawData{
			"id":              llx.StringData(objIdFromK8sObj(k.MqlRuntime, obj, objT)),
			"uid":             llx.StringData(string(obj.GetUID())),
			"resourceVersion": llx.StringData(obj.GetResourceVersion()),
			"name":            llx.StringData(obj.GetName()),
			"kind":            llx.StringData(objT.GetKind()),
			"created":         creationTimestampData(ts),
			"policyName":      llx.StringData(b.Spec.PolicyName),
		})
		if err != nil {
			return nil, err
		}
		r.(*mqlK8sAdmissionMutatingadmissionpolicybinding).obj = b
		return r, nil
	})
}

func initK8sAdmissionMutatingadmissionpolicybinding(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initResource[*mqlK8sAdmissionMutatingadmissionpolicybinding](runtime, args, func(k *mqlK8s) *plugin.TValue[[]any] {
		return k.GetMutatingAdmissionPolicyBindings()
	})
}

func (k *mqlK8sAdmissionMutatingadmissionpolicybinding) id() (string, error) {
	return k.Id.Data, nil
}

func (k *mqlK8sAdmissionMutatingadmissionpolicybinding) manifest() (map[string]any, error) {
	return convert.JsonToDict(k.obj)
}

func (k *mqlK8sAdmissionMutatingadmissionpolicybinding) annotations() (map[string]any, error) {
	return convert.MapToInterfaceMap(k.obj.GetAnnotations()), nil
}

func (k *mqlK8sAdmissionMutatingadmissionpolicybinding) labels() (map[string]any, error) {
	return convert.MapToInterfaceMap(k.obj.GetLabels()), nil
}

func (k *mqlK8sAdmissionMutatingadmissionpolicybinding) paramRef() (map[string]any, error) {
	if k.obj.Spec.ParamRef == nil {
		k.ParamRef.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return convert.JsonToDict(k.obj.Spec.ParamRef)
}

func (k *mqlK8sAdmissionMutatingadmissionpolicybinding) matchResources() (map[string]any, error) {
	if k.obj.Spec.MatchResources == nil {
		k.MatchResources.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return convert.JsonToDict(k.obj.Spec.MatchResources)
}

func (k *mqlK8sAdmissionMutatingadmissionpolicybinding) policy() (*mqlK8sAdmissionMutatingadmissionpolicy, error) {
	if k.obj.Spec.PolicyName == "" {
		k.Policy.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	r, err := NewResource(k.MqlRuntime, "k8s.admission.mutatingadmissionpolicy", map[string]*llx.RawData{
		"name": llx.StringData(k.obj.Spec.PolicyName),
	})
	if err != nil {
		// A referenced policy can have been deleted while the binding remains.
		if errors.Is(err, ErrResourceNotFound) {
			k.Policy.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, err
	}
	return r.(*mqlK8sAdmissionMutatingadmissionpolicy), nil
}

func (k *mqlK8sAdmissionMutatingadmissionpolicybinding) ownerReferences() ([]any, error) {
	return k8sOwnerReferences(k.MqlRuntime, k.obj)
}

func (k *mqlK8sAdmissionMutatingadmissionpolicybinding) managedFields() ([]any, error) {
	return k8sManagedFields(k.MqlRuntime, k.obj)
}
