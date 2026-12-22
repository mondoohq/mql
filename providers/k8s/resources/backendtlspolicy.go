// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/types"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

type mqlK8sBackendTLSPolicyInternal struct {
	obj *gatewayv1.BackendTLSPolicy
}

func (k *mqlK8s) backendTLSPolicies() ([]any, error) {
	// Gateway API ships as CRDs, so a cluster without them has no
	// BackendTLSPolicies rather than a failed scan.
	return k8sOptionalResourceToMql(k.MqlRuntime, gvkString(schema.GroupVersion(gatewayv1.GroupVersion).WithKind("backendtlspolicies")), func(kind string, resource runtime.Object, obj metav1.Object, objT metav1.Type) (any, error) {
		ts := obj.GetCreationTimestamp()

		p, ok := resource.(*gatewayv1.BackendTLSPolicy)
		if !ok {
			return nil, errors.New("not a k8s backendtlspolicy")
		}

		sans, err := convert.JsonToDictSlice(p.Spec.Validation.SubjectAltNames)
		if err != nil {
			return nil, err
		}
		ancestors, err := convert.JsonToDictSlice(p.Status.Ancestors)
		if err != nil {
			return nil, err
		}
		options := make(map[string]any, len(p.Spec.Options))
		for key, v := range p.Spec.Options {
			options[string(key)] = string(v)
		}
		var wellKnown *string
		if p.Spec.Validation.WellKnownCACertificates != nil {
			s := string(*p.Spec.Validation.WellKnownCACertificates)
			wellKnown = &s
		}

		r, err := CreateResource(k.MqlRuntime, "k8s.backendTLSPolicy", map[string]*llx.RawData{
			"id":                      llx.StringData(objIdFromK8sObj(k.MqlRuntime, obj, objT)),
			"uid":                     llx.StringData(string(obj.GetUID())),
			"resourceVersion":         llx.StringData(obj.GetResourceVersion()),
			"name":                    llx.StringData(obj.GetName()),
			"namespace":               llx.StringData(obj.GetNamespace()),
			"kind":                    llx.StringData(objT.GetKind()),
			"created":                 creationTimestampData(ts),
			"hostname":                llx.StringData(string(p.Spec.Validation.Hostname)),
			"wellKnownCACertificates": llx.StringDataPtr(wellKnown),
			"subjectAltNames":         llx.ArrayData(sans, types.Dict),
			"options":                 llx.MapData(options, types.String),
			"ancestorStatus":          llx.ArrayData(ancestors, types.Dict),
		})
		if err != nil {
			return nil, err
		}
		r.(*mqlK8sBackendTLSPolicy).obj = p
		return r, nil
	})
}

func (k *mqlK8sBackendTLSPolicy) id() (string, error) {
	return k.Id.Data, nil
}

func (k *mqlK8sBackendTLSPolicy) manifest() (map[string]any, error) {
	return convert.JsonToDict(k.obj)
}

func (k *mqlK8sBackendTLSPolicy) annotations() (map[string]any, error) {
	return convert.MapToInterfaceMap(k.obj.GetAnnotations()), nil
}

func (k *mqlK8sBackendTLSPolicy) labels() (map[string]any, error) {
	return convert.MapToInterfaceMap(k.obj.GetLabels()), nil
}

func (k *mqlK8sBackendTLSPolicy) ownerReferences() ([]any, error) {
	return k8sOwnerReferences(k.MqlRuntime, k.obj)
}

func (k *mqlK8sBackendTLSPolicy) managedFields() ([]any, error) {
	return k8sManagedFields(k.MqlRuntime, k.obj)
}

func initK8sBackendTLSPolicy(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initNamespacedResource[*mqlK8sBackendTLSPolicy](runtime, args, func(k *mqlK8s) *plugin.TValue[[]any] { return k.GetBackendTLSPolicies() })
}

type mqlK8sBackendTLSPolicyTargetRefInternal struct {
	namespace string
}

// targetRefs lists the policy's targets. The API server rejects two
// targetRefs with the same group, kind, name, and sectionName, so those four
// identify a target within the policy.
func (k *mqlK8sBackendTLSPolicy) targetRefs() ([]any, error) {
	res := make([]any, 0, len(k.obj.Spec.TargetRefs))
	for _, ref := range k.obj.Spec.TargetRefs {
		var section *string
		if ref.SectionName != nil {
			s := string(*ref.SectionName)
			section = &s
		}
		sectionID := ""
		if section != nil {
			sectionID = *section
		}
		r, err := CreateResource(k.MqlRuntime, "k8s.backendTLSPolicy.targetRef", map[string]*llx.RawData{
			"__id":        llx.StringData(k.Id.Data + "/targetRef/" + string(ref.Group) + "/" + string(ref.Kind) + "/" + string(ref.Name) + "/" + sectionID),
			"group":       llx.StringData(string(ref.Group)),
			"kind":        llx.StringData(string(ref.Kind)),
			"name":        llx.StringData(string(ref.Name)),
			"sectionName": llx.StringDataPtr(section),
		})
		if err != nil {
			return nil, err
		}
		r.(*mqlK8sBackendTLSPolicyTargetRef).namespace = k.obj.GetNamespace()
		res = append(res, r)
	}
	return res, nil
}

func (k *mqlK8sBackendTLSPolicyTargetRef) service() (*mqlK8sService, error) {
	if k.Group.Data != "" || k.Kind.Data != "Service" {
		k.Service.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	cluster, err := k8sCluster(k.MqlRuntime)
	if err != nil {
		return nil, err
	}
	services := cluster.GetServices()
	if services.Error != nil {
		return nil, services.Error
	}
	for _, x := range services.Data {
		s, ok := x.(*mqlK8sService)
		if ok && s.Namespace.Data == k.namespace && s.Name.Data == k.Name.Data {
			return s, nil
		}
	}
	k.Service.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

type mqlK8sBackendTLSPolicyCaCertificateRefInternal struct {
	namespace string
}

// caCertificateRefs lists the policy's CA certificate references, which the
// API server keeps unique by group, kind, and name.
func (k *mqlK8sBackendTLSPolicy) caCertificateRefs() ([]any, error) {
	res := make([]any, 0, len(k.obj.Spec.Validation.CACertificateRefs))
	for _, ref := range k.obj.Spec.Validation.CACertificateRefs {
		r, err := CreateResource(k.MqlRuntime, "k8s.backendTLSPolicy.caCertificateRef", map[string]*llx.RawData{
			"__id":  llx.StringData(k.Id.Data + "/caCertificateRef/" + string(ref.Group) + "/" + string(ref.Kind) + "/" + string(ref.Name)),
			"group": llx.StringData(string(ref.Group)),
			"kind":  llx.StringData(string(ref.Kind)),
			"name":  llx.StringData(string(ref.Name)),
		})
		if err != nil {
			return nil, err
		}
		r.(*mqlK8sBackendTLSPolicyCaCertificateRef).namespace = k.obj.GetNamespace()
		res = append(res, r)
	}
	return res, nil
}

func (k *mqlK8sBackendTLSPolicyCaCertificateRef) configMap() (*mqlK8sConfigmap, error) {
	if k.Group.Data != "" || k.Kind.Data != "ConfigMap" {
		k.ConfigMap.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	cluster, err := k8sCluster(k.MqlRuntime)
	if err != nil {
		return nil, err
	}
	configMaps := cluster.GetConfigmaps()
	if configMaps.Error != nil {
		return nil, configMaps.Error
	}
	for _, x := range configMaps.Data {
		cm, ok := x.(*mqlK8sConfigmap)
		if ok && cm.Namespace.Data == k.namespace && cm.Name.Data == k.Name.Data {
			return cm, nil
		}
	}
	k.ConfigMap.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// certificates parses the ca.crt key of the referenced ConfigMap.
func (k *mqlK8sBackendTLSPolicyCaCertificateRef) certificates() ([]any, error) {
	ref := k.GetConfigMap()
	if ref.Error != nil {
		return nil, ref.Error
	}
	if ref.Data == nil {
		return []any{}, nil
	}
	cm, err := ref.Data.getConfigMap()
	if err != nil {
		return nil, err
	}

	bundle, err := certificatePEMBlocks(cm.Data["ca.crt"])
	if err != nil {
		return nil, err
	}
	if bundle == "" {
		return []any{}, nil
	}

	c, err := k.MqlRuntime.CreateSharedResource("certificates", map[string]*llx.RawData{
		"pem": llx.StringData(bundle),
	})
	if err != nil {
		return nil, err
	}
	list, err := k.MqlRuntime.GetSharedData("certificates", c.MqlID(), "list")
	if err != nil {
		return nil, err
	}
	return list.Value.([]any), nil
}

// certificatePEMBlocks keeps the CERTIFICATE blocks of a PEM bundle that parse
// as X.509 certificates and drops everything else, so one bad block does not
// fail the whole bundle.
func certificatePEMBlocks(raw string) (string, error) {
	var buf bytes.Buffer
	rest := []byte(raw)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			continue
		}
		if err := pem.Encode(&buf, block); err != nil {
			return "", err
		}
	}
	return buf.String(), nil
}
