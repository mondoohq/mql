// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"slices"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/types"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/yaml"
)

var secretProviderClassResourceKinds = []string{
	"secretproviderclass.v1.secrets-store.csi.x-k8s.io",
}

// secretsStoreCSIDriver is the CSI driver name pods use to mount a
// SecretProviderClass.
const secretsStoreCSIDriver = "secrets-store.csi.k8s.io"

type mqlK8sSecretProviderClassInternal struct {
	obj *unstructured.Unstructured
}

func (k *mqlK8s) secretProviderClasses() ([]any, error) {
	objects, err := optionalUnstructured(k.MqlRuntime, secretProviderClassResourceKinds)
	if err != nil {
		return nil, err
	}
	resp := make([]any, 0, len(objects))
	for _, u := range objects {
		provider := nestedString(u.Object, "spec", "provider")
		params := secretProviderClassParameters(u)

		keys := make([]string, 0, len(params))
		for key := range params {
			keys = append(keys, key)
		}
		slices.Sort(keys)

		args := unstructuredObjectArgs(u)
		args["provider"] = llx.StringData(provider)
		args["parameterKeys"] = llx.ArrayData(stringsToAny(keys), types.String)
		args["remoteObjects"] = llx.ArrayData(stringsToAny(secretProviderClassRemoteObjects(provider, params)), types.String)
		args["awsRegion"] = llx.NilData
		args["azureKeyVaultName"] = llx.NilData
		args["vaultAddress"] = llx.NilData
		switch provider {
		case "aws":
			args["awsRegion"] = llx.StringDataPtr(nonEmpty(params["region"]))
		case "azure":
			args["azureKeyVaultName"] = llx.StringDataPtr(nonEmpty(params["keyvaultName"]))
		case "vault":
			args["vaultAddress"] = llx.StringDataPtr(nonEmpty(params["vaultAddress"]))
		}

		r, err := CreateResource(k.MqlRuntime, "k8s.secretProviderClass", args)
		if err != nil {
			return nil, err
		}
		r.(*mqlK8sSecretProviderClass).obj = u
		resp = append(resp, r)
	}
	return resp, nil
}

func nonEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// secretProviderClassParameters returns spec.parameters, a string map in the
// CRD. Values of any other type are skipped.
func secretProviderClassParameters(u *unstructured.Unstructured) map[string]string {
	out := map[string]string{}
	for key, v := range nestedMap(u.Object, "spec", "parameters") {
		if s, ok := v.(string); ok {
			out[key] = s
		}
	}
	return out
}

// secretProviderClassRemoteObjects reads the names of the external entries a
// class mounts from the provider's documented parameter:
//
//   - aws: objects, a YAML list of entries with objectName
//   - azure: objects, a YAML map whose array holds one YAML document per entry
//     with objectName
//   - gcp: secrets, a YAML list of entries with resourceName
//   - vault: objects, a YAML list of entries with secretPath
//
// A parameter that does not parse yields no names rather than an error, since
// the driver's provider plugin is the only authority on its format.
func secretProviderClassRemoteObjects(provider string, params map[string]string) []string {
	out := []string{}
	listField := func(raw, field string) {
		var entries []map[string]any
		if err := yaml.Unmarshal([]byte(raw), &entries); err != nil {
			return
		}
		for _, e := range entries {
			if s, ok := e[field].(string); ok {
				out = appendUnique(out, s)
			}
		}
	}
	switch provider {
	case "aws":
		listField(params["objects"], "objectName")
	case "gcp":
		listField(params["secrets"], "resourceName")
	case "vault":
		listField(params["objects"], "secretPath")
	case "azure":
		var wrapper struct {
			Array []string `json:"array"`
		}
		if err := yaml.Unmarshal([]byte(params["objects"]), &wrapper); err != nil {
			return out
		}
		for _, doc := range wrapper.Array {
			var e map[string]any
			if err := yaml.Unmarshal([]byte(doc), &e); err != nil {
				continue
			}
			if s, ok := e["objectName"].(string); ok {
				out = appendUnique(out, s)
			}
		}
	}
	return out
}

// secretProviderClassSecretNames lists the Secrets named in spec.secretObjects.
func secretProviderClassSecretNames(u *unstructured.Unstructured) []string {
	out := []string{}
	for _, x := range nestedSlice(u.Object, "spec", "secretObjects") {
		entry, ok := x.(map[string]any)
		if !ok {
			continue
		}
		out = appendUnique(out, nestedString(entry, "secretName"))
	}
	return out
}

func (k *mqlK8sSecretProviderClass) id() (string, error) {
	return k.Id.Data, nil
}

func (k *mqlK8sSecretProviderClass) annotations() (map[string]any, error) {
	return convert.MapToInterfaceMap(k.obj.GetAnnotations()), nil
}

func (k *mqlK8sSecretProviderClass) labels() (map[string]any, error) {
	return convert.MapToInterfaceMap(k.obj.GetLabels()), nil
}

func (k *mqlK8sSecretProviderClass) ownerReferences() ([]any, error) {
	return k8sOwnerReferences(k.MqlRuntime, k.obj)
}

func (k *mqlK8sSecretProviderClass) managedFields() ([]any, error) {
	return k8sManagedFields(k.MqlRuntime, k.obj)
}

func initK8sSecretProviderClass(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initNamespacedResource[*mqlK8sSecretProviderClass](runtime, args, func(k *mqlK8s) *plugin.TValue[[]any] { return k.GetSecretProviderClasses() })
}

func (k *mqlK8sSecretProviderClass) secrets() ([]any, error) {
	cluster, err := k8sCluster(k.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := secretsByNamespacedName(cluster)
	if err != nil {
		return nil, err
	}
	out := []any{}
	for _, name := range secretProviderClassSecretNames(k.obj) {
		if s, ok := idx[k.obj.GetNamespace()+"/"+name]; ok {
			out = append(out, s)
		}
	}
	return out, nil
}

func (k *mqlK8sSecretProviderClass) pods() ([]any, error) {
	cluster, err := k8sCluster(k.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := cachedIndex(cluster, "podsBySecretProviderClass", func() (map[string][]any, error) {
		pods := cluster.GetPods()
		if pods.Error != nil {
			return nil, pods.Error
		}
		return groupBy(pods.Data, func(p *mqlK8sPod) []string {
			pod, err := p.getPod()
			if err != nil {
				return nil
			}
			var keys []string
			for _, v := range pod.Spec.Volumes {
				if v.CSI == nil || v.CSI.Driver != secretsStoreCSIDriver {
					continue
				}
				if name := v.CSI.VolumeAttributes["secretProviderClass"]; name != "" {
					keys = append(keys, pod.Namespace+"/"+name)
				}
			}
			return keys
		}), nil
	})
	if err != nil {
		return nil, err
	}
	return indexLookup(idx, k.obj.GetNamespace()+"/"+k.obj.GetName()), nil
}

// secretProviderClasses lists the SecretProviderClasses that sync into this
// Secret.
func (k *mqlK8sSecret) secretProviderClasses() ([]any, error) {
	cluster, err := k8sCluster(k.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := cachedIndex(cluster, "secretProviderClassesBySecret", func() (map[string][]any, error) {
		list := cluster.GetSecretProviderClasses()
		if list.Error != nil {
			return nil, list.Error
		}
		return groupBy(list.Data, func(c *mqlK8sSecretProviderClass) []string {
			names := secretProviderClassSecretNames(c.obj)
			keys := make([]string, 0, len(names))
			for _, n := range names {
				keys = append(keys, c.obj.GetNamespace()+"/"+n)
			}
			return keys
		}), nil
	})
	if err != nil {
		return nil, err
	}
	return indexLookup(idx, k.Namespace.Data+"/"+k.Name.Data), nil
}
