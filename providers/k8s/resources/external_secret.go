// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"slices"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/types"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// External Secrets Operator kinds. v1 is the current API; v1beta1 is listed
// after it for clusters running an operator release that serves only v1beta1.
// optionalK8sResources keeps the first copy of an object served under both.
var (
	externalSecretResourceKinds = []string{
		"externalsecret.v1.external-secrets.io",
		"externalsecret.v1beta1.external-secrets.io",
	}
	secretStoreResourceKinds = []string{
		"secretstore.v1.external-secrets.io",
		"secretstore.v1beta1.external-secrets.io",
		"clustersecretstore.v1.external-secrets.io",
		"clustersecretstore.v1beta1.external-secrets.io",
	}
)

const clusterSecretStoreKind = "ClusterSecretStore"

type mqlK8sExternalSecretInternal struct {
	obj *unstructured.Unstructured
}

type mqlK8sSecretStoreInternal struct {
	obj *unstructured.Unstructured
}

// unstructuredObjectArgs returns the metadata fields every resource built from
// a custom resource object shares.
func unstructuredObjectArgs(u *unstructured.Unstructured) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"id":              llx.StringData(objIdFromFields(u.GetKind(), u.GetNamespace(), u.GetName())),
		"uid":             llx.StringData(string(u.GetUID())),
		"resourceVersion": llx.StringData(u.GetResourceVersion()),
		"name":            llx.StringData(u.GetName()),
		"namespace":       llx.StringData(u.GetNamespace()),
		"kind":            llx.StringData(u.GetKind()),
		"created":         creationTimestampData(u.GetCreationTimestamp()),
	}
}

// optionalUnstructured lists the objects of the given kinds as unstructured
// objects. Kinds the cluster does not serve contribute nothing.
func optionalUnstructured(rt *plugin.Runtime, kinds []string) ([]*unstructured.Unstructured, error) {
	objects, err := optionalKindVersions(rt, scopedResources, kinds...)
	if err != nil {
		return nil, err
	}
	out := make([]*unstructured.Unstructured, 0, len(objects))
	for _, o := range objects {
		if _, err := meta.Accessor(o); err != nil {
			return nil, err
		}
		u := asUnstructured(o)
		if u == nil {
			return nil, errors.New("not a custom resource object")
		}
		out = append(out, u)
	}
	return out, nil
}

// readyCondition reads the Ready condition of an object's status. Both values
// are nil when there is no Ready condition or its status is Unknown.
func readyCondition(u *unstructured.Unstructured) (*bool, *string) {
	for _, c := range nestedSlice(u.Object, "status", "conditions") {
		cond, ok := c.(map[string]any)
		if !ok || cond["type"] != "Ready" {
			continue
		}
		var ready *bool
		switch cond["status"] {
		case "True":
			ready = new(true)
		case "False":
			ready = new(false)
		}
		var reason *string
		if r, ok := cond["reason"].(string); ok && r != "" {
			reason = &r
		}
		return ready, reason
	}
	return nil, nil
}

// optionalNestedString returns the string at the path, or nil when it is
// absent or empty.
func optionalNestedString(in map[string]any, fields ...string) *string {
	v, ok, _ := unstructured.NestedFieldNoCopy(in, fields...)
	if !ok {
		return nil
	}
	s, ok := v.(string)
	if !ok || s == "" {
		return nil
	}
	return &s
}

func appendUnique(list []string, s string) []string {
	if s == "" || slices.Contains(list, s) {
		return list
	}
	return append(list, s)
}

// externalSecretRemoteRefs collects the remote keys, find name patterns, and
// find paths an ExternalSecret reads, in manifest order without duplicates.
func externalSecretRemoteRefs(spec map[string]any) (keys, patterns, paths []string) {
	keys, patterns, paths = []string{}, []string{}, []string{}
	for _, d := range nestedSlice(spec, "data") {
		entry, ok := d.(map[string]any)
		if !ok {
			continue
		}
		keys = appendUnique(keys, nestedString(entry, "remoteRef", "key"))
	}
	for _, d := range nestedSlice(spec, "dataFrom") {
		entry, ok := d.(map[string]any)
		if !ok {
			continue
		}
		keys = appendUnique(keys, nestedString(entry, "extract", "key"))
		patterns = appendUnique(patterns, nestedString(entry, "find", "name", "regexp"))
		paths = appendUnique(paths, nestedString(entry, "find", "path"))
	}
	return keys, patterns, paths
}

// externalSecretTargetName is the Secret an ExternalSecret writes: the target
// name, or the ExternalSecret's own name when the target sets none.
func externalSecretTargetName(u *unstructured.Unstructured) string {
	if name := nestedString(u.Object, "spec", "target", "name"); name != "" {
		return name
	}
	return u.GetName()
}

// externalSecretStoreKey is the index key of the store an ExternalSecret
// references, matching secretStoreKey. Empty when no store is referenced.
func externalSecretStoreKey(u *unstructured.Unstructured) string {
	name := nestedString(u.Object, "spec", "secretStoreRef", "name")
	if name == "" {
		return ""
	}
	kind := nestedString(u.Object, "spec", "secretStoreRef", "kind")
	if kind == clusterSecretStoreKind {
		return clusterSecretStoreKind + "//" + name
	}
	// The operator defaults the kind to SecretStore, which resolves in the
	// ExternalSecret's own namespace.
	return "SecretStore/" + u.GetNamespace() + "/" + name
}

func secretStoreKey(kind, namespace, name string) string {
	if kind == clusterSecretStoreKind {
		return clusterSecretStoreKind + "//" + name
	}
	return "SecretStore/" + namespace + "/" + name
}

func (k *mqlK8s) externalSecrets() ([]any, error) {
	objects, err := optionalUnstructured(k.MqlRuntime, externalSecretResourceKinds)
	if err != nil {
		return nil, err
	}
	resp := make([]any, 0, len(objects))
	for _, u := range objects {
		spec := nestedMap(u.Object, "spec")
		keys, patterns, paths := externalSecretRemoteRefs(spec)
		ready, reason := readyCondition(u)

		refreshTime := llx.NilData
		if s := nestedString(u.Object, "status", "refreshTime"); s != "" {
			if t, err := time.Parse(time.RFC3339, s); err == nil {
				refreshTime = llx.TimeData(t)
			}
		}

		args := unstructuredObjectArgs(u)
		args["refreshInterval"] = llx.StringDataPtr(optionalNestedString(spec, "refreshInterval"))
		args["creationPolicy"] = llx.StringDataPtr(optionalNestedString(spec, "target", "creationPolicy"))
		args["remoteKeys"] = llx.ArrayData(stringsToAny(keys), types.String)
		args["remoteKeyPatterns"] = llx.ArrayData(stringsToAny(patterns), types.String)
		args["remotePaths"] = llx.ArrayData(stringsToAny(paths), types.String)
		args["ready"] = llx.BoolDataPtr(ready)
		args["readyReason"] = llx.StringDataPtr(reason)
		args["refreshTime"] = refreshTime

		r, err := CreateResource(k.MqlRuntime, "k8s.externalSecret", args)
		if err != nil {
			return nil, err
		}
		r.(*mqlK8sExternalSecret).obj = u
		resp = append(resp, r)
	}
	return resp, nil
}

func (k *mqlK8s) secretStores() ([]any, error) {
	objects, err := optionalUnstructured(k.MqlRuntime, secretStoreResourceKinds)
	if err != nil {
		return nil, err
	}
	resp := make([]any, 0, len(objects))
	for _, u := range objects {
		args := unstructuredObjectArgs(u)
		for key, v := range secretStoreProviderArgs(nestedMap(u.Object, "spec", "provider")) {
			args[key] = v
		}
		ready, reason := readyCondition(u)
		args["clusterScoped"] = llx.BoolData(u.GetKind() == clusterSecretStoreKind)
		args["ready"] = llx.BoolDataPtr(ready)
		args["readyReason"] = llx.StringDataPtr(reason)

		r, err := CreateResource(k.MqlRuntime, "k8s.secretStore", args)
		if err != nil {
			return nil, err
		}
		r.(*mqlK8sSecretStore).obj = u
		resp = append(resp, r)
	}
	return resp, nil
}

// secretStoreProviderArgs reads the provider name and its locator fields from
// spec.provider. Only these scalars are read: the provider block also holds
// authentication settings and, for some providers, literal values, so it is
// never exposed whole.
func secretStoreProviderArgs(provider map[string]any) map[string]*llx.RawData {
	name := ""
	for key := range provider {
		// The CRD allows exactly one provider key.
		name = key
		break
	}
	args := map[string]*llx.RawData{
		"provider":      llx.StringData(name),
		"awsService":    llx.NilData,
		"awsRegion":     llx.NilData,
		"gcpProjectID":  llx.NilData,
		"azureVaultUrl": llx.NilData,
		"vaultServer":   llx.NilData,
		"vaultPath":     llx.NilData,
	}
	settings := nestedMap(provider, name)
	switch name {
	case "aws":
		args["awsService"] = llx.StringDataPtr(optionalNestedString(settings, "service"))
		args["awsRegion"] = llx.StringDataPtr(optionalNestedString(settings, "region"))
	case "gcpsm":
		args["gcpProjectID"] = llx.StringDataPtr(optionalNestedString(settings, "projectID"))
	case "azurekv":
		args["azureVaultUrl"] = llx.StringDataPtr(optionalNestedString(settings, "vaultUrl"))
	case "vault":
		args["vaultServer"] = llx.StringDataPtr(optionalNestedString(settings, "server"))
		args["vaultPath"] = llx.StringDataPtr(optionalNestedString(settings, "path"))
	}
	return args
}

func (k *mqlK8sExternalSecret) id() (string, error) {
	return k.Id.Data, nil
}

func (k *mqlK8sExternalSecret) annotations() (map[string]any, error) {
	return convert.MapToInterfaceMap(k.obj.GetAnnotations()), nil
}

func (k *mqlK8sExternalSecret) labels() (map[string]any, error) {
	return convert.MapToInterfaceMap(k.obj.GetLabels()), nil
}

func (k *mqlK8sExternalSecret) ownerReferences() ([]any, error) {
	return k8sOwnerReferences(k.MqlRuntime, k.obj)
}

func (k *mqlK8sExternalSecret) managedFields() ([]any, error) {
	return k8sManagedFields(k.MqlRuntime, k.obj)
}

func initK8sExternalSecret(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initNamespacedResource[*mqlK8sExternalSecret](runtime, args, func(k *mqlK8s) *plugin.TValue[[]any] { return k.GetExternalSecrets() })
}

func (k *mqlK8sExternalSecret) store() (*mqlK8sSecretStore, error) {
	key := externalSecretStoreKey(k.obj)
	if key != "" {
		cluster, err := k8sCluster(k.MqlRuntime)
		if err != nil {
			return nil, err
		}
		idx, err := secretStoresByKey(cluster)
		if err != nil {
			return nil, err
		}
		if s, ok := idx[key]; ok {
			return s, nil
		}
	}
	k.Store.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (k *mqlK8sExternalSecret) secret() (*mqlK8sSecret, error) {
	cluster, err := k8sCluster(k.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := secretsByNamespacedName(cluster)
	if err != nil {
		return nil, err
	}
	if s, ok := idx[k.obj.GetNamespace()+"/"+externalSecretTargetName(k.obj)]; ok {
		return s, nil
	}
	k.Secret.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (k *mqlK8sSecretStore) id() (string, error) {
	return k.Id.Data, nil
}

func (k *mqlK8sSecretStore) annotations() (map[string]any, error) {
	return convert.MapToInterfaceMap(k.obj.GetAnnotations()), nil
}

func (k *mqlK8sSecretStore) labels() (map[string]any, error) {
	return convert.MapToInterfaceMap(k.obj.GetLabels()), nil
}

func (k *mqlK8sSecretStore) ownerReferences() ([]any, error) {
	return k8sOwnerReferences(k.MqlRuntime, k.obj)
}

func (k *mqlK8sSecretStore) managedFields() ([]any, error) {
	return k8sManagedFields(k.MqlRuntime, k.obj)
}

func initK8sSecretStore(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initNamespacedResource[*mqlK8sSecretStore](runtime, args, func(k *mqlK8s) *plugin.TValue[[]any] { return k.GetSecretStores() })
}

func (k *mqlK8sSecretStore) externalSecrets() ([]any, error) {
	cluster, err := k8sCluster(k.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := externalSecretsByStore(cluster)
	if err != nil {
		return nil, err
	}
	return indexLookup(idx, secretStoreKey(k.Kind.Data, k.Namespace.Data, k.Name.Data)), nil
}

// externalSecrets lists the ExternalSecrets whose target is this Secret.
func (k *mqlK8sSecret) externalSecrets() ([]any, error) {
	cluster, err := k8sCluster(k.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := cachedIndex(cluster, "externalSecretsByTarget", func() (map[string][]any, error) {
		list := cluster.GetExternalSecrets()
		if list.Error != nil {
			return nil, list.Error
		}
		return groupBy(list.Data, func(es *mqlK8sExternalSecret) []string {
			return []string{es.obj.GetNamespace() + "/" + externalSecretTargetName(es.obj)}
		}), nil
	})
	if err != nil {
		return nil, err
	}
	return indexLookup(idx, k.Namespace.Data+"/"+k.Name.Data), nil
}

func externalSecretsByStore(cluster *mqlK8s) (map[string][]any, error) {
	return cachedIndex(cluster, "externalSecretsByStore", func() (map[string][]any, error) {
		list := cluster.GetExternalSecrets()
		if list.Error != nil {
			return nil, list.Error
		}
		return groupBy(list.Data, func(es *mqlK8sExternalSecret) []string {
			if key := externalSecretStoreKey(es.obj); key != "" {
				return []string{key}
			}
			return nil
		}), nil
	})
}

func secretStoresByKey(cluster *mqlK8s) (map[string]*mqlK8sSecretStore, error) {
	return cachedIndex(cluster, "secretStoresByKey", func() (map[string]*mqlK8sSecretStore, error) {
		list := cluster.GetSecretStores()
		if list.Error != nil {
			return nil, list.Error
		}
		out := make(map[string]*mqlK8sSecretStore, len(list.Data))
		for _, x := range list.Data {
			s, ok := x.(*mqlK8sSecretStore)
			if !ok {
				continue
			}
			out[secretStoreKey(s.Kind.Data, s.Namespace.Data, s.Name.Data)] = s
		}
		return out, nil
	})
}

// secretsByNamespacedName indexes the cluster's Secrets by namespace/name.
func secretsByNamespacedName(cluster *mqlK8s) (map[string]*mqlK8sSecret, error) {
	return cachedIndex(cluster, "secretsByNamespacedName", func() (map[string]*mqlK8sSecret, error) {
		list := cluster.GetSecrets()
		if list.Error != nil {
			return nil, list.Error
		}
		out := make(map[string]*mqlK8sSecret, len(list.Data))
		for _, x := range list.Data {
			s, ok := x.(*mqlK8sSecret)
			if !ok {
				continue
			}
			out[s.Namespace.Data+"/"+s.Name.Data] = s
		}
		return out, nil
	})
}
