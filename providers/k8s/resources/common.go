// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/k8s/connection/shared"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// ErrResourceNotFound is wrapped by the resource init helpers when a lookup
// by id or name/namespace finds no match in the cluster snapshot. Callers can
// distinguish this case from transient errors with errors.Is. The helpers'
// messages name the resource and what was looked up, and end in "not found".
var ErrResourceNotFound = errors.New("not found")

func k8sProvider(t plugin.Connection) (shared.Connection, error) {
	at, ok := t.(shared.Connection)
	if !ok {
		return nil, errors.New("k8s resource is not supported on this provider")
	}
	return at, nil
}

type resourceConvertFn func(kind string, resource runtime.Object, obj metav1.Object, objT metav1.Type) (any, error)

func gvkString(gvk schema.GroupVersionKind) string {
	return gvk.Kind + "." + gvk.Version + "." + gvk.Group
}

// resourceListFn lists the objects of a kind through the connection.
type resourceListFn func(kt shared.Connection, kind string) (*shared.ResourceResult, error)

// scopedResources lists a kind in the connection's namespace scope.
func scopedResources(kt shared.Connection, kind string) (*shared.ResourceResult, error) {
	return kt.Resources(kind, "", "")
}

func k8sResourceToMql(r *plugin.Runtime, kind string, fn resourceConvertFn) ([]any, error) {
	return listedResourcesToMql(r, kind, scopedResources, fn)
}

func listedResourcesToMql(r *plugin.Runtime, kind string, list resourceListFn, fn resourceConvertFn) ([]any, error) {
	kt, err := k8sProvider(r.Connection)
	if err != nil {
		return nil, err
	}

	result, err := list(kt, kind)
	if err != nil {
		return nil, err
	}

	resp := []any{}
	for i := range result.Resources {
		resource := result.Resources[i]

		obj, err := meta.Accessor(resource)
		if err != nil {
			log.Error().Err(err).Msg("could not access object attributes")
			return nil, err
		}
		objT, err := meta.TypeAccessor(resource)
		if err != nil {
			log.Error().Err(err).Msg("could not access object attributes")
			return nil, err
		}

		mqlK8sResource, err := fn(kind, resource, obj, objT)
		if err != nil {
			return nil, err
		}

		// Attach the manifest source location (no-op for non-manifest scans and
		// for resources the manifest doesn't contain).
		if err := setK8sSourceContext(r, kt, obj, objT, mqlK8sResource); err != nil {
			return nil, err
		}

		resp = append(resp, mqlK8sResource)
	}

	return resp, nil
}

// k8sOptionalResourceToMql maps a kind the cluster does not have to serve.
//
// A cluster that predates the API or a feature gate that is off yields an empty
// list rather than failing the query. So does an RBAC rule that hides the kind,
// unless structured errors are on, where the refusal is returned as Forbidden.
// Any other error is returned unchanged.
func k8sOptionalResourceToMql(r *plugin.Runtime, kind string, fn resourceConvertFn) ([]any, error) {
	resources, err := k8sResourceToMql(r, kind, fn)
	return optionalResources(kind, resources, err)
}

func optionalResources(kind string, resources []any, err error) ([]any, error) {
	if err != nil {
		if optionalResourceUnavailable(err) {
			log.Debug().Err(err).Str("kind", kind).Msg("skipping optional Kubernetes resource")
			return []any{}, nil
		}
		return nil, err
	}
	return resources, nil
}

// isListRefusal reports whether err is a list the API server refused under
// RBAC, as classified by the connection (ADR 046). Only structured errors
// produce one; on the v13 path a refused list arrives as an empty list.
func isListRefusal(err error) bool {
	return errors.Is(err, llx.ErrForbidden)
}

// assetObject is the Kubernetes object an asset was discovered from, read from
// the asset's labels. Every field is empty for an asset that is not an object,
// such as the cluster or the manifest.
type assetObject struct {
	kind      string
	namespace string
	name      string
	platform  string
}

func getAssetObject(runtime *plugin.Runtime) assetObject {
	asset := runtime.Connection.(shared.Connection).Asset()
	if asset == nil {
		return assetObject{}
	}
	res := assetObject{
		kind:      asset.Labels["k8s.mondoo.com/kind"],
		namespace: asset.Labels["k8s.mondoo.com/namespace"],
		name:      asset.Labels["k8s.mondoo.com/name"],
	}
	if asset.Platform != nil {
		res.platform = asset.Platform.Name
	}
	return res
}

// resolveAssetObject decides whether an init called without an id or name can
// fall back to the asset's own object. It can when the asset is an object of
// the resource's kind. Any other asset, such as the cluster, the manifest or a
// Deployment asked for k8s.pod, gets a NotApplicable error naming what the
// resource needs. Namespace assets carry no kind label, so the kind falls back
// to the platform name (k8s-<kind>). An object asset with neither keeps the
// name lookup.
func resolveAssetObject(resource string, needs string, obj assetObject) error {
	kind := resource[strings.LastIndex(resource, ".")+1:]
	assetKind := obj.kind
	if assetKind == "" {
		assetKind = strings.TrimPrefix(obj.platform, "k8s-")
	}
	if obj.name != "" && (assetKind == "" || strings.EqualFold(assetKind, kind)) {
		return nil
	}
	this := obj.platform
	if this == "" && obj.kind != "" {
		this = "k8s-" + strings.ToLower(obj.kind)
	}
	if this == "" {
		this = "not a Kubernetes object"
	} else {
		this = "a " + this
	}
	return llx.NotApplicable(fmt.Errorf("%s needs %s, or a %s asset (this asset is %s)", resource, needs, kind, this))
}

type K8sNamespacedObject interface {
	K8sObject
	GetNamespace() *plugin.TValue[string]
}

type K8sObject interface {
	plugin.Resource
	GetId() *plugin.TValue[string]
	GetKind() *plugin.TValue[string]
	GetName() *plugin.TValue[string]
}

// objectIDSuffixer is implemented by connections that read objects from
// manifest files, where several objects can share a kind, namespace and name.
type objectIDSuffixer interface {
	ObjectIDSuffix(obj any) string
}

// manifestIDSuffix returns what tells obj apart from another object of the
// manifest with the same kind, namespace and name. It is "" for an object
// declared once and for every object of a cluster.
func manifestIDSuffix(rt *plugin.Runtime, obj any) string {
	if rt == nil {
		return ""
	}
	if c, ok := rt.Connection.(objectIDSuffixer); ok {
		return c.ObjectIDSuffix(obj)
	}
	return ""
}

// idSuffix returns the manifestIDSuffix that the id of an object, or of a
// resource derived from one, ends in. No Kubernetes name in front of it holds
// one of its two separators.
func idSuffix(id string) string {
	if i := strings.IndexAny(id, "@#"); i >= 0 {
		return id[i:]
	}
	return ""
}

// derivedFrom returns the item that the resource with the id derivedID was
// derived from. items are the objects with the namespace and name of that
// resource's source: one in a cluster, possibly several in a manifest folder.
// It returns the first item when none has the suffix of derivedID, and false
// when there are no items.
func derivedFrom[T plugin.Resource](derivedID string, items []T) (T, bool) {
	if len(items) == 0 {
		var none T
		return none, false
	}
	suffix := idSuffix(derivedID)
	for _, item := range items {
		if idSuffix(item.MqlID()) == suffix {
			return item, true
		}
	}
	return items[0], true
}

// itemsNamed returns the items of a list for which match reports true.
func itemsNamed[T plugin.Resource](items []any, match func(T) bool) []T {
	var out []T
	for _, item := range items {
		if r, ok := item.(T); ok && match(r) {
			out = append(out, r)
		}
	}
	return out
}

func objId(rt *plugin.Runtime, o runtime.Object, meta metav1.Object) (string, error) {
	kind := o.GetObjectKind().GroupVersionKind().Kind
	name := meta.GetName()
	namespace := meta.GetNamespace()

	return objIdFromFields(kind, namespace, name) + manifestIDSuffix(rt, o), nil
}

func objIdFromK8sObj(rt *plugin.Runtime, o metav1.Object, objT metav1.Type) string {
	return objIdFromFields(objT.GetKind(), o.GetNamespace(), o.GetName()) + manifestIDSuffix(rt, o)
}

func objIdFromFields(kind, namespace, name string) string {
	// Kind is usually capitalized. Make it all lower case for readability
	if namespace == "" {
		return fmt.Sprintf("%s:%s", strings.ToLower(kind), name)
	}
	return fmt.Sprintf("%s:%s:%s", strings.ToLower(kind), namespace, name)
}

func initNamespacedResource[T K8sNamespacedObject](
	runtime *plugin.Runtime, args map[string]*llx.RawData, r func(k8s *mqlK8s) *plugin.TValue[[]any],
) (map[string]*llx.RawData, plugin.Resource, error) {
	// pass-through if all args are already provided
	if len(args) > 2 {
		return args, nil, nil
	}

	var zero T
	resource := zero.MqlName()

	idRaw := stringArg(args, "id")
	nameRaw := stringArg(args, "name")
	namespaceRaw := stringArg(args, "namespace")

	var matchFn func(nsR T) bool
	var what string
	switch {
	case nameRaw != "":
		what = fmt.Sprintf("in namespace %q with name %q", namespaceRaw, nameRaw)
	case idRaw != "":
		what = fmt.Sprintf("with id %q", idRaw)
		matchFn = func(nsR T) bool {
			return nsR.GetId().Data == idRaw
		}
	default:
		obj := getAssetObject(runtime)
		if err := resolveAssetObject(resource, "an id, or a name and namespace", obj); err != nil {
			return args, nil, err
		}
		nameRaw, namespaceRaw = obj.name, obj.namespace
		what = fmt.Sprintf("in namespace %q with name %q", namespaceRaw, nameRaw)
	}
	obj, err := CreateResource(runtime, "k8s", nil)
	if err != nil {
		return args, nil, err
	}
	k8s := obj.(*mqlK8s)

	nsResources := r(k8s)
	if nsResources.Error != nil {
		return args, nil, nsResources.Error
	}

	// A lookup by name reads the list's index instead of scanning it.
	if matchFn == nil {
		idx := k8s.objectIndex(nsResources, func(r plugin.Resource) (string, bool) {
			o, ok := r.(T)
			if !ok {
				return "", false
			}
			return namespacedKey(o.GetNamespace().Data, o.GetName().Data), true
		})
		if found, ok := idx[namespacedKey(namespaceRaw, nameRaw)]; ok {
			return args, found, nil
		}
		return args, nil, fmt.Errorf("%s %s %w", resource, what, ErrResourceNotFound)
	}

	for i := range nsResources.Data {
		nsR := nsResources.Data[i].(T)
		if matchFn(nsR) {
			return args, nsR, nil
		}
	}

	// The message ends in "not found" and wraps ErrResourceNotFound, which
	// callers match with errors.Is.
	return args, nil, fmt.Errorf("%s %s %w", resource, what, ErrResourceNotFound)
}

// namespacedKey identifies a namespaced object by namespace and name.
func namespacedKey(namespace, name string) string {
	return namespace + "/" + name
}

func initResource[T K8sObject](
	runtime *plugin.Runtime, args map[string]*llx.RawData, r func(k8s *mqlK8s) *plugin.TValue[[]any],
) (map[string]*llx.RawData, plugin.Resource, error) {
	// pass-through if all args are already provided
	if len(args) > 1 {
		return args, nil, nil
	}

	var zero T
	resource := zero.MqlName()

	idRaw := stringArg(args, "id")
	nameRaw := stringArg(args, "name")

	var matchFn func(entry T) bool
	var what string
	switch {
	case nameRaw != "":
		what = fmt.Sprintf("with name %q", nameRaw)
	case idRaw != "":
		what = fmt.Sprintf("with id %q", idRaw)
		matchFn = func(entry T) bool {
			return entry.GetId().Data == idRaw
		}
	default:
		obj := getAssetObject(runtime)
		if err := resolveAssetObject(resource, "an id or a name", obj); err != nil {
			return args, nil, err
		}
		nameRaw = obj.name
		what = fmt.Sprintf("with name %q", nameRaw)
	}
	obj, err := CreateResource(runtime, "k8s", nil)
	if err != nil {
		return args, nil, err
	}
	k8s := obj.(*mqlK8s)

	k8sResources := r(k8s)
	if k8sResources.Error != nil {
		return nil, nil, k8sResources.Error
	}

	// A lookup by name reads the list's index instead of scanning it.
	if matchFn == nil {
		idx := k8s.objectIndex(k8sResources, func(r plugin.Resource) (string, bool) {
			o, ok := r.(T)
			if !ok {
				return "", false
			}
			return o.GetName().Data, true
		})
		if found, ok := idx[nameRaw]; ok {
			return nil, found, nil
		}
		return nil, nil, fmt.Errorf("%s %s %w", resource, what, ErrResourceNotFound)
	}

	for i := range k8sResources.Data {
		entry := k8sResources.Data[i].(T)
		if matchFn(entry) {
			return nil, entry, nil
		}
	}

	// The message ends in "not found" and wraps ErrResourceNotFound, which
	// callers match with errors.Is.
	return nil, nil, fmt.Errorf("%s %s %w", resource, what, ErrResourceNotFound)
}

// stringArg returns the string value of an init argument, or "" when it is
// absent or not a string.
func stringArg(args map[string]*llx.RawData, key string) string {
	arg, ok := args[key]
	if !ok || arg == nil {
		return ""
	}
	s, _ := arg.Value.(string)
	return s
}

// filterByNamespace returns the items from the k8s root accessor `all` whose
// Namespace matches `namespace`. Powers the typed `k8s.namespace.<kind>s()`
// accessors so users can write `k8s.namespace("prod").pods` instead of
// `k8s.pods.where(namespace == "prod")`.
func filterByNamespace[T K8sNamespacedObject](runtime *plugin.Runtime, namespace string, all func(k *mqlK8s) *plugin.TValue[[]any]) ([]any, error) {
	o, err := CreateResource(runtime, "k8s", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	items := all(o.(*mqlK8s))
	if items.Error != nil {
		return nil, items.Error
	}
	out := []any{}
	for i := range items.Data {
		nsR, ok := items.Data[i].(T)
		if !ok {
			continue
		}
		if nsR.GetNamespace().Data == namespace {
			out = append(out, nsR)
		}
	}
	return out, nil
}

// podsMatchingSelector returns the modeled k8s.pod resources in the given
// namespace whose labels match the supplied LabelSelector. Workloads use this
// to expose a typed `pods()` accessor.
func podsMatchingSelector(runtime *plugin.Runtime, selector *metav1.LabelSelector, namespace string) ([]any, error) {
	o, err := CreateResource(runtime, "k8s", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return rootPodsMatchingSelector(o.(*mqlK8s), selector, namespace)
}

// rootPodsMatchingSelector is podsMatchingSelector over the pods of root.
func rootPodsMatchingSelector(root *mqlK8s, selector *metav1.LabelSelector, namespace string) ([]any, error) {
	if selector == nil {
		return []any{}, nil
	}
	sel, err := metav1.LabelSelectorAsSelector(selector)
	if err != nil {
		return nil, err
	}
	pods := root.GetPods()
	if pods.Error != nil {
		return nil, pods.Error
	}

	out := []any{}
	for i := range pods.Data {
		p, ok := pods.Data[i].(*mqlK8sPod)
		if !ok {
			continue
		}
		if namespace != "" && p.Namespace.Data != namespace {
			continue
		}
		podLabels := p.GetLabels()
		if podLabels.Error != nil {
			continue
		}
		stringLabels := make(map[string]string, len(podLabels.Data))
		for k, v := range podLabels.Data {
			if s, ok := v.(string); ok {
				stringLabels[k] = s
			}
		}
		if sel.Matches(labels.Set(stringLabels)) {
			out = append(out, p)
		}
	}
	return out, nil
}

// k8sOwnerReferences builds typed k8s.ownerReference resources from any
// Kubernetes object's metadata.ownerReferences. obj may be a runtime.Object or
// a metav1.Object — meta.Accessor normalizes both.
func k8sOwnerReferences(runtime *plugin.Runtime, obj any) ([]any, error) {
	m, err := meta.Accessor(obj)
	if err != nil {
		return nil, err
	}

	// Manifests usually carry no UIDs, so fall back to the owning object's
	// kind, namespace, and name to keep references of different objects apart.
	parentKey := string(m.GetUID())
	if parentKey == "" {
		kind := ""
		if t, err := meta.TypeAccessor(obj); err == nil {
			kind = strings.ToLower(t.GetKind())
		}
		parentKey = kind + ":" + m.GetNamespace() + "/" + m.GetName() + manifestIDSuffix(runtime, obj)
	}
	refs := m.GetOwnerReferences()
	out := make([]any, 0, len(refs))
	for i := range refs {
		ref := refs[i]

		// Scope the cache key to the owning object. The same referent UID can
		// appear on different objects with different controller/blockOwnerDeletion
		// values, so a parent-scoped key avoids a silent cache collision. Fall
		// back to kind:name only for the rare reference that omits the uid.
		refKey := string(ref.UID)
		if refKey == "" {
			refKey = strings.ToLower(ref.Kind) + ":" + ref.Name
		}

		r, err := CreateResource(runtime, "k8s.ownerReference", map[string]*llx.RawData{
			"__id":               llx.StringData(parentKey + "/ownerref/" + refKey),
			"apiVersion":         llx.StringData(ref.APIVersion),
			"kind":               llx.StringData(ref.Kind),
			"name":               llx.StringData(ref.Name),
			"uid":                llx.StringData(string(ref.UID)),
			"controller":         llx.BoolDataPtr(ref.Controller),
			"blockOwnerDeletion": llx.BoolDataPtr(ref.BlockOwnerDeletion),
		})
		if err != nil {
			return nil, err
		}
		owned := r.(*mqlK8sOwnerReference)
		owned.ref = ref
		owned.ownerNamespace = m.GetNamespace()
		out = append(out, r)
	}
	return out, nil
}

// k8sManagedFields builds typed k8s.managedField resources from any Kubernetes
// object's metadata.managedFields (server-side apply authorship records).
func k8sManagedFields(runtime *plugin.Runtime, obj any) ([]any, error) {
	m, err := meta.Accessor(obj)
	if err != nil {
		return nil, err
	}

	objUID := string(m.GetUID())
	fields := m.GetManagedFields()
	out := make([]any, 0, len(fields))
	for i := range fields {
		f := fields[i]

		data := map[string]*llx.RawData{
			// Kubernetes keys managed-field entries by
			// (manager, operation, apiVersion, subresource), so the synthetic
			// id must include all four to avoid silently deduplicating entries
			// that differ only by apiVersion.
			"__id":        llx.StringData(objUID + "/managedfield/" + f.Manager + "/" + string(f.Operation) + "/" + f.APIVersion + "/" + f.Subresource),
			"manager":     llx.StringData(f.Manager),
			"operation":   llx.StringData(string(f.Operation)),
			"apiVersion":  llx.StringData(f.APIVersion),
			"subresource": llx.StringData(f.Subresource),
			"fieldsType":  llx.StringData(f.FieldsType),
			"time":        llx.NilData,
			"fieldsV1":    llx.NilData,
		}
		if f.Time != nil {
			data["time"] = llx.TimeData(f.Time.Time)
		}
		if f.FieldsV1 != nil {
			if raw := f.FieldsV1.GetRawBytes(); len(raw) > 0 {
				var fv any
				if err := json.Unmarshal(raw, &fv); err != nil {
					return nil, err
				}
				data["fieldsV1"] = llx.DictData(fv)
			}
		}

		r, err := CreateResource(runtime, "k8s.managedField", data)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// namespacedByName indexes an already-fetched k8s root collection by
// namespace and name so callers can resolve a reference without a per-item
// NewResource lookup. NewResource runs the target's init before the runtime
// cache is consulted, so resolving one parent per child would turn a single
// list into one lookup per reference. The index is built once per scan for
// each kind and shared by every caller.
func namespacedByName[T K8sNamespacedObject](
	runtime *plugin.Runtime, all func(k *mqlK8s) *plugin.TValue[[]any],
) (map[string]T, error) {
	o, err := CreateResource(runtime, "k8s", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	cluster := o.(*mqlK8s)
	key := fmt.Sprintf("%T by namespace/name", *new(T))
	return cachedIndex(cluster, key, func() (map[string]T, error) {
		items := all(cluster)
		if items.Error != nil {
			return nil, items.Error
		}
		out := make(map[string]T, len(items.Data))
		for i := range items.Data {
			item, ok := items.Data[i].(T)
			if !ok {
				continue
			}
			out[item.GetNamespace().Data+"/"+item.GetName().Data] = item
		}
		return out, nil
	})
}

// resolveNamespaced returns the modeled resources named by refs in the given
// namespace, in the order the references appear. A reference whose object is
// gone (or that the scan had no permission to read) is skipped rather than
// failing the accessor, and duplicate references resolve once.
func resolveNamespaced[T K8sNamespacedObject](
	runtime *plugin.Runtime, namespace string, refs []string, all func(k *mqlK8s) *plugin.TValue[[]any],
) ([]any, error) {
	out := []any{}
	if len(refs) == 0 {
		return out, nil
	}
	index, err := namespacedByName[T](runtime, all)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]struct{}, len(refs))
	for _, name := range refs {
		if name == "" {
			continue
		}
		key := namespace + "/" + name
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		item, ok := index[key]
		if !ok {
			log.Debug().Str("namespace", namespace).Str("name", name).Msg("referenced Kubernetes object not found")
			continue
		}
		out = append(out, item)
	}
	return out, nil
}
