// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

type mqlK8sOwnerReferenceInternal struct {
	ref metav1.OwnerReference
	// ownerNamespace is the namespace of the object that carries the
	// reference. An owner reference has no namespace of its own: a namespaced
	// owner always lives in the namespace of the objects it owns.
	ownerNamespace string
}

// referenceTo reports whether a reference with the given apiVersion and kind
// names an object of kind in group. A reference without an apiVersion is
// matched on kind alone.
func referenceTo(apiVersion, refKind, name, kind, group string) bool {
	if refKind != kind || name == "" {
		return false
	}
	if apiVersion == "" {
		return true
	}
	gv, err := schema.ParseGroupVersion(apiVersion)
	if err != nil {
		return false
	}
	return gv.Group == group
}

// uidsAgree reports whether a reference's uid is compatible with an object's.
// Manifests usually carry no UIDs, so a side without one matches any.
func uidsAgree(refUID, objUID string) bool {
	return refUID == "" || objUID == "" || refUID == objUID
}

// nameIndexKey is the key of an object in a namespace/name index. Cluster
// scoped objects have an empty namespace.
func nameIndexKey(namespace, name string) string {
	return namespace + "/" + name
}

// lookupByName returns the item of list with the given namespace and name
// whose uid agrees with uid, or the zero T. The list is indexed by namespace
// and name once per scan. namespaceOf nil means the kind is cluster scoped and
// namespace is ignored.
func lookupByName[T referencedObject](root *mqlK8s, indexName string, list func(*mqlK8s) *plugin.TValue[[]any],
	namespaceOf func(T) string, namespace, name, uid string,
) (T, error) {
	var zero T
	idx, err := cachedIndex(root, "byName/"+indexName, func() (map[string][]any, error) {
		items := list(root)
		if items.Error != nil {
			return nil, items.Error
		}
		return groupBy(items.Data, func(item T) []string {
			ns := ""
			if namespaceOf != nil {
				ns = namespaceOf(item)
			}
			return []string{nameIndexKey(ns, item.GetName().Data)}
		}), nil
	})
	if err != nil {
		return zero, err
	}
	if namespaceOf == nil {
		namespace = ""
	}
	for _, item := range idx[nameIndexKey(namespace, name)] {
		t := item.(T)
		if uidsAgree(uid, t.GetUid().Data) {
			return t, nil
		}
	}
	return zero, nil
}

// resolveOwner resolves an owner reference to the modeled object of the given
// kind and group, looked up in the owning object's namespace (or at cluster
// scope when namespaceOf is nil). It returns the zero T when the reference is
// to another kind or no matching object exists.
func resolveOwner[T referencedObject](k *mqlK8sOwnerReference, kind, group string,
	list func(*mqlK8s) *plugin.TValue[[]any], namespaceOf func(T) string,
) (T, error) {
	var zero T
	ref := k.ref
	if !referenceTo(ref.APIVersion, ref.Kind, ref.Name, kind, group) {
		return zero, nil
	}
	root, err := k8sRoot(k.MqlRuntime)
	if err != nil {
		return zero, err
	}
	return lookupByName(root, kind+"."+group, list, namespaceOf, k.ownerNamespace, ref.Name, string(ref.UID))
}

// setNull marks a singular field resolved to null when r is nil.
func setNull[T comparable](field *plugin.TValue[T], r T) {
	var zero T
	if r == zero {
		field.State = plugin.StateIsSet | plugin.StateIsNull
	}
}

func (k *mqlK8sOwnerReference) deployment() (*mqlK8sDeployment, error) {
	r, err := resolveOwner(k, "Deployment", appsv1.GroupName,
		func(c *mqlK8s) *plugin.TValue[[]any] { return c.GetDeployments() },
		func(d *mqlK8sDeployment) string { return d.Namespace.Data })
	if err != nil {
		return nil, err
	}
	setNull(&k.Deployment, r)
	return r, nil
}

func (k *mqlK8sOwnerReference) replicaset() (*mqlK8sReplicaset, error) {
	r, err := resolveOwner(k, "ReplicaSet", appsv1.GroupName,
		func(c *mqlK8s) *plugin.TValue[[]any] { return c.GetReplicasets() },
		func(d *mqlK8sReplicaset) string { return d.Namespace.Data })
	if err != nil {
		return nil, err
	}
	setNull(&k.Replicaset, r)
	return r, nil
}

func (k *mqlK8sOwnerReference) statefulset() (*mqlK8sStatefulset, error) {
	r, err := resolveOwner(k, "StatefulSet", appsv1.GroupName,
		func(c *mqlK8s) *plugin.TValue[[]any] { return c.GetStatefulsets() },
		func(d *mqlK8sStatefulset) string { return d.Namespace.Data })
	if err != nil {
		return nil, err
	}
	setNull(&k.Statefulset, r)
	return r, nil
}

func (k *mqlK8sOwnerReference) daemonset() (*mqlK8sDaemonset, error) {
	r, err := resolveOwner(k, "DaemonSet", appsv1.GroupName,
		func(c *mqlK8s) *plugin.TValue[[]any] { return c.GetDaemonsets() },
		func(d *mqlK8sDaemonset) string { return d.Namespace.Data })
	if err != nil {
		return nil, err
	}
	setNull(&k.Daemonset, r)
	return r, nil
}

func (k *mqlK8sOwnerReference) job() (*mqlK8sJob, error) {
	r, err := resolveOwner(k, "Job", batchv1.GroupName,
		func(c *mqlK8s) *plugin.TValue[[]any] { return c.GetJobs() },
		func(d *mqlK8sJob) string { return d.Namespace.Data })
	if err != nil {
		return nil, err
	}
	setNull(&k.Job, r)
	return r, nil
}

func (k *mqlK8sOwnerReference) cronjob() (*mqlK8sCronjob, error) {
	r, err := resolveOwner(k, "CronJob", batchv1.GroupName,
		func(c *mqlK8s) *plugin.TValue[[]any] { return c.GetCronjobs() },
		func(d *mqlK8sCronjob) string { return d.Namespace.Data })
	if err != nil {
		return nil, err
	}
	setNull(&k.Cronjob, r)
	return r, nil
}

func (k *mqlK8sOwnerReference) replicationController() (*mqlK8sReplicationcontroller, error) {
	r, err := resolveOwner(k, "ReplicationController", corev1.GroupName,
		func(c *mqlK8s) *plugin.TValue[[]any] { return c.GetReplicationcontrollers() },
		func(d *mqlK8sReplicationcontroller) string { return d.Namespace.Data })
	if err != nil {
		return nil, err
	}
	setNull(&k.ReplicationController, r)
	return r, nil
}

func (k *mqlK8sOwnerReference) node() (*mqlK8sNode, error) {
	r, err := resolveOwner[*mqlK8sNode](k, "Node", corev1.GroupName,
		func(c *mqlK8s) *plugin.TValue[[]any] { return c.GetNodes() }, nil)
	if err != nil {
		return nil, err
	}
	setNull(&k.Node, r)
	return r, nil
}

// customResourceGroup returns the API group of a custom resource reference,
// or "" when the reference is to a built-in kind. Every CustomResourceDefinition
// group contains a dot; the core group and the built-in groups without a
// .k8s.io suffix (apps, batch, policy, autoscaling) do not.
func customResourceGroup(apiVersion string) string {
	gv, err := schema.ParseGroupVersion(apiVersion)
	if err != nil || !strings.Contains(gv.Group, ".") {
		return ""
	}
	return gv.Group
}

// customResourceAPIGroup returns the API group a custom resource was served
// from, or "" when its object carries no apiVersion.
func customResourceAPIGroup(cr *mqlK8sCustomresource) string {
	o, ok := cr.obj.(interface{ GetAPIVersion() string })
	if !ok {
		return ""
	}
	gv, err := schema.ParseGroupVersion(o.GetAPIVersion())
	if err != nil {
		return ""
	}
	return gv.Group
}

// matchesCustomResource reports whether ref, carried by an object in
// ownerNamespace, names cr. A namespaced owner lives in the namespace of the
// objects it owns; a cluster-scoped one has no namespace.
func matchesCustomResource(ref metav1.OwnerReference, ownerNamespace, group string, cr *mqlK8sCustomresource) bool {
	if cr.Kind.Data != ref.Kind || cr.Name.Data != ref.Name {
		return false
	}
	if ns := cr.Namespace.Data; ns != "" && ns != ownerNamespace {
		return false
	}
	if g := customResourceAPIGroup(cr); g != "" && g != group {
		return false
	}
	return uidsAgree(string(ref.UID), cr.Uid.Data)
}

func (k *mqlK8sOwnerReference) customResource() (*mqlK8sCustomresource, error) {
	r, err := k.findCustomResource()
	if err != nil {
		return nil, err
	}
	setNull(&k.CustomResource, r)
	return r, nil
}

func (k *mqlK8sOwnerReference) findCustomResource() (*mqlK8sCustomresource, error) {
	group := customResourceGroup(k.ref.APIVersion)
	if group == "" || k.ref.Name == "" {
		return nil, nil
	}
	root, err := k8sRoot(k.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := cachedIndex(root, "byName/customresource", func() (map[string][]any, error) {
		items := root.GetCustomresources()
		if items.Error != nil {
			return nil, items.Error
		}
		return groupBy(items.Data, func(cr *mqlK8sCustomresource) []string {
			return []string{cr.Kind.Data + "/" + cr.Name.Data}
		}), nil
	})
	if err != nil {
		return nil, err
	}
	for _, item := range idx[k.ref.Kind+"/"+k.ref.Name] {
		cr := item.(*mqlK8sCustomresource)
		if matchesCustomResource(k.ref, k.ownerNamespace, group, cr) {
			return cr, nil
		}
	}
	return nil, nil
}
