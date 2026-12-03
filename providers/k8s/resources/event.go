// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

type mqlK8sEventInternal struct {
	obj *corev1.Event
}

// Events are read through core/v1. The API server serves the same objects
// through events.k8s.io/v1 and converts between the two, so an event written
// through either API is listed here; core/v1 is the view `kubectl get events`
// prints and the one registered in the client scheme for manifest scans.
func (k *mqlK8s) events() ([]any, error) {
	return k8sResourceToMql(k.MqlRuntime, gvkString(corev1.SchemeGroupVersion.WithKind("events")), func(kind string, resource runtime.Object, obj metav1.Object, objT metav1.Type) (any, error) {
		ev, ok := resource.(*corev1.Event)
		if !ok {
			return nil, errors.New("not a k8s event")
		}

		involved, err := convert.JsonToDict(ev.InvolvedObject)
		if err != nil {
			return nil, err
		}
		related, err := eventObjectReference(ev.Related)
		if err != nil {
			return nil, err
		}
		series, err := eventSeries(ev.Series)
		if err != nil {
			return nil, err
		}

		ts := obj.GetCreationTimestamp()
		r, err := CreateResource(k.MqlRuntime, "k8s.event", map[string]*llx.RawData{
			"id":                  llx.StringData(objIdFromK8sObj(obj, objT)),
			"uid":                 llx.StringData(string(obj.GetUID())),
			"resourceVersion":     llx.StringData(obj.GetResourceVersion()),
			"name":                llx.StringData(obj.GetName()),
			"namespace":           llx.StringData(obj.GetNamespace()),
			"kind":                llx.StringData(objT.GetKind()),
			"created":             creationTimestampData(ts),
			"involvedObject":      llx.DictData(involved),
			"reason":              llx.StringData(ev.Reason),
			"message":             llx.StringData(ev.Message),
			"type":                llx.StringData(ev.Type),
			"count":               llx.IntData(int64(ev.Count)),
			"firstTimestamp":      llx.TimeDataPtr(optionalTime(ev.FirstTimestamp.Time)),
			"lastTimestamp":       llx.TimeDataPtr(optionalTime(ev.LastTimestamp.Time)),
			"eventTime":           llx.TimeDataPtr(optionalTime(ev.EventTime.Time)),
			"series":              series,
			"action":              llx.StringData(ev.Action),
			"related":             related,
			"sourceComponent":     llx.StringData(ev.Source.Component),
			"reportingController": llx.StringData(ev.ReportingController),
			"reportingInstance":   llx.StringData(ev.ReportingInstance),
		})
		if err != nil {
			return nil, err
		}
		r.(*mqlK8sEvent).obj = ev
		return r, nil
	})
}

// optionalTime returns nil for the zero time, so an event field the reporter
// never set reads as null rather than as January 1, year 1.
func optionalTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

func eventObjectReference(ref *corev1.ObjectReference) (*llx.RawData, error) {
	if ref == nil {
		return llx.NilData, nil
	}
	d, err := convert.JsonToDict(ref)
	if err != nil {
		return nil, err
	}
	return llx.DictData(d), nil
}

func eventSeries(series *corev1.EventSeries) (*llx.RawData, error) {
	if series == nil {
		return llx.NilData, nil
	}
	d, err := convert.JsonToDict(series)
	if err != nil {
		return nil, err
	}
	return llx.DictData(d), nil
}

func initK8sEvent(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initNamespacedResource[*mqlK8sEvent](runtime, args, func(k *mqlK8s) *plugin.TValue[[]any] { return k.GetEvents() })
}

func (k *mqlK8sEvent) id() (string, error) {
	return k.Id.Data, nil
}

func (k *mqlK8sEvent) manifest() (map[string]any, error) {
	return convert.JsonToDict(k.obj)
}

func (k *mqlK8sEvent) annotations() (map[string]any, error) {
	return convert.MapToInterfaceMap(k.obj.GetAnnotations()), nil
}

func (k *mqlK8sEvent) labels() (map[string]any, error) {
	return convert.MapToInterfaceMap(k.obj.GetLabels()), nil
}

func (k *mqlK8sEvent) ownerReferences() ([]any, error) {
	return k8sOwnerReferences(k.MqlRuntime, k.obj)
}

func (k *mqlK8sEvent) managedFields() ([]any, error) {
	return k8sManagedFields(k.MqlRuntime, k.obj)
}

// referencedObject is the part of a modeled Kubernetes object an event
// reference is matched against.
type referencedObject interface {
	plugin.Resource
	GetUid() *plugin.TValue[string]
	GetName() *plugin.TValue[string]
}

// eventRefersTo reports whether ref names an object of the given kind in the
// given API group. A reference without an apiVersion is matched on kind alone.
func eventRefersTo(ref corev1.ObjectReference, kind, group string) bool {
	if ref.Kind != kind || ref.Name == "" {
		return false
	}
	if ref.APIVersion == "" {
		return true
	}
	gv, err := schema.ParseGroupVersion(ref.APIVersion)
	if err != nil {
		return false
	}
	return gv.Group == group
}

// findReferencedObject returns the object in items that ref points at, or nil.
//
// namespaceOf returns an item's namespace; nil means the kind is cluster
// scoped. When both the reference and the item carry a UID they must agree, so
// an event about a deleted pod does not resolve to a newer pod that reused its
// name. matchUID is false for nodes: the kubelet records node events with the
// node name in the uid field.
func findReferencedObject[T referencedObject](items []any, ref corev1.ObjectReference, namespaceOf func(T) string, matchUID bool) T {
	var zero T
	for i := range items {
		item, ok := items[i].(T)
		if !ok {
			continue
		}
		if item.GetName().Data != ref.Name {
			continue
		}
		if namespaceOf != nil && namespaceOf(item) != ref.Namespace {
			continue
		}
		if matchUID && ref.UID != "" && item.GetUid().Data != "" && string(ref.UID) != item.GetUid().Data {
			continue
		}
		return item
	}
	return zero
}

// resolveEventReference resolves ref to the modeled object of the given kind
// through the cluster-wide list of that kind. It returns nil when ref is about
// another kind or the object is gone.
func resolveEventReference[T referencedObject](runtime *plugin.Runtime, ref corev1.ObjectReference, kind, group string,
	list func(k *mqlK8s) *plugin.TValue[[]any], namespaceOf func(T) string, matchUID bool,
) (T, error) {
	var zero T
	if !eventRefersTo(ref, kind, group) {
		return zero, nil
	}
	o, err := CreateResource(runtime, "k8s", map[string]*llx.RawData{})
	if err != nil {
		return zero, err
	}
	items := list(o.(*mqlK8s))
	if items.Error != nil {
		return zero, items.Error
	}
	return findReferencedObject(items.Data, ref, namespaceOf, matchUID), nil
}

func (k *mqlK8sEvent) pod() (*mqlK8sPod, error) {
	r, err := resolveEventReference(k.MqlRuntime, k.obj.InvolvedObject, "Pod", corev1.GroupName,
		func(c *mqlK8s) *plugin.TValue[[]any] { return c.GetPods() },
		func(p *mqlK8sPod) string { return p.Namespace.Data }, true)
	if err != nil {
		return nil, err
	}
	if r == nil {
		k.Pod.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return r, nil
}

func (k *mqlK8sEvent) node() (*mqlK8sNode, error) {
	r, err := eventNode(k.MqlRuntime, k.obj.InvolvedObject)
	if err != nil {
		return nil, err
	}
	if r == nil {
		k.Node.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return r, nil
}

func eventNode(runtime *plugin.Runtime, ref corev1.ObjectReference) (*mqlK8sNode, error) {
	return resolveEventReference[*mqlK8sNode](runtime, ref, "Node", corev1.GroupName,
		func(c *mqlK8s) *plugin.TValue[[]any] { return c.GetNodes() },
		nil, false)
}

func (k *mqlK8sEvent) sourceNode() (*mqlK8sNode, error) {
	var r *mqlK8sNode
	if host := k.obj.Source.Host; host != "" {
		var err error
		r, err = eventNode(k.MqlRuntime, corev1.ObjectReference{Kind: "Node", Name: host})
		if err != nil {
			return nil, err
		}
	}
	if r == nil {
		k.SourceNode.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return r, nil
}

func (k *mqlK8sEvent) deployment() (*mqlK8sDeployment, error) {
	r, err := resolveEventReference(k.MqlRuntime, k.obj.InvolvedObject, "Deployment", appsv1.GroupName,
		func(c *mqlK8s) *plugin.TValue[[]any] { return c.GetDeployments() },
		func(d *mqlK8sDeployment) string { return d.Namespace.Data }, true)
	if err != nil {
		return nil, err
	}
	if r == nil {
		k.Deployment.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return r, nil
}

func (k *mqlK8sEvent) replicaset() (*mqlK8sReplicaset, error) {
	r, err := resolveEventReference(k.MqlRuntime, k.obj.InvolvedObject, "ReplicaSet", appsv1.GroupName,
		func(c *mqlK8s) *plugin.TValue[[]any] { return c.GetReplicasets() },
		func(d *mqlK8sReplicaset) string { return d.Namespace.Data }, true)
	if err != nil {
		return nil, err
	}
	if r == nil {
		k.Replicaset.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return r, nil
}

func (k *mqlK8sEvent) daemonset() (*mqlK8sDaemonset, error) {
	r, err := resolveEventReference(k.MqlRuntime, k.obj.InvolvedObject, "DaemonSet", appsv1.GroupName,
		func(c *mqlK8s) *plugin.TValue[[]any] { return c.GetDaemonsets() },
		func(d *mqlK8sDaemonset) string { return d.Namespace.Data }, true)
	if err != nil {
		return nil, err
	}
	if r == nil {
		k.Daemonset.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return r, nil
}

func (k *mqlK8sEvent) statefulset() (*mqlK8sStatefulset, error) {
	r, err := resolveEventReference(k.MqlRuntime, k.obj.InvolvedObject, "StatefulSet", appsv1.GroupName,
		func(c *mqlK8s) *plugin.TValue[[]any] { return c.GetStatefulsets() },
		func(d *mqlK8sStatefulset) string { return d.Namespace.Data }, true)
	if err != nil {
		return nil, err
	}
	if r == nil {
		k.Statefulset.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return r, nil
}

func (k *mqlK8sEvent) job() (*mqlK8sJob, error) {
	r, err := resolveEventReference(k.MqlRuntime, k.obj.InvolvedObject, "Job", batchv1.GroupName,
		func(c *mqlK8s) *plugin.TValue[[]any] { return c.GetJobs() },
		func(d *mqlK8sJob) string { return d.Namespace.Data }, true)
	if err != nil {
		return nil, err
	}
	if r == nil {
		k.Job.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return r, nil
}

func (k *mqlK8sEvent) cronjob() (*mqlK8sCronjob, error) {
	r, err := resolveEventReference(k.MqlRuntime, k.obj.InvolvedObject, "CronJob", batchv1.GroupName,
		func(c *mqlK8s) *plugin.TValue[[]any] { return c.GetCronjobs() },
		func(d *mqlK8sCronjob) string { return d.Namespace.Data }, true)
	if err != nil {
		return nil, err
	}
	if r == nil {
		k.Cronjob.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return r, nil
}
