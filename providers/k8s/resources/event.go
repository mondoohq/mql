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
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	extensionsv1beta1 "k8s.io/api/extensions/v1beta1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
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
			"id":                  llx.StringData(objIdFromK8sObj(k.MqlRuntime, obj, objT)),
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
	return referenceTo(ref.APIVersion, ref.Kind, ref.Name, kind, group)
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

// resolveEventObject resolves ref to the modeled object of the given kind in
// one of groups, through a namespace/name index of the cluster-wide list.
// namespaceOf nil means the kind is cluster scoped.
func resolveEventObject[T referencedObject](runtime *plugin.Runtime, ref corev1.ObjectReference, kind string, groups []string,
	list func(*mqlK8s) *plugin.TValue[[]any], namespaceOf func(T) string,
) (T, error) {
	var zero T
	matched := false
	for _, g := range groups {
		if eventRefersTo(ref, kind, g) {
			matched = true
			break
		}
	}
	if !matched {
		return zero, nil
	}
	root, err := k8sRoot(runtime)
	if err != nil {
		return zero, err
	}
	return lookupByName(root, kind+"."+groups[0], list, namespaceOf, ref.Namespace, ref.Name, string(ref.UID))
}

func (k *mqlK8sEvent) replicationController() (*mqlK8sReplicationcontroller, error) {
	r, err := resolveEventObject(k.MqlRuntime, k.obj.InvolvedObject, "ReplicationController", []string{corev1.GroupName},
		func(c *mqlK8s) *plugin.TValue[[]any] { return c.GetReplicationcontrollers() },
		func(d *mqlK8sReplicationcontroller) string { return d.Namespace.Data })
	if err != nil {
		return nil, err
	}
	setNull(&k.ReplicationController, r)
	return r, nil
}

func (k *mqlK8sEvent) service() (*mqlK8sService, error) {
	r, err := resolveEventObject(k.MqlRuntime, k.obj.InvolvedObject, "Service", []string{corev1.GroupName},
		func(c *mqlK8s) *plugin.TValue[[]any] { return c.GetServices() },
		func(d *mqlK8sService) string { return d.Namespace.Data })
	if err != nil {
		return nil, err
	}
	setNull(&k.Service, r)
	return r, nil
}

// Ingress events from older controllers still name the extensions group.
var ingressGroups = []string{networkingv1.GroupName, extensionsv1beta1.GroupName}

func (k *mqlK8sEvent) ingress() (*mqlK8sIngress, error) {
	r, err := resolveEventObject(k.MqlRuntime, k.obj.InvolvedObject, "Ingress", ingressGroups,
		func(c *mqlK8s) *plugin.TValue[[]any] { return c.GetIngresses() },
		func(d *mqlK8sIngress) string { return d.Namespace.Data })
	if err != nil {
		return nil, err
	}
	setNull(&k.Ingress, r)
	return r, nil
}

func (k *mqlK8sEvent) persistentVolumeClaim() (*mqlK8sPersistentvolumeclaim, error) {
	r, err := resolveEventObject(k.MqlRuntime, k.obj.InvolvedObject, "PersistentVolumeClaim", []string{corev1.GroupName},
		func(c *mqlK8s) *plugin.TValue[[]any] { return c.GetPersistentVolumeClaims() },
		func(d *mqlK8sPersistentvolumeclaim) string { return d.Namespace.Data })
	if err != nil {
		return nil, err
	}
	setNull(&k.PersistentVolumeClaim, r)
	return r, nil
}

func (k *mqlK8sEvent) persistentVolume() (*mqlK8sPersistentvolume, error) {
	r, err := resolveEventObject[*mqlK8sPersistentvolume](k.MqlRuntime, k.obj.InvolvedObject, "PersistentVolume", []string{corev1.GroupName},
		func(c *mqlK8s) *plugin.TValue[[]any] { return c.GetPersistentVolumes() }, nil)
	if err != nil {
		return nil, err
	}
	setNull(&k.PersistentVolume, r)
	return r, nil
}

func (k *mqlK8sEvent) involvedNamespace() (*mqlK8sNamespace, error) {
	r, err := resolveEventObject[*mqlK8sNamespace](k.MqlRuntime, k.obj.InvolvedObject, "Namespace", []string{corev1.GroupName},
		func(c *mqlK8s) *plugin.TValue[[]any] { return c.GetNamespaces() }, nil)
	if err != nil {
		return nil, err
	}
	setNull(&k.InvolvedNamespace, r)
	return r, nil
}

func (k *mqlK8sEvent) horizontalPodAutoscaler() (*mqlK8sHorizontalpodautoscaler, error) {
	r, err := resolveEventObject(k.MqlRuntime, k.obj.InvolvedObject, "HorizontalPodAutoscaler", []string{autoscalingv2.GroupName},
		func(c *mqlK8s) *plugin.TValue[[]any] { return c.GetHorizontalPodAutoscalers() },
		func(d *mqlK8sHorizontalpodautoscaler) string { return d.Namespace.Data })
	if err != nil {
		return nil, err
	}
	setNull(&k.HorizontalPodAutoscaler, r)
	return r, nil
}

// eventObject identifies the object whose events are looked up.
type eventObject struct {
	kind      string
	group     string
	namespace string
	name      string
	uid       string
	// clusterScoped kinds have no namespace; their events name an empty or
	// the default namespace.
	clusterScoped bool
	// matchUID is false for nodes: the kubelet records node events with the
	// node name in the uid field.
	matchUID bool
}

func eventUIDKey(uid string) string { return "uid:" + uid }

func eventRefKey(kind, namespace, name string) string {
	return "ref:" + kind + "/" + namespace + "/" + name
}

// indexEvents keys every event by its involvedObject uid, when it has one,
// and by its involvedObject kind, namespace, and name.
func indexEvents(events []any) map[string][]any {
	return groupBy(events, func(ev *mqlK8sEvent) []string {
		if ev.obj == nil {
			return nil
		}
		ref := ev.obj.InvolvedObject
		keys := []string{eventRefKey(ref.Kind, ref.Namespace, ref.Name)}
		if ref.UID != "" {
			keys = append(keys, eventUIDKey(string(ref.UID)))
		}
		return keys
	})
}

// eventsAbout returns the events in idx about obj, in list order: the events
// that carry obj's uid, then the events that name obj by kind, namespace, and
// name and carry no uid, or any uid when obj has none or the kind is not
// matched on uid. An event about an earlier object of the same name, with a
// different uid, is left out.
func eventsAbout(idx map[string][]any, obj eventObject) []any {
	out := []any{}
	seen := map[*mqlK8sEvent]bool{}
	add := func(ev *mqlK8sEvent) {
		if seen[ev] {
			return
		}
		seen[ev] = true
		out = append(out, ev)
	}
	refers := func(ev *mqlK8sEvent) bool {
		return eventRefersTo(ev.obj.InvolvedObject, obj.kind, obj.group)
	}
	if obj.matchUID && obj.uid != "" {
		for _, item := range idx[eventUIDKey(obj.uid)] {
			if ev := item.(*mqlK8sEvent); refers(ev) {
				add(ev)
			}
		}
	}
	namespaces := []string{obj.namespace}
	if obj.clusterScoped {
		namespaces = []string{"", "default"}
	}
	for _, ns := range namespaces {
		for _, item := range idx[eventRefKey(obj.kind, ns, obj.name)] {
			ev := item.(*mqlK8sEvent)
			if !refers(ev) {
				continue
			}
			if obj.matchUID && !uidsAgree(string(ev.obj.InvolvedObject.UID), obj.uid) {
				continue
			}
			add(ev)
		}
	}
	return out
}

// objectEvents returns the events about obj from the cluster-wide event list,
// indexed once per scan.
func objectEvents(runtime *plugin.Runtime, obj eventObject) ([]any, error) {
	root, err := k8sRoot(runtime)
	if err != nil {
		return nil, err
	}
	idx, err := cachedIndex(root, "eventsByInvolvedObject", func() (map[string][]any, error) {
		events := root.GetEvents()
		if events.Error != nil {
			return nil, events.Error
		}
		return indexEvents(events.Data), nil
	})
	if err != nil {
		return nil, err
	}
	return eventsAbout(idx, obj), nil
}

func namespacedEventObject(kind, group, namespace, name, uid string) eventObject {
	return eventObject{kind: kind, group: group, namespace: namespace, name: name, uid: uid, matchUID: true}
}

func (k *mqlK8sPod) events() ([]any, error) {
	return objectEvents(k.MqlRuntime, namespacedEventObject("Pod", corev1.GroupName, k.Namespace.Data, k.Name.Data, k.Uid.Data))
}

func (k *mqlK8sNode) events() ([]any, error) {
	return objectEvents(k.MqlRuntime, eventObject{kind: "Node", group: corev1.GroupName, name: k.Name.Data, uid: k.Uid.Data, clusterScoped: true})
}

func (k *mqlK8sDeployment) events() ([]any, error) {
	return objectEvents(k.MqlRuntime, namespacedEventObject("Deployment", appsv1.GroupName, k.Namespace.Data, k.Name.Data, k.Uid.Data))
}

func (k *mqlK8sReplicaset) events() ([]any, error) {
	return objectEvents(k.MqlRuntime, namespacedEventObject("ReplicaSet", appsv1.GroupName, k.Namespace.Data, k.Name.Data, k.Uid.Data))
}

func (k *mqlK8sDaemonset) events() ([]any, error) {
	return objectEvents(k.MqlRuntime, namespacedEventObject("DaemonSet", appsv1.GroupName, k.Namespace.Data, k.Name.Data, k.Uid.Data))
}

func (k *mqlK8sStatefulset) events() ([]any, error) {
	return objectEvents(k.MqlRuntime, namespacedEventObject("StatefulSet", appsv1.GroupName, k.Namespace.Data, k.Name.Data, k.Uid.Data))
}

func (k *mqlK8sJob) events() ([]any, error) {
	return objectEvents(k.MqlRuntime, namespacedEventObject("Job", batchv1.GroupName, k.Namespace.Data, k.Name.Data, k.Uid.Data))
}

func (k *mqlK8sCronjob) events() ([]any, error) {
	return objectEvents(k.MqlRuntime, namespacedEventObject("CronJob", batchv1.GroupName, k.Namespace.Data, k.Name.Data, k.Uid.Data))
}

func (k *mqlK8sReplicationcontroller) events() ([]any, error) {
	return objectEvents(k.MqlRuntime, namespacedEventObject("ReplicationController", corev1.GroupName, k.Namespace.Data, k.Name.Data, k.Uid.Data))
}
