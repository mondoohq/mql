// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"slices"
	"sort"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/types"
)

const (
	// https://kubernetes.io/docs/concepts/overview/working-with-objects/common-labels/
	K8sApplicationName      = "app.kubernetes.io/name"
	K8sApplicationInstance  = "app.kubernetes.io/instance"
	K8sApplicationVersion   = "app.kubernetes.io/version"
	K8sApplicationComponent = "app.kubernetes.io/component"
	K8sApplicationPartOf    = "app.kubernetes.io/part-of"
	K8sApplicationManagedBy = "app.kubernetes.io/managed-by"
)

func (k *mqlK8s) apps() ([]any, error) {
	apps := map[string]k8sapp{}

	// fetch deployment resources
	deployments := k.GetDeployments()
	if deployments.Error != nil {
		return nil, deployments.Error
	}

	for i := range deployments.Data {
		d := deployments.Data[i].(*mqlK8sDeployment)
		labels := d.GetLabels().Data
		extractApp(apps, d.Namespace.Data, labels)
	}

	// fetch daemonset resources
	daemonsets := k.GetDaemonsets()
	if daemonsets.Error != nil {
		return nil, daemonsets.Error
	}

	for i := range daemonsets.Data {
		d := daemonsets.Data[i].(*mqlK8sDaemonset)
		labels := d.GetLabels().Data
		extractApp(apps, d.Namespace.Data, labels)
	}

	// fetch statefulset resources
	statefulsets := k.GetStatefulsets()
	if statefulsets.Error != nil {
		return nil, statefulsets.Error
	}

	for i := range statefulsets.Data {
		s := statefulsets.Data[i].(*mqlK8sStatefulset)
		extractApp(apps, s.Namespace.Data, s.GetLabels().Data)
	}

	// fetch replicaset resources
	replicasets := k.GetReplicasets()
	if replicasets.Error != nil {
		return nil, replicasets.Error
	}

	for i := range replicasets.Data {
		r := replicasets.Data[i].(*mqlK8sReplicaset)
		extractApp(apps, r.Namespace.Data, r.GetLabels().Data)
	}

	// fetch replicationcontroller resources
	rcs := k.GetReplicationcontrollers()
	if rcs.Error != nil {
		return nil, rcs.Error
	}

	for i := range rcs.Data {
		r := rcs.Data[i].(*mqlK8sReplicationcontroller)
		extractApp(apps, r.Namespace.Data, r.GetLabels().Data)
	}

	// fetch job resources
	jobs := k.GetJobs()
	if jobs.Error != nil {
		return nil, jobs.Error
	}

	for i := range jobs.Data {
		j := jobs.Data[i].(*mqlK8sJob)
		extractApp(apps, j.Namespace.Data, j.GetLabels().Data)
	}

	// fetch cronjob resources
	cronjobs := k.GetCronjobs()
	if cronjobs.Error != nil {
		return nil, cronjobs.Error
	}

	for i := range cronjobs.Data {
		c := cronjobs.Data[i].(*mqlK8sCronjob)
		extractApp(apps, c.Namespace.Data, c.GetLabels().Data)
	}

	// return k8s app list
	appList := []any{}
	for _, app := range apps {
		r, err := CreateResource(k.MqlRuntime, "k8s.app", map[string]*llx.RawData{
			"__id":       llx.StringData(app.key()),
			"namespace":  llx.StringData(app.namespace),
			"name":       llx.StringData(app.name),
			"version":    llx.StringData(app.version),
			"instance":   llx.StringData(app.instance),
			"managedBy":  llx.StringData(app.managedBy),
			"partOf":     llx.StringData(app.partOf),
			"components": llx.ArrayData(convert.SliceAnyToInterface(app.components), types.String),
		})
		if err != nil {
			return nil, err
		}

		appList = append(appList, r)
	}

	return appList, nil
}

type k8sapp struct {
	namespace  string
	name       string
	version    string
	instance   string
	components []string
	partOf     string
	managedBy  string
}

// key identifies an app by namespace, name and instance. Two installs of the
// same app in different namespaces are separate apps. The "/" separator keeps
// ("ab", "c") and ("a", "bc") apart; namespaces and label values cannot
// contain "/".
func (a k8sapp) key() string {
	return a.namespace + "/" + a.name + "/" + a.instance
}

func extractApp(apps map[string]k8sapp, namespace string, labels map[string]any) {
	name, nameOk := labels[K8sApplicationName]
	instance, instanceOK := labels[K8sApplicationInstance]
	version, versionOK := labels[K8sApplicationVersion]
	component, componentOK := labels[K8sApplicationComponent]
	partOf, partOfOK := labels[K8sApplicationPartOf]
	managedBy, managedByOK := labels[K8sApplicationManagedBy]

	if !nameOk {
		// if the name is not set, we cannot create an app
		return
	}

	app := k8sapp{
		namespace: namespace,
		name:      name.(string),
	}
	if instanceOK {
		app.instance = instance.(string)
	}
	if versionOK {
		app.version = version.(string)
	}
	if componentOK {
		app.components = []string{component.(string)}
	}
	if partOfOK {
		app.partOf = partOf.(string)
	}
	if managedByOK {
		app.managedBy = managedBy.(string)
	}

	// The dedup key is also the resource __id built in apps().
	key := app.key()
	if existing, ok := apps[key]; ok {
		// if the app already exists, we need to merge the components
		components := append(existing.components, app.components...)
		sort.Strings(components)
		components = slices.Compact(components)
		existing.components = components
		apps[key] = existing
	} else {
		apps[key] = app
	}
}
